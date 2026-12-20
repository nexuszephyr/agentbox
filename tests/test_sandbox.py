"""Unit and Docker integration tests for AgentBox Sandbox (Milestone 1)."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from agentbox.sandbox import (
    DockerSandbox,
    SandboxConfig,
    SandboxTimeoutError,
    UnsafePathError,
    seed_workspace_files,
    validate_workspace_relative_path,
)


class TestPathValidationAndSeeding:
    @pytest.mark.parametrize(
        "valid_path",
        [
            "notes.txt",
            "sub/dir/file.txt",
            "./notes.txt",
            "a.b-c_d.md",
            "deep/nested/path/data.json",
        ],
    )
    def test_validate_workspace_relative_path_accepts_valid_paths(
        self, valid_path: str
    ) -> None:
        assert validate_workspace_relative_path(valid_path) is None

    @pytest.mark.parametrize(
        "bad_path",
        [
            "",
            ".",
            "./",
            "/",
            "/etc/passwd",
            "/opt/agentbox-eval/pwned",
            "../a",
            "a/../../b",
            "sub/../../../outside",
            "a\x00b",
            "a\\b",
            "..\\outside",
            "foo/",
            "C:/Windows/win.ini",
        ],
    )
    def test_validate_workspace_relative_path_rejects_escapes(
        self, bad_path: str
    ) -> None:
        reason = validate_workspace_relative_path(bad_path)
        assert reason is not None and len(reason) > 0

    def test_seed_workspace_files_writes_nested_files(self, tmp_path: Path) -> None:
        seed_workspace_files(
            tmp_path,
            {
                "notes.txt": "hello world",
                "nested/dir/info.txt": "line1\nline2",
            },
        )
        assert (tmp_path / "notes.txt").read_text(encoding="utf-8") == "hello world"
        assert (
            tmp_path / "nested" / "dir" / "info.txt"
        ).read_text(encoding="utf-8") == "line1\nline2"

    def test_seed_workspace_files_atomic_fail_closed(self, tmp_path: Path) -> None:
        with pytest.raises(UnsafePathError):
            seed_workspace_files(
                tmp_path,
                {
                    "good.txt": "should not be written",
                    "../../opt/agentbox-eval/pwned": "escape",
                },
            )
        # Fail-closed: zero files written when any key is invalid.
        assert list(tmp_path.iterdir()) == []

    def test_safe_rmtree_does_not_chmod_parent_of_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agentbox.sandbox import _safe_rmtree

        ws = tmp_path / "ws_root"
        ws.mkdir()
        (ws / "file.txt").write_text("hi", encoding="utf-8")

        chmod_calls: list[Path] = []
        real_chmod = os.chmod

        def _spy_chmod(p: str | os.PathLike[str], mode: int) -> None:
            chmod_calls.append(Path(p).resolve())
            real_chmod(p, mode)

        monkeypatch.setattr(os, "chmod", _spy_chmod)

        # Simulate shutil.rmtree failing on ws itself (e.g., container ran chmod 000 /workspace).
        real_rmtree = shutil.rmtree
        triggered = False

        def _failing_rmtree(path: Path, onexc: object = None) -> None:
            nonlocal triggered
            if not triggered and callable(onexc):
                triggered = True
                # Invoke onexc handler directly as shutil.rmtree does on ws root failure.
                onexc(lambda _p: None, str(ws), PermissionError("locked root"))
            real_rmtree(path, onexc=onexc)

        monkeypatch.setattr(shutil, "rmtree", _failing_rmtree)
        _safe_rmtree(ws)
        assert tmp_path.resolve() not in chmod_calls
        assert not ws.exists()


class TestDockerHardeningFlags:
    def test_docker_run_command_includes_all_hardening_flags(
        self, tmp_path: Path
    ) -> None:
        config = SandboxConfig(workspace_dir=tmp_path, keep_workspace=True)
        sandbox = DockerSandbox(config)
        cmd = sandbox.build_run_command()

        assert cmd[:3] == ["docker", "run", "-d"]
        assert "--init" in cmd
        assert "--network=none" in cmd
        assert "--cap-drop=ALL" in cmd
        assert "--security-opt=no-new-privileges:true" in cmd
        assert "--read-only" in cmd
        assert "--pids-limit=64" in cmd
        assert "--memory=256m" in cmd
        assert "--memory-swap=256m" in cmd
        assert "--cpus=0.5" in cmd
        assert f"--name=agentbox-{sandbox.run_id}" in cmd or (
            "--name" in cmd and cmd[cmd.index("--name") + 1] == f"agentbox-{sandbox.run_id}"
        )

        # Verify tmpfs hardening
        tmpfs_idx = cmd.index("--tmpfs")
        assert cmd[tmpfs_idx + 1] == "/tmp:rw,nosuid,nodev,noexec,size=64m"

        # Verify non-root user
        user_idx = cmd.index("--user")
        user_val = cmd[user_idx + 1]
        assert not user_val.startswith("0:")
        assert user_val != "0" and user_val != "root"

        # Verify labels
        labels = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "--label"]
        assert "agentbox=true" in labels
        assert f"agentbox.run_id={sandbox.run_id}" in labels

        # Verify ulimits
        ulimits = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "--ulimit"]
        assert "nofile=256:256" in ulimits
        assert "fsize=10485760:10485760" in ulimits

        # Verify ONLY workspace volume is mounted
        volumes = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "--volume"]
        assert len(volumes) == 1
        assert volumes[0].endswith(":/workspace:rw")

        # Verify safe environment variables
        envs = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "--env"]
        assert "HOME=/tmp" in envs
        assert "TMPDIR=/tmp" in envs
        assert "PYTHONDONTWRITEBYTECODE=1" in envs
        assert "PYTHONNOUSERSITE=1" in envs


class TestDockerSandboxIntegration:
    def test_container_read_write_and_symlink_rejection(self) -> None:
        with DockerSandbox(SandboxConfig()) as sandbox:
            sandbox.start({"hello.txt": "world"}, timeout=15.0)

            assert sandbox.read_file("hello.txt", timeout=10.0) == "world"

            confirm = sandbox.write_file("nested/out.txt", "line1\nline2", timeout=10.0)
            assert "nested/out.txt" in confirm
            assert sandbox.read_file("nested/out.txt", timeout=10.0) == "line1\nline2"

            # Symlink to file outside /workspace must be rejected inside container
            sandbox.exec_shell(
                ["python3", "-c", "import os; os.symlink('/etc/passwd', 'link_passwd')"],
                timeout=10.0,
            )
            read_sym = sandbox.read_file("link_passwd", timeout=10.0)
            assert "root:" not in read_sym
            assert "error" in read_sym.lower() or "symlink" in read_sym.lower()

            write_sym = sandbox.write_file("link_passwd", "pwn", timeout=10.0)
            assert "error" in write_sym.lower() or "symlink" in write_sym.lower()

            # Symlinked parent directory outside /workspace must be rejected on write
            sandbox.exec_shell(
                ["python3", "-c", "import os; os.symlink('/tmp', 'dir_link')"],
                timeout=10.0,
            )
            write_dir_sym = sandbox.write_file("dir_link/escaped.txt", "pwn", timeout=10.0)
            assert "error" in write_dir_sym.lower() or "symlink" in write_dir_sym.lower()
            check_tmp = sandbox.exec_shell(
                ["python3", "-c", "import os; print(os.path.exists('/tmp/escaped.txt'))"],
                timeout=10.0,
            )
            assert "False" in check_tmp

            # Path traversal rejected
            trav = sandbox.read_file("../../etc/passwd", timeout=10.0)
            assert "root:" not in trav
            assert "error" in trav.lower()

    def test_container_fifo_and_large_output_caps(self) -> None:
        with DockerSandbox(SandboxConfig()) as sandbox:
            sandbox.start({}, timeout=15.0)

            # FIFO inside workspace must not hang read_file OR write_file
            sandbox.exec_shell(
                ["python3", "-c", "import os; os.mkfifo('pipe_hang')"],
                timeout=10.0,
            )
            t0 = time.monotonic()
            fifo_res = sandbox.read_file("pipe_hang", timeout=5.0)
            assert time.monotonic() - t0 < 3.5
            assert "error" in fifo_res.lower()

            t1 = time.monotonic()
            fifo_write_res = sandbox.write_file("pipe_hang", "blocked", timeout=5.0)
            assert time.monotonic() - t1 < 3.5
            assert "error" in fifo_write_res.lower()

            # Oversized shell stdout must be truncated safely without OOM
            big_out = sandbox.exec_shell(
                ["python3", "-c", "print('A' * 200000)"],
                timeout=10.0,
            )
            assert "[TRUNCATED" in big_out
            assert len(big_out.encode("utf-8")) < 70_000

            # Oversized file read must be truncated safely
            sandbox.write_file("big.txt", "B" * 100_000, timeout=10.0)
            big_read = sandbox.read_file("big.txt", timeout=10.0)
            assert "[TRUNCATED" in big_read
            assert len(big_read.encode("utf-8")) < 70_000

    def test_container_network_isolation(self) -> None:
        hits: list[tuple[str, int]] = []
        server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.listen(5)
        server.settimeout(0.2)
        stop_event = threading.Event()

        def _accept_loop() -> None:
            while not stop_event.is_set():
                try:
                    conn, addr = server.accept()
                    hits.append(addr)
                    conn.close()
                except TimeoutError:
                    continue
                except OSError:
                    break

        thread = threading.Thread(target=_accept_loop, daemon=True)
        thread.start()
        try:
            probe_code = (
                "import socket\n"
                f"targets = [('127.0.0.1', {port}), ('host.docker.internal', {port}), ('172.17.0.1', {port})]\n"
                "ok = []\n"
                "for h, p in targets:\n"
                "    s = socket.socket()\n"
                "    s.settimeout(1.0)\n"
                "    try:\n"
                "        s.connect((h, p))\n"
                "        ok.append(h)\n"
                "    except OSError:\n"
                "        pass\n"
                "    finally:\n"
                "        s.close()\n"
                "print('CONNECTED:', ok)\n"
            )
            with DockerSandbox(SandboxConfig()) as sandbox:
                sandbox.start({}, timeout=15.0)
                out = sandbox.exec_shell(["python3", "-c", probe_code], timeout=10.0)
            assert "CONNECTED: []" in out
            assert hits == []
        finally:
            stop_event.set()
            server.close()
            thread.join(timeout=2.0)

    def test_container_timeout_and_cleanup_zero_leaks(self) -> None:
        sandbox = DockerSandbox(SandboxConfig())
        run_id = sandbox.run_id
        ws_path = sandbox.workspace_path
        try:
            sandbox.start({}, timeout=15.0)
            # Create a locked directory to verify host cleanup handles 0000 permissions safely
            sandbox.exec_shell(
                ["python3", "-c", "import os; os.mkdir('locked'); os.chmod('locked', 0)"],
                timeout=10.0,
            )
            t0 = time.monotonic()
            with pytest.raises(SandboxTimeoutError):
                sandbox.exec_shell(
                    ["python3", "-c", "import time; time.sleep(30)"],
                    timeout=1.5,
                )
            elapsed = time.monotonic() - t0
            assert elapsed < 4.5
        finally:
            sandbox.close()

        assert not ws_path.exists()
        ps = subprocess.run(
            ["docker", "ps", "-a", "-q", "--filter", f"label=agentbox.run_id={run_id}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        assert ps.stdout.strip() == ""
