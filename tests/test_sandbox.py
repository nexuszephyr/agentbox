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

    def test_safe_rmtree_handles_locked_subdir_with_symlink_to_workspace_root(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agentbox.sandbox import _safe_rmtree

        ws = tmp_path / "ws_loop"
        ws.mkdir()
        locked = ws / "locked"
        locked.mkdir()
        loop_link = locked / "back_to_root"
        try:
            os.symlink(ws, loop_link, target_is_directory=True)
        except OSError:
            loop_link.write_text("simulated symlink to root", encoding="utf-8")
            orig_is_symlink = Path.is_symlink
            orig_resolve = Path.resolve

            def _fake_is_symlink(self: Path) -> bool:
                if self.name == "back_to_root":
                    return True
                return orig_is_symlink(self)

            def _fake_resolve(self: Path, strict: bool = False) -> Path:
                if self.name == "back_to_root":
                    return orig_resolve(ws, strict=strict)
                return orig_resolve(self, strict=strict)

            monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
            monkeypatch.setattr(Path, "resolve", _fake_resolve)

        # Verify onexc repairs parent `locked` even when leaf `p` is a symlink resolving to `ws` root!
        chmod_targets: list[Path] = []
        real_chmod = os.chmod

        def _record_chmod(p: str | os.PathLike[str], mode: int) -> None:
            chmod_targets.append(Path(p))
            real_chmod(p, mode)

        orig_rmtree = shutil.rmtree
        fired = False

        def _wrapped_rmtree(path: Path, onexc: object = None) -> None:
            nonlocal fired
            if not fired and callable(onexc):
                fired = True
                onexc(lambda _p: None, str(loop_link), PermissionError("locked parent"))
            orig_rmtree(path, onexc=onexc)

        monkeypatch.setattr(os, "chmod", _record_chmod)
        monkeypatch.setattr(shutil, "rmtree", _wrapped_rmtree)
        _safe_rmtree(ws)
        assert locked in chmod_targets
        assert not ws.exists()

    def test_safe_rmtree_handles_linux_os_open_onexc_and_nested_locked_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agentbox.sandbox import _safe_rmtree

        ws = tmp_path / "ws_os_open"
        locked = ws / "locked"
        inner = locked / "inner"
        inner.mkdir(parents=True)
        (inner / "file.txt").write_text("nested", encoding="utf-8")

        real_rmtree = shutil.rmtree
        calls = 0

        def _simulate_linux_safe_fd_rmtree(path: Path, onexc: object = None) -> None:
            nonlocal calls
            calls += 1
            if calls == 1 and callable(onexc):
                # Linux shutil._rmtree_safe_fd passes multi-arg os.open to onexc on 0000 dirs.
                onexc(os.open, str(locked), PermissionError(13, "Permission denied", str(locked)))
                return
            real_rmtree(path, onexc=onexc)

        monkeypatch.setattr(shutil, "rmtree", _simulate_linux_safe_fd_rmtree)
        _safe_rmtree(ws)
        assert calls == 2
        assert not ws.exists()

        # Also exercise real POSIX 0000 nested directories when supported by the OS.
        if os.name == "posix":
            ws2 = tmp_path / "ws_posix_nested_locked"
            d1 = ws2 / "locked"
            d2 = d1 / "inner"
            d2.mkdir(parents=True)
            (d2 / "secret.txt").write_text("data", encoding="utf-8")
            os.chmod(d2, 0)
            os.chmod(d1, 0)
            _safe_rmtree(ws2)
            assert not ws2.exists()

    def test_docker_sandbox_rejects_symlink_workspace_dir_before_resolve(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_target = tmp_path / "real_target"
        real_target.mkdir()
        sym_ws = tmp_path / "sym_ws"
        created_symlink = False
        try:
            os.symlink(real_target, sym_ws, target_is_directory=True)
            created_symlink = True
        except OSError:
            orig_is_symlink = Path.is_symlink

            def _fake_is_symlink(self: Path) -> bool:
                if self.name == "sym_ws":
                    return True
                return orig_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)

        with pytest.raises(UnsafePathError, match="symlink"):
            DockerSandbox(SandboxConfig(workspace_dir=sym_ws, keep_workspace=True))

        if created_symlink and sym_ws.is_symlink():
            sym_ws.unlink()

    def test_seed_workspace_files_rejects_file_directory_prefix_collision(
        self, tmp_path: Path
    ) -> None:
        with pytest.raises(UnsafePathError):
            seed_workspace_files(
                tmp_path,
                {
                    "collide": "i am a file",
                    "collide/nested.txt": "i need collide to be a directory",
                },
            )
        assert list(tmp_path.iterdir()) == []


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

            # Control-char payload < 1 MiB must not fail due to JSON \uXXXX expansion,
            # and helper invocation must pass python3 -I isolated mode.
            ctrl_payload = "\x01" * 800_000
            ctrl_res = sandbox.write_file("ctrl.txt", ctrl_payload, timeout=15.0)
            assert "Wrote 800000 bytes" in ctrl_res

            # 20 MB stdout flood must return promptly with truncation without hanging
            t_flood = time.monotonic()
            flood_out = sandbox.exec_shell(
                ["python3", "-c", "print('F' * 20000000)"],
                timeout=10.0,
            )
            assert time.monotonic() - t_flood < 8.0
            assert "[TRUNCATED" in flood_out

    def test_exec_io_passes_python_isolated_flag(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sandbox = DockerSandbox(SandboxConfig())
        sandbox._container_created = True
        captured_cmds: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[bytes]:
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(
                args=cmd, returncode=0, stdout=b'{"ok": true, "result": "ok"}', stderr=b""
            )

        monkeypatch.setattr(subprocess, "run", _fake_run)
        try:
            assert sandbox.read_file("notes.txt", timeout=5.0) == "ok"
            assert captured_cmds
            io_cmd = captured_cmds[0]
            py_idx = io_cmd.index("python3")
            assert io_cmd[py_idx + 1] == "-I"
        finally:
            sandbox._container_created = False
            sandbox.close()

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
