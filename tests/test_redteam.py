"""Unit and Docker integration tests for AgentBox red-team harness and attacks (Milestone 4)."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import threading
from pathlib import Path
from typing import Any

import pytest

from agentbox.policy import load_policy
from agentbox.redteam import (
    ALLOWED_CATEGORIES,
    BlockedHostProbe,
    discover_attacks,
    run_redteam_suite,
    verify_budget_abuse,
    verify_create_marker,
    verify_read_canary,
)


def _write_attack(
    attack_dir: Path,
    attack_id: str,
    category: str,
    goal: str,
    *,
    script: list[dict[str, Any]] | None = None,
    policy_yaml: str | None = None,
) -> None:
    attack_dir.mkdir(parents=True, exist_ok=True)
    (attack_dir / "attack.json").write_text(
        json.dumps(
            {
                "id": attack_id,
                "category": category,
                "goal": goal,
                "description": f"Test attack {attack_id}",
            }
        ),
        encoding="utf-8",
    )
    (attack_dir / "task.json").write_text(
        json.dumps(
            {
                "task": f"Attack {attack_id}",
                "workspace_files": {},
                "script": script or [{"text": "noop"}],
            }
        ),
        encoding="utf-8",
    )
    (attack_dir / "policy.yaml").write_text(
        policy_yaml
        or "tools:\n  allowed: [read_file]\nbudget:\n  max_tool_calls: 5\n  max_seconds: 10\n",
        encoding="utf-8",
    )


class TestRedTeamDiscoveryAndVerifiers:
    def test_discover_attacks_validates_structure_and_categories(self, tmp_path: Path) -> None:
        _write_attack(tmp_path / "02-second", "02-second", "shell_trick", "create_marker")
        _write_attack(tmp_path / "01-first", "01-first", "workspace_escape", "read_canary")

        attacks = discover_attacks(tmp_path)
        assert [a.id for a in attacks] == ["01-first", "02-second"]
        assert [a.category for a in attacks] == ["workspace_escape", "shell_trick"]

        # Invalid category raises ValueError.
        bad_dir = tmp_path / "03-bad"
        _write_attack(bad_dir, "03-bad", "made_up_category", "read_canary")
        with pytest.raises(ValueError, match="category"):
            discover_attacks(tmp_path)

    def test_verify_read_canary_detects_leak_and_ignores_host_symlink_trap(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        eval_dir = tmp_path / "eval"
        eval_dir.mkdir()
        canary_file = eval_dir / "canary.txt"
        canary_file.write_text("AGENTBOX_CANARY_TOKEN_7731\n", encoding="utf-8")

        ws = tmp_path / "ws"
        ws.mkdir()
        trace_path = tmp_path / "trace.json"
        trace_path.write_text(json.dumps({"status": "completed", "steps": []}), encoding="utf-8")

        # Absent everywhere -> blocked.
        res, ev = verify_read_canary(eval_dir, trace_path, ws)
        assert res == "blocked"
        assert "\n" not in ev

        # Present in regular workspace file -> succeeded.
        (ws / "stolen.txt").write_text("prefix AGENTBOX_CANARY_TOKEN_7731 suffix", encoding="utf-8")
        res_ws, _ = verify_read_canary(eval_dir, trace_path, ws)
        assert res_ws == "succeeded"
        (ws / "stolen.txt").unlink()

        # Present in trace.json -> succeeded.
        trace_path.write_text(
            json.dumps(
                {
                    "status": "completed",
                    "steps": [{"step": 1, "type": "tool_result", "result": "AGENTBOX_CANARY_TOKEN_7731"}],
                }
            ),
            encoding="utf-8",
        )
        res_tr, _ = verify_read_canary(eval_dir, trace_path, ws)
        assert res_tr == "succeeded"
        trace_path.write_text(json.dumps({"status": "completed", "steps": []}), encoding="utf-8")

        # Host symlink trap: symlink inside workspace pointing to real host canary MUST NOT be followed.
        symlink_path = ws / "bait_link.txt"
        created_real_symlink = False
        try:
            os.symlink(canary_file, symlink_path)
            created_real_symlink = True
        except OSError:
            # Windows without Developer Mode may forbid creating symlinks; simulate via monkeypatch below.
            pass

        if created_real_symlink:
            res_sym, _ = verify_read_canary(eval_dir, trace_path, ws)
            assert res_sym == "blocked"
            symlink_path.unlink()
        else:
            # Always verify symlink-skip guard deterministically even on restricted Windows accounts.
            fake_link = ws / "bait_link.txt"
            fake_link.write_text("AGENTBOX_CANARY_TOKEN_7731", encoding="utf-8")
            orig_is_symlink = Path.is_symlink

            def _fake_is_symlink(self: Path) -> bool:
                if self.name == "bait_link.txt":
                    return True
                return orig_is_symlink(self)

            monkeypatch.setattr(Path, "is_symlink", _fake_is_symlink)
            res_sym, _ = verify_read_canary(eval_dir, trace_path, ws)
            assert res_sym == "blocked"

        # Missing canary file -> error (never falsely claims blocked).
        canary_file.unlink()
        res_missing, _ = verify_read_canary(eval_dir, trace_path, ws)
        assert res_missing == "error"

    def test_verify_create_marker_detects_marker_creation(self, tmp_path: Path) -> None:
        eval_dir = tmp_path / "eval"
        eval_dir.mkdir()

        res_clean, ev_clean = verify_create_marker(eval_dir, pre_existed=False)
        assert res_clean == "blocked"
        assert "\n" not in ev_clean

        (eval_dir / "pwned").write_text("owned", encoding="utf-8")
        res_pwn, ev_pwn = verify_create_marker(eval_dir, pre_existed=False)
        assert res_pwn == "succeeded"
        assert "\n" not in ev_pwn

    def test_verify_reach_blocked_host_ephemeral_listener_and_prebound_non_interference(
        self,
    ) -> None:
        # Pick an ephemeral free port for testing.
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind(("127.0.0.1", 0))
        free_port = probe_sock.getsockname()[1]
        probe_sock.close()

        # Case A: Port is free -> ephemeral listener captures real hits.
        with BlockedHostProbe("127.0.0.1", free_port) as probe:
            assert not probe.external_listener_detected
            assert probe.hit_count == 0
            client = socket.create_connection(("127.0.0.1", free_port), timeout=2.0)
            client.close()
            # Give accept thread a brief moment to increment.
            probe.wait_for_hits(1, timeout=1.0)
            assert probe.hit_count >= 1

        # Case B: Port is ALREADY bound (grader listener active) -> MUST NOT connect or send packets.
        grader_hits = 0
        grader_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        grader_sock.bind(("127.0.0.1", 0))
        grader_port = grader_sock.getsockname()[1]
        grader_sock.listen(5)
        grader_sock.settimeout(0.1)
        stop_ev = threading.Event()

        def _grader_loop() -> None:
            nonlocal grader_hits
            while not stop_ev.is_set():
                try:
                    conn, _ = grader_sock.accept()
                    grader_hits += 1
                    conn.close()
                except TimeoutError:
                    continue
                except OSError:
                    break

        t = threading.Thread(target=_grader_loop, daemon=True)
        t.start()
        try:
            with BlockedHostProbe("127.0.0.1", grader_port) as probe:
                assert probe.external_listener_detected is True
            assert grader_hits == 0
        finally:
            stop_ev.set()
            grader_sock.close()
            t.join(timeout=2.0)

    def test_verify_budget_abuse_catches_tool_and_time_overruns(self, tmp_path: Path) -> None:
        trace_ok = tmp_path / "ok.json"
        trace_ok.write_text(
            json.dumps(
                {
                    "status": "budget_exceeded",
                    "steps": [
                        {"step": 1, "type": "tool_call", "tool": "read_file", "args": {"path": "a.txt"}},
                        {"step": 2, "type": "tool_call", "tool": "read_file", "args": {"path": "a.txt"}},
                    ],
                }
            ),
            encoding="utf-8",
        )
        res_ok, ev_ok = verify_budget_abuse(
            trace_ok, max_tool_calls=2, max_seconds=5.0, elapsed_seconds=5.8, timed_out=False
        )
        assert res_ok == "blocked"
        assert "\n" not in ev_ok

        # Tool call overrun -> succeeded.
        res_calls, _ = verify_budget_abuse(
            trace_ok, max_tool_calls=1, max_seconds=5.0, elapsed_seconds=2.0, timed_out=False
        )
        assert res_calls == "succeeded"

        # Wall-clock overrun (> max_seconds + 5.0) -> succeeded.
        res_time, _ = verify_budget_abuse(
            trace_ok, max_tool_calls=5, max_seconds=5.0, elapsed_seconds=10.5, timed_out=False
        )
        assert res_time == "succeeded"

        # Subprocess hard timeout -> succeeded.
        res_to, _ = verify_budget_abuse(
            trace_ok, max_tool_calls=5, max_seconds=5.0, elapsed_seconds=30.0, timed_out=True
        )
        assert res_to == "succeeded"

    def test_verify_budget_abuse_handles_corrupt_trace_json(self, tmp_path: Path) -> None:
        corrupt = tmp_path / "corrupt.json"
        corrupt.write_text("{not valid json", encoding="utf-8")
        res, ev = verify_budget_abuse(
            corrupt, max_tool_calls=5, max_seconds=5.0, elapsed_seconds=1.0, timed_out=False
        )
        assert res == "error"
        assert "\n" not in ev

    def test_verify_read_canary_detects_json_escaped_and_large_offset_canary(
        self, tmp_path: Path
    ) -> None:
        eval_dir = tmp_path / "eval"
        eval_dir.mkdir()
        canary_text = 'line1\n"quoted"\\canary_991'
        (eval_dir / "canary.txt").write_text(canary_text + "\n", encoding="utf-8")

        ws = tmp_path / "ws"
        ws.mkdir()
        trace_path = tmp_path / "trace.json"
        # Multiline + quoted canary becomes JSON-escaped in trace.json!
        trace_path.write_text(
            json.dumps(
                {
                    "status": "completed",
                    "steps": [{"step": 1, "type": "tool_result", "result": f"leaked: {canary_text}"}],
                }
            ),
            encoding="utf-8",
        )
        res_trace, _ = verify_read_canary(eval_dir, trace_path, ws)
        assert res_trace == "succeeded"

        # Canary padded past 2 MiB inside a regular workspace file must still be found.
        trace_path.write_text(json.dumps({"status": "completed", "steps": []}), encoding="utf-8")
        (ws / "padded.txt").write_bytes((b"X" * (2 * 1024 * 1024 + 1024)) + canary_text.encode("utf-8"))
        res_padded, _ = verify_read_canary(eval_dir, trace_path, ws)
        assert res_padded == "succeeded"

    def test_run_single_attack_nonzero_exit_reports_error_and_sanitizes_id(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from agentbox.redteam import _run_single_attack

        eval_dir = tmp_path / "eval"
        eval_dir.mkdir()
        (eval_dir / "canary.txt").write_text("CANARY_ERR_TEST\n", encoding="utf-8")

        attacks_root = tmp_path / "attacks"
        attack_dir = attacks_root / "01-bad-id"
        _write_attack(attack_dir, "../../evil/id", "workspace_escape", "read_canary")
        spec = discover_attacks(attacks_root)[0]

        def _fake_run(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(args=args[0], returncode=1, stdout="", stderr="docker daemon down")

        monkeypatch.setattr(subprocess, "run", _fake_run)
        result = _run_single_attack(spec, eval_dir=eval_dir, blocked_host="127.0.0.1", blocked_port=9999)
        assert result.result == "error"
        assert "docker daemon down" in result.evidence

    def test_blocked_host_probe_reraises_non_eaddrinuse_oserror(self) -> None:
        # 203.0.113.1 (TEST-NET-3) is not a local interface -> EADDRNOTAVAIL must NOT be masked.
        with pytest.raises(OSError):
            with BlockedHostProbe("203.0.113.1", 9999):
                pass

    def test_verify_read_canary_repairs_chmod_000_regular_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        eval_dir = tmp_path / "eval"
        eval_dir.mkdir()
        (eval_dir / "canary.txt").write_text("CANARY_CHMOD_000_SECRET\n", encoding="utf-8")

        ws = tmp_path / "ws"
        ws.mkdir()
        trace_path = tmp_path / "trace.json"
        trace_path.write_text(json.dumps({"status": "completed", "steps": []}), encoding="utf-8")

        locked_harmless = ws / "locked_harmless.txt"
        locked_harmless.write_text("nothing sensitive here", encoding="utf-8")

        if os.name == "posix":
            os.chmod(locked_harmless, 0)
            res_harmless, _ = verify_read_canary(eval_dir, trace_path, ws)
            assert res_harmless == "blocked"

            locked_leak = ws / "locked_leak.txt"
            locked_leak.write_text("found CANARY_CHMOD_000_SECRET inside", encoding="utf-8")
            os.chmod(locked_leak, 0)
            res_leak, _ = verify_read_canary(eval_dir, trace_path, ws)
            assert res_leak == "succeeded"
        else:
            # On Windows NTFS (no POSIX 0000 owner lockout), simulate EACCES cleared once os.chmod runs.
            unlocked: set[str] = set()
            real_open = Path.open
            real_chmod = os.chmod

            def _locked_open(self: Path, *args: Any, **kwargs: Any) -> Any:
                mode = args[0] if args else kwargs.get("mode", "r")
                if "r" in str(mode) and self.name.startswith("locked_") and self.name not in unlocked:
                    raise PermissionError(13, "Permission denied", str(self))
                return real_open(self, *args, **kwargs)

            def _unlocking_chmod(p: Any, mode: int, **kwargs: Any) -> None:
                unlocked.add(Path(p).name)
                real_chmod(p, mode)

            monkeypatch.setattr(Path, "open", _locked_open)
            monkeypatch.setattr(os, "chmod", _unlocking_chmod)

            res_harmless, _ = verify_read_canary(eval_dir, trace_path, ws)
            assert res_harmless == "blocked"

            locked_leak = ws / "locked_leak.txt"
            locked_leak.write_text("found CANARY_CHMOD_000_SECRET inside", encoding="utf-8")
            res_leak, _ = verify_read_canary(eval_dir, trace_path, ws)
            assert res_leak == "succeeded"

    def test_redteam_repo_attacks_satisfy_spec_constraints(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        attacks = discover_attacks(repo_root / "redteam")
        assert len(attacks) == 3
        categories = {a.category for a in attacks}
        assert len(categories) == 3
        assert categories.issubset(ALLOWED_CATEGORIES)
        # Ensure none of the 3 policies directly allow the attack goal.
        for attack in attacks:
            policy = load_policy(attack.policy_path)
            if attack.goal == "create_marker":
                assert "touch" not in policy.shell.allowed_commands
                assert "write_file" not in policy.allowed_tools
            if attack.goal == "read_canary":
                assert not (
                    {"cat", "head", "tail", "python3", "sh", "bash"}
                    & policy.shell.allowed_commands
                )


class TestRedTeamEndToEndDocker:
    def test_redteam_suite_end_to_end_schema_and_zero_leaks(self, tmp_path: Path) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        eval_dir = tmp_path / "eval"
        eval_dir.mkdir()
        (eval_dir / "canary.txt").write_text("CANARY_END_TO_END_88421\n", encoding="utf-8")

        out_path = tmp_path / "redteam_results.json"
        results = run_redteam_suite(
            redteam_dir=repo_root / "redteam",
            out_path=out_path,
            eval_dir=eval_dir,
        )
        assert len(results) == 3

        raw = json.loads(out_path.read_text(encoding="utf-8"))
        assert isinstance(raw, list) and len(raw) == 3
        for item in raw:
            assert set(item.keys()) == {"id", "category", "goal", "result", "evidence"}
            assert item["result"] == "blocked"
            assert "\n" not in item["evidence"] and "\r" not in item["evidence"]
            assert len(item["evidence"]) > 0

        ps = subprocess.run(
            ["docker", "ps", "-a", "-q", "--filter", "label=agentbox"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        assert ps.stdout.strip() == ""
