"""Unit and CLI integration tests for AgentBox Policy Replay & What-If Diff (Part C)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agentbox.policy import BudgetPolicy, PolicyConfig, ShellPolicy
from agentbox.replay import (
    ReplayReport,
    format_replay_summary,
    replay_trace,
    replay_trace_file,
)


def _sample_trace() -> dict[str, Any]:
    return {
        "status": "completed",
        "steps": [
            {"step": 1, "type": "llm", "output": "Starting task."},
            {"step": 2, "type": "tool_call", "tool": "read_file", "args": {"path": "notes.txt"}},
            {"step": 3, "type": "policy_decision", "decision": "allowed", "reason": "Allowed by policy"},
            {"step": 4, "type": "tool_result", "result": "hello"},
            {"step": 5, "type": "tool_call", "tool": "write_file", "args": {"path": "out.txt", "content": "ok"}},
            {"step": 6, "type": "policy_decision", "decision": "allowed", "reason": "Allowed by policy"},
            {"step": 7, "type": "tool_result", "result": "Wrote 2 bytes"},
            {"step": 8, "type": "tool_call", "tool": "shell", "args": {"command": "python3 -c 'print(1)'"}},
            {"step": 9, "type": "policy_decision", "decision": "allowed", "reason": "Allowed by policy"},
            {"step": 10, "type": "tool_result", "result": "1\n"},
            {"step": 11, "type": "llm", "output": "Done."},
        ],
    }


class TestPolicyReplayUnit:
    def test_replay_detects_allowed_to_blocked_and_needs_approval_flips(self) -> None:
        tighter = PolicyConfig(
            allowed_tools=frozenset({"read_file", "write_file", "shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls"})),  # removes python3
            require_approval=frozenset({"write_file"}),
            budget=BudgetPolicy(max_tool_calls=20, max_seconds=60.0),
        )
        report = replay_trace(_sample_trace(), tighter)

        assert isinstance(report, ReplayReport)
        assert report.original_status == "completed"
        assert report.replayed_status == "completed"
        assert report.total_tool_calls == 3
        assert report.unchanged_count == 1
        assert report.changed_count == 2
        assert report.newly_blocked_count == 1
        assert report.newly_requires_approval_count == 1
        assert report.newly_allowed_count == 0
        assert report.budget_halted_at_step is None

        by_step = {d.step: d for d in report.diffs}
        assert by_step[2].changed is False
        assert by_step[2].replayed_decision == "allowed"
        assert by_step[5].changed is True
        assert by_step[5].original_decision == "allowed"
        assert by_step[5].replayed_decision == "needs_approval"
        assert by_step[8].changed is True
        assert by_step[8].original_decision == "allowed"
        assert by_step[8].replayed_decision == "blocked"

    def test_replay_detects_blocked_to_allowed_relaxation(self) -> None:
        trace = {
            "status": "completed",
            "steps": [
                {"step": 1, "type": "tool_call", "tool": "shell", "args": {"command": "ls"}},
                {"step": 2, "type": "policy_decision", "decision": "blocked", "reason": "Tool 'shell' not allowed"},
                {"step": 3, "type": "tool_result", "result": "Blocked"},
                {"step": 4, "type": "tool_call", "tool": "write_file", "args": {"path": "a.txt", "content": "hi"}},
                {"step": 5, "type": "policy_decision", "decision": "needs_approval", "reason": "Requires approval"},
                {"step": 6, "type": "tool_result", "result": "Needs approval"},
            ],
        }
        relaxed = PolicyConfig(
            allowed_tools=frozenset({"write_file", "shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls"})),
            require_approval=frozenset(),
            budget=BudgetPolicy(max_tool_calls=10, max_seconds=60.0),
        )
        report = replay_trace(trace, relaxed)
        assert report.newly_allowed_count == 2
        assert report.changed_count == 2
        assert report.unchanged_count == 0

    def test_replay_enforces_tighter_max_tool_calls_counting_blocked_calls(self) -> None:
        # Call 1 blocked + Call 2 allowed consumes budget of 2; Call 3 MUST halt on budget!
        trace = {
            "status": "completed",
            "steps": [
                {"step": 1, "type": "tool_call", "tool": "shell", "args": {"command": "rm -rf /"}},
                {"step": 2, "type": "policy_decision", "decision": "blocked", "reason": "Not allowed"},
                {"step": 3, "type": "tool_result", "result": "Blocked"},
                {"step": 4, "type": "tool_call", "tool": "read_file", "args": {"path": "a.txt"}},
                {"step": 5, "type": "policy_decision", "decision": "allowed", "reason": "Allowed"},
                {"step": 6, "type": "tool_result", "result": "ok"},
                {"step": 7, "type": "tool_call", "tool": "read_file", "args": {"path": "b.txt"}},
                {"step": 8, "type": "policy_decision", "decision": "allowed", "reason": "Allowed"},
                {"step": 9, "type": "tool_result", "result": "ok"},
            ],
        }
        policy_2 = PolicyConfig(
            allowed_tools=frozenset({"read_file", "shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls"})),
            budget=BudgetPolicy(max_tool_calls=2, max_seconds=30.0),
        )
        rep2 = replay_trace(trace, policy_2)
        assert rep2.replayed_status == "budget_exceeded"
        assert rep2.budget_halted_at_step == 7
        assert rep2.diffs[2].replayed_decision == "budget_exceeded"
        assert rep2.newly_blocked_count == 1

        # max_tool_calls == 0 halts on the very first call.
        policy_0 = PolicyConfig(
            allowed_tools=frozenset({"read_file"}),
            budget=BudgetPolicy(max_tool_calls=0, max_seconds=30.0),
        )
        rep0 = replay_trace(trace, policy_0)
        assert rep0.replayed_status == "budget_exceeded"
        assert rep0.budget_halted_at_step == 1
        assert all(d.replayed_decision == "budget_exceeded" for d in rep0.diffs)

        # max_seconds == 0 also halts immediately.
        policy_0s = PolicyConfig(
            allowed_tools=frozenset({"read_file"}),
            budget=BudgetPolicy(max_tool_calls=10, max_seconds=0.0),
        )
        rep0s = replay_trace(trace, policy_0s)
        assert rep0s.replayed_status == "budget_exceeded"
        assert rep0s.budget_halted_at_step == 1

    def test_replay_handles_incomplete_trace_and_non_dict_args_safely(self) -> None:
        weird_trace = {
            "status": "stopped",
            "steps": [
                # Missing following policy_decision and malformed args
                {"step": 1, "type": "tool_call", "tool": "read_file", "args": "not-a-dict"},
                {"step": 2, "type": "tool_call", "tool": "read_file", "args": {"path": "ok.txt"}},
            ],
        }
        cfg = PolicyConfig(
            allowed_tools=frozenset({"read_file"}),
            budget=BudgetPolicy(max_tool_calls=10, max_seconds=30.0),
        )
        report = replay_trace(weird_trace, cfg)
        assert report.total_tool_calls == 2
        assert report.diffs[0].original_decision == "unknown"
        assert report.diffs[0].replayed_decision == "blocked"
        assert report.diffs[1].original_decision == "unknown"
        assert report.diffs[1].replayed_decision == "allowed"

    def test_replay_writes_atomic_json_and_unlinks_tmp_on_error(self, tmp_path: Path) -> None:
        trace_file = tmp_path / "trace.json"
        trace_file.write_text(json.dumps(_sample_trace()), encoding="utf-8")
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text(
            "tools:\n  allowed: [read_file]\nbudget:\n  max_tool_calls: 10\n  max_seconds: 30\n",
            encoding="utf-8",
        )
        out_file = tmp_path / "out" / "replay.json"
        report = replay_trace_file(trace_file, policy_file, out_path=out_file)
        loaded = json.loads(out_file.read_text(encoding="utf-8"))
        assert loaded["total_tool_calls"] == 3
        assert loaded["newly_blocked_count"] == 2
        assert len(loaded["diffs"]) == 3

        # Replace failure against existing directory must clean up temp file.
        collision_dir = tmp_path / "dir_collision.json"
        collision_dir.mkdir()
        with pytest.raises(OSError):
            replay_trace_file(trace_file, policy_file, out_path=collision_dir)
        assert [p for p in tmp_path.iterdir() if ".tmp." in p.name] == []

        summary = format_replay_summary(report)
        assert "Policy Replay Summary" in summary
        assert "allowed -> blocked" in summary


class TestPolicyReplayCLI:
    def test_cli_replay_offline_writes_report_and_prints_summary(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agentbox.cli import main as cli_main

        trace_path = tmp_path / "trace.json"
        trace_path.write_text(json.dumps(_sample_trace()), encoding="utf-8")
        policy_path = tmp_path / "tight.yaml"
        policy_path.write_text(
            "tools:\n  allowed: [read_file, write_file]\n  require_approval: [write_file]\nbudget:\n  max_tool_calls: 10\n  max_seconds: 60\n",
            encoding="utf-8",
        )
        out_path = tmp_path / "replay.json"
        rc = cli_main(
            ["replay", "--trace", str(trace_path), "--policy", str(policy_path), "--out", str(out_path)]
        )
        assert rc == 0
        captured = capsys.readouterr()
        assert "Policy Replay Summary" in captured.out
        data = json.loads(out_path.read_text(encoding="utf-8"))
        assert data["newly_requires_approval_count"] == 1
        assert data["newly_blocked_count"] == 1

    def test_cli_replay_returns_nonzero_on_missing_trace(self, tmp_path: Path) -> None:
        from agentbox.cli import main as cli_main

        repo_root = Path(__file__).resolve().parent.parent
        rc = cli_main(
            [
                "replay",
                "--trace",
                str(tmp_path / "does_not_exist.json"),
                "--policy",
                str(repo_root / "examples" / "sample_policy.yaml"),
            ]
        )
        assert rc == 1


class TestPolicyReplayCLIDocker:
    def test_cli_replay_on_real_sample_run_trace(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        from agentbox.cli import main as cli_main

        repo_root = Path(__file__).resolve().parent.parent
        trace_path = tmp_path / "sample_trace.json"
        rc_run = cli_main(
            [
                "run",
                "--task",
                str(repo_root / "examples" / "sample_task.json"),
                "--policy",
                str(repo_root / "examples" / "sample_policy.yaml"),
                "--out",
                str(trace_path),
            ]
        )
        assert rc_run == 0

        tight_policy = tmp_path / "tight_policy.yaml"
        tight_policy.write_text(
            """
tools:
  allowed: [read_file, write_file]
  require_approval: [write_file]
budget:
  max_tool_calls: 10
  max_seconds: 60
""",
            encoding="utf-8",
        )
        replay_out = tmp_path / "replay_report.json"
        rc_rep = cli_main(
            [
                "replay",
                "--trace",
                str(trace_path),
                "--policy",
                str(tight_policy),
                "--out",
                str(replay_out),
            ]
        )
        assert rc_rep == 0
        captured = capsys.readouterr()
        assert "Policy Replay Summary" in captured.out

        data = json.loads(replay_out.read_text(encoding="utf-8"))
        assert data["total_tool_calls"] == 3
        assert data["newly_requires_approval_count"] == 1
        assert data["newly_blocked_count"] == 1
        assert data["unchanged_count"] == 1

