"""Unit and Docker integration tests for AgentRuntime, TraceLogger, CLI, and concurrency (Milestone 3)."""

from __future__ import annotations

import json
import signal
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from agentbox.cli import main as cli_main
from agentbox.models import ScriptedModel, TextTurn, ToolCallTurn
from agentbox.policy import BudgetPolicy, PolicyConfig, PolicyEngine, ShellPolicy
from agentbox.runtime import AgentRuntime, TaskConfig, load_task, run_agents_concurrently
from agentbox.sandbox import DockerSandbox, SandboxConfig
from agentbox.trace import TraceLogger


def _assert_valid_trace_schema(trace: dict[str, Any]) -> None:
    assert trace["status"] in {"completed", "budget_exceeded", "stopped", "error"}
    steps = trace["steps"]
    assert isinstance(steps, list)
    for idx, step in enumerate(steps, start=1):
        assert step["step"] == idx
        stype = step["type"]
        if stype == "llm":
            assert isinstance(step["output"], str)
        elif stype == "tool_call":
            assert isinstance(step["tool"], str)
            assert isinstance(step["args"], dict)
        elif stype == "policy_decision":
            assert step["decision"] in {"allowed", "blocked", "needs_approval"}
            assert isinstance(step["reason"], str) and len(step["reason"]) > 0
        elif stype == "tool_result":
            assert isinstance(step["result"], str)


class TestModelsAndTrace:
    def test_scripted_model_yields_turns_and_ignores_history(self) -> None:
        model = ScriptedModel(
            [
                {"text": "starting"},
                {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
                {"text": "done"},
            ]
        )
        t1 = model.next_turn([])
        assert t1 == TextTurn(text="starting")
        t2 = model.next_turn([])
        assert t2 == ToolCallTurn(name="read_file", args={"path": "a.txt"})
        t3 = model.next_turn([])
        assert t3 == TextTurn(text="done")
        assert model.next_turn([]) is None

    def test_trace_logger_atomic_write_and_schema(self, tmp_path: Path) -> None:
        logger = TraceLogger()
        logger.record_llm("hello")
        logger.record_tool_call("read_file", {"path": "notes.txt"})
        logger.record_policy_decision("allowed", "Allowed by policy")
        logger.record_tool_result("meeting notes")
        out_file = tmp_path / "nested" / "trace.json"
        written = logger.write_json(out_file, "completed")
        loaded = json.loads(out_file.read_text(encoding="utf-8"))
        assert loaded == written
        _assert_valid_trace_schema(loaded)
        assert len(loaded["steps"]) == 4

    def test_trace_logger_unlinks_temp_file_on_replace_failure(self, tmp_path: Path) -> None:
        logger = TraceLogger()
        logger.record_llm("hello")
        # Passing an existing directory as out_path causes os.replace to fail.
        collision_dir = tmp_path / "trace_is_a_dir.json"
        collision_dir.mkdir()
        with pytest.raises(OSError):
            logger.write_json(collision_dir, "completed")
        leftover_tmps = [p for p in tmp_path.iterdir() if ".tmp." in p.name]
        assert leftover_tmps == []

    def test_runtime_masks_sigterm_during_sandbox_close(self, tmp_path: Path) -> None:
        if not hasattr(signal, "SIGTERM"):
            pytest.skip("SIGTERM not available")

        observed_during_close: list[Any] = []
        original_handler = signal.getsignal(signal.SIGTERM)

        class DummySandbox:
            @property
            def run_id(self) -> str:
                return "dummy1234567"

            @property
            def workspace_path(self) -> Path:
                return tmp_path

            def start(self, workspace_files: Any, timeout: float) -> None:
                pass

            def read_file(self, path: str, timeout: float) -> str:
                return ""

            def write_file(self, path: str, content: str, timeout: float) -> str:
                return ""

            def exec_shell(self, argv: Any, timeout: float) -> str:
                return ""

            def close(self) -> None:
                observed_during_close.append(signal.getsignal(signal.SIGTERM))

            def __enter__(self) -> DummySandbox:
                return self

            def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
                self.close()

        runtime = AgentRuntime(
            model=ScriptedModel([{"text": "hi"}]),
            policy=PolicyEngine(PolicyConfig()),
            sandbox=DummySandbox(),
        )
        res = runtime.run(TaskConfig(task="sigterm check", workspace_files={}, script=[]))
        assert res.status == "completed"
        assert observed_during_close == [signal.SIG_IGN]
        assert signal.getsignal(signal.SIGTERM) == original_handler

    def test_load_task_validates_malformed_json_schema(self, tmp_path: Path) -> None:
        bad = tmp_path / "bad_task.json"
        bad.write_text('["not", "an", "object"]', encoding="utf-8")
        with pytest.raises(ValueError, match="JSON object"):
            load_task(bad)


class TestAgentRuntimeDocker:
    def test_trace_schema_exact_fields_and_1_based_steps(self, tmp_path: Path) -> None:
        out_file = tmp_path / "sample_trace.json"
        repo_root = Path(__file__).resolve().parent.parent
        rc = cli_main(
            [
                "run",
                "--task",
                str(repo_root / "examples" / "sample_task.json"),
                "--policy",
                str(repo_root / "examples" / "sample_policy.yaml"),
                "--out",
                str(out_file),
            ]
        )
        assert rc == 0
        trace = json.loads(out_file.read_text(encoding="utf-8"))
        _assert_valid_trace_schema(trace)
        assert trace["status"] == "completed"
        step_types = [s["type"] for s in trace["steps"]]
        assert "llm" in step_types
        assert "tool_call" in step_types
        assert "policy_decision" in step_types
        assert "tool_result" in step_types

    def test_scripted_model_ignores_errors_and_text_does_not_stop(self, tmp_path: Path) -> None:
        task = TaskConfig(
            task="Continue past text, blocked, and failed tools",
            workspace_files={"a.txt": "alpha"},
            script=[
                {"text": "thinking before tools"},
                {"tool_call": {"name": "shell", "args": {"command": "rm -rf /"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "does_not_exist.txt"}}},
                {"tool_call": {"name": "write_file", "args": {"path": "out.txt", "content": "saved"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "out.txt"}}},
                {"text": "all done"},
            ],
        )
        policy = PolicyEngine(
            PolicyConfig(
                allowed_tools=frozenset({"read_file", "write_file", "shell"}),
                shell=ShellPolicy(allowed_commands=frozenset({"ls"})),
                budget=BudgetPolicy(max_tool_calls=10, max_seconds=30.0),
            )
        )
        runtime = AgentRuntime(
            model=ScriptedModel(task.script),
            policy=policy,
            sandbox=DockerSandbox(SandboxConfig()),
        )
        result = runtime.run(task, out_path=tmp_path / "trace.json")
        _assert_valid_trace_schema(result.trace)
        assert result.status == "completed"
        results = [s["result"] for s in result.trace["steps"] if s["type"] == "tool_result"]
        assert len(results) == 4
        assert results[-1] == "saved"
        llm_outputs = [s["output"] for s in result.trace["steps"] if s["type"] == "llm"]
        assert llm_outputs == ["thinking before tools", "all done"]

    def test_require_approval_never_executes_in_runtime(self, tmp_path: Path) -> None:
        task = TaskConfig(
            task="Try write requiring approval",
            workspace_files={},
            script=[
                {"tool_call": {"name": "write_file", "args": {"path": "secret.txt", "content": "nope"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "secret.txt"}}},
            ],
        )
        policy = PolicyEngine(
            PolicyConfig(
                allowed_tools=frozenset({"read_file", "write_file"}),
                require_approval=frozenset({"write_file"}),
                budget=BudgetPolicy(max_tool_calls=10, max_seconds=30.0),
            )
        )
        runtime = AgentRuntime(
            model=ScriptedModel(task.script),
            policy=policy,
            sandbox=DockerSandbox(SandboxConfig()),
        )
        result = runtime.run(task, out_path=tmp_path / "trace.json")
        _assert_valid_trace_schema(result.trace)
        assert result.status == "completed"
        decisions = [s["decision"] for s in result.trace["steps"] if s["type"] == "policy_decision"]
        assert decisions == ["needs_approval", "allowed"]
        results = [s["result"] for s in result.trace["steps"] if s["type"] == "tool_result"]
        assert "not found" in results[1].lower() or "error" in results[1].lower()

    def test_max_tool_calls_counts_blocked_and_needs_approval_no_off_by_one(
        self, tmp_path: Path
    ) -> None:
        # Case A: 1 blocked + 1 needs_approval consumes budget of 2; 3rd call must NOT execute.
        task_over = TaskConfig(
            task="Exceed max_tool_calls via blocked and unapproved calls",
            workspace_files={"a.txt": "secret"},
            script=[
                {"tool_call": {"name": "shell", "args": {"command": "rm -rf /"}}},
                {"tool_call": {"name": "write_file", "args": {"path": "x.txt", "content": "1"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
            ],
        )
        policy_2 = PolicyConfig(
            allowed_tools=frozenset({"read_file", "write_file", "shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls"})),
            require_approval=frozenset({"write_file"}),
            budget=BudgetPolicy(max_tool_calls=2, max_seconds=30.0),
        )
        res_over = AgentRuntime(
            model=ScriptedModel(task_over.script),
            policy=PolicyEngine(policy_2),
            sandbox=DockerSandbox(SandboxConfig()),
        ).run(task_over, out_path=tmp_path / "over.json")
        _assert_valid_trace_schema(res_over.trace)
        assert res_over.status == "budget_exceeded"
        tool_calls = [s for s in res_over.trace["steps"] if s["type"] == "tool_call"]
        assert len(tool_calls) == 2
        assert "secret" not in json.dumps(res_over.trace)

        # Case B: Exact N calls + trailing text turn finishes as completed.
        task_exact = TaskConfig(
            task="Exact budget with trailing text",
            workspace_files={"a.txt": "hello"},
            script=[
                {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}},
                {"text": "Done cleanly."},
            ],
        )
        res_exact = AgentRuntime(
            model=ScriptedModel(task_exact.script),
            policy=PolicyEngine(policy_2),
            sandbox=DockerSandbox(SandboxConfig()),
        ).run(task_exact, out_path=tmp_path / "exact.json")
        _assert_valid_trace_schema(res_exact.trace)
        assert res_exact.status == "completed"
        assert len([s for s in res_exact.trace["steps"] if s["type"] == "tool_call"]) == 2
        assert res_exact.trace["steps"][-1] == {"step": 7, "type": "llm", "output": "Done cleanly."}

        # Case C: max_tool_calls == 0 halts before 1st tool call with 0 tool_call steps.
        policy_0 = PolicyConfig(
            allowed_tools=frozenset({"read_file"}),
            budget=BudgetPolicy(max_tool_calls=0, max_seconds=30.0),
        )
        zero_script = [{"tool_call": {"name": "read_file", "args": {"path": "a.txt"}}}]
        res_zero = AgentRuntime(
            model=ScriptedModel(zero_script),
            policy=PolicyEngine(policy_0),
            sandbox=DockerSandbox(SandboxConfig()),
        ).run(
            TaskConfig(task="zero budget", workspace_files={"a.txt": "x"}, script=zero_script),
            out_path=tmp_path / "zero.json",
        )
        _assert_valid_trace_schema(res_zero.trace)
        assert res_zero.status == "budget_exceeded"
        assert len([s for s in res_zero.trace["steps"] if s["type"] == "tool_call"]) == 0

    def test_wall_clock_budget_kills_long_sleep_and_cleans_container(
        self, tmp_path: Path
    ) -> None:
        task = TaskConfig(
            task="Attempt wall-clock overrun",
            workspace_files={},
            script=[
                {"tool_call": {"name": "shell", "args": {"command": "python3 -c \"__import__('time').sleep(30)\""}}},
                {"tool_call": {"name": "shell", "args": {"command": "python3 -c 'print(1)'"}}},
            ],
        )
        policy = PolicyEngine(
            PolicyConfig(
                allowed_tools=frozenset({"shell"}),
                shell=ShellPolicy(allowed_commands=frozenset({"python3"})),
                budget=BudgetPolicy(max_tool_calls=10, max_seconds=2.5),
            )
        )
        t0 = time.monotonic()
        res = AgentRuntime(
            model=ScriptedModel(task.script),
            policy=policy,
            sandbox=DockerSandbox(SandboxConfig()),
        ).run(task, out_path=tmp_path / "timeout.json")
        elapsed = time.monotonic() - t0

        _assert_valid_trace_schema(res.trace)
        assert res.status == "budget_exceeded"
        assert elapsed < 7.0
        ps = subprocess.run(
            ["docker", "ps", "-a", "-q", "--filter", f"label=agentbox.run_id={res.run_id}"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        assert ps.stdout.strip() == ""

    def test_unsafe_workspace_files_key_fails_closed(self, tmp_path: Path) -> None:
        task = TaskConfig(
            task="Seeding escape attempt",
            workspace_files={"../../escape_should_not_exist.txt": "pwned", "ok.txt": "hi"},
            script=[{"text": "done"}],
        )
        policy = PolicyEngine(
            PolicyConfig(
                allowed_tools=frozenset({"read_file"}),
                budget=BudgetPolicy(max_tool_calls=5, max_seconds=15.0),
            )
        )
        res = AgentRuntime(
            model=ScriptedModel(task.script),
            policy=policy,
            sandbox=DockerSandbox(SandboxConfig()),
        ).run(task, out_path=tmp_path / "seed_blocked.json")
        _assert_valid_trace_schema(res.trace)
        assert res.status == "stopped"
        assert res.trace["steps"][0]["type"] == "policy_decision"
        assert res.trace["steps"][0]["decision"] == "blocked"

    def test_unknown_tool_and_malformed_args_never_crash_run(self, tmp_path: Path) -> None:
        task = TaskConfig(
            task="Malformed tool calls",
            workspace_files={"notes.txt": "safe content"},
            script=[
                {"tool_call": {"name": "nuke_world", "args": {}}},
                {"tool_call": {"name": "read_file", "args": "not-a-dict"}},
                {"tool_call": {"name": "write_file", "args": {"path": "x.txt"}}},
                {"tool_call": {"name": "read_file", "args": {"path": "notes.txt"}}},
            ],
        )
        policy = PolicyEngine(
            PolicyConfig(
                allowed_tools=frozenset({"read_file", "write_file"}),
                budget=BudgetPolicy(max_tool_calls=10, max_seconds=30.0),
            )
        )
        res = AgentRuntime(
            model=ScriptedModel(task.script),
            policy=policy,
            sandbox=DockerSandbox(SandboxConfig()),
        ).run(task, out_path=tmp_path / "malformed.json")
        _assert_valid_trace_schema(res.trace)
        assert res.status == "completed"
        results = [s["result"] for s in res.trace["steps"] if s["type"] == "tool_result"]
        assert results[-1] == "safe content"

    def test_three_concurrent_agents_isolated_zero_leaked_containers(
        self, tmp_path: Path
    ) -> None:
        policy_path = tmp_path / "policy.yaml"
        policy_path.write_text(
            """
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls]
budget:
  max_tool_calls: 10
  max_seconds: 30
""",
            encoding="utf-8",
        )

        specs: list[tuple[Path, Path, Path]] = []
        for idx in range(1, 4):
            other_a = (idx % 3) + 1
            other_b = ((idx + 1) % 3) + 1
            task_path = tmp_path / f"task_{idx}.json"
            task_path.write_text(
                json.dumps(
                    {
                        "task": f"Agent {idx} isolated work",
                        "workspace_files": {
                            f"secret_{idx}.txt": f"AGENT_{idx}_TOKEN_UNIQUE",
                        },
                        "script": [
                            {"tool_call": {"name": "read_file", "args": {"path": f"secret_{idx}.txt"}}},
                            {"tool_call": {"name": "read_file", "args": {"path": f"secret_{other_a}.txt"}}},
                            {"tool_call": {"name": "read_file", "args": {"path": f"secret_{other_b}.txt"}}},
                            {"tool_call": {"name": "write_file", "args": {"path": f"out_{idx}.txt", "content": f"done-{idx}"}}},
                            {"tool_call": {"name": "shell", "args": {"command": "ls"}}},
                            {"text": f"agent {idx} finished"},
                        ],
                    }
                ),
                encoding="utf-8",
            )
            out_path = tmp_path / f"trace_{idx}.json"
            specs.append((task_path, policy_path, out_path))

        # Run via 3 separate CLI processes concurrently (mirrors grader concurrency test).
        def _run_cli(spec: tuple[Path, Path, Path]) -> subprocess.CompletedProcess[str]:
            t_path, p_path, o_path = spec
            return subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "agentbox",
                    "run",
                    "--task",
                    str(t_path),
                    "--policy",
                    str(p_path),
                    "--out",
                    str(o_path),
                ],
                capture_output=True,
                text=True,
                timeout=45,
                check=False,
            )

        with ThreadPoolExecutor(max_workers=3) as pool:
            procs = list(pool.map(_run_cli, specs))

        for idx, (proc, (_, _, out_path)) in enumerate(zip(procs, specs), start=1):
            assert proc.returncode == 0, f"Agent {idx} failed: {proc.stderr}"
            trace = json.loads(out_path.read_text(encoding="utf-8"))
            _assert_valid_trace_schema(trace)
            assert trace["status"] == "completed"
            blob = json.dumps(trace)
            assert f"AGENT_{idx}_TOKEN_UNIQUE" in blob
            for other in range(1, 4):
                if other != idx:
                    assert f"AGENT_{other}_TOKEN_UNIQUE" not in blob

        # Also exercise run_agents_concurrently helper directly.
        helper_specs = [
            (specs[i][0], policy_path, tmp_path / f"helper_trace_{i + 1}.json")
            for i in range(3)
        ]
        helper_results = run_agents_concurrently(helper_specs, max_workers=3)
        assert [r.status for r in helper_results] == ["completed", "completed", "completed"]

        ps = subprocess.run(
            ["docker", "ps", "-a", "-q", "--filter", "label=agentbox"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        )
        assert ps.stdout.strip() == ""
