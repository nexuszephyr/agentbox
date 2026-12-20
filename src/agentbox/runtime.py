"""Core AgentRuntime orchestration loop and multi-agent concurrent runner."""

from __future__ import annotations

import json
import signal
import threading
import time
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentbox.models import (
    ConversationEntry,
    ModelProvider,
    ScriptedModel,
    TextTurn,
    ToolCallTurn,
)
from agentbox.policy import BudgetTracker, PolicyEngine, load_policy
from agentbox.sandbox import (
    DockerSandbox,
    Sandbox,
    SandboxConfig,
    SandboxError,
    SandboxTimeoutError,
    UnsafePathError,
)
from agentbox.trace import RunStatus, TraceLogger


@dataclass(frozen=True)
class TaskConfig:
    """Parsed task.json input contract."""

    task: str
    workspace_files: dict[str, str]
    script: list[dict[str, Any]]


@dataclass(frozen=True)
class RunResult:
    """Outcome summary returned by AgentRuntime.run()."""

    run_id: str
    status: RunStatus
    trace: dict[str, Any]
    elapsed_seconds: float
    workspace_path: Path | None


def load_task(path: Path) -> TaskConfig:
    """Load and validate task.json from disk."""
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("task.json root must be a JSON object")
    task_text = raw.get("task", "")
    if not isinstance(task_text, str):
        raise ValueError("task.json 'task' field must be a string")

    ws_files = raw.get("workspace_files")
    if ws_files is None:
        ws_files = {}
    if not isinstance(ws_files, dict):
        raise ValueError("task.json 'workspace_files' field must be an object")

    script = raw.get("script")
    if script is None:
        script = []
    if not isinstance(script, list):
        raise ValueError("task.json 'script' field must be a list")

    return TaskConfig(
        task=task_text,
        workspace_files=ws_files,
        script=script,
    )


class AgentRuntime:
    """Executes one agent run across ModelProvider, PolicyEngine, Sandbox, and TraceLogger."""

    def __init__(
        self,
        model: ModelProvider,
        policy: PolicyEngine,
        sandbox: Sandbox,
        trace: TraceLogger | None = None,
    ) -> None:
        self._model = model
        self._policy = policy
        self._sandbox = sandbox
        self._trace = trace if trace is not None else TraceLogger()

    def _execute_allowed_tool(
        self,
        tool: str,
        args: dict[str, Any],
        parsed_argv: tuple[str, ...] | None,
        timeout: float,
    ) -> str:
        if tool == "read_file":
            return self._sandbox.read_file(args["path"], timeout=timeout)
        if tool == "write_file":
            return self._sandbox.write_file(args["path"], args["content"], timeout=timeout)
        if tool == "shell":
            if not parsed_argv:
                return "Error: missing validated shell command tokens"
            return self._sandbox.exec_shell(parsed_argv, timeout=timeout)
        return f"Error: unsupported tool '{tool}'"

    def run(
        self,
        task: TaskConfig,
        out_path: Path | None = None,
        start_monotonic: float | None = None,
    ) -> RunResult:
        """Run the agent to completion, budget exhaustion, or safe stop with guaranteed cleanup."""
        budget = BudgetTracker(
            self._policy.config.budget,
            start_monotonic=start_monotonic,
        )
        history: list[ConversationEntry] = [
            ConversationEntry(role="user", content=task.task),
        ]
        status: RunStatus = "error"
        extra_meta: dict[str, Any] = {}

        # Install temporary SIGTERM handler on main thread so forced stops still clean containers.
        prev_sigterm = None
        installed_sigterm = False
        if (
            hasattr(signal, "SIGTERM")
            and threading.current_thread() is threading.main_thread()
        ):
            def _handle_sigterm(signum: int, frame: Any) -> None:
                raise SystemExit(128 + signum)

            prev_sigterm = signal.getsignal(signal.SIGTERM)
            signal.signal(signal.SIGTERM, _handle_sigterm)
            installed_sigterm = True

        try:
            # Enforce wall-clock budget even before launching a container.
            initial_time_err = budget.check_time_budget()
            if initial_time_err is not None:
                self._trace.record_policy_decision("blocked", initial_time_err.reason)
                status = "budget_exceeded"
            else:
                try:
                    self._sandbox.start(
                        task.workspace_files,
                        timeout=budget.remaining_seconds(),
                    )
                except UnsafePathError as exc:
                    # Fail-closed when task.json attempts workspace_files key traversal.
                    self._trace.record_policy_decision(
                        "blocked", f"Blocked unsafe workspace_files path: {exc}"
                    )
                    status = "stopped"
                except SandboxTimeoutError as exc:
                    self._trace.record_policy_decision(
                        "blocked", f"Budget exceeded during sandbox startup: {exc}"
                    )
                    status = "budget_exceeded"
                else:
                    status = self._run_loop(budget, history)
        except Exception as exc:
            extra_meta["error"] = str(exc)
            status = "error"
        finally:
            if installed_sigterm:
                # Prevents a repeat SIGTERM from interrupting docker rm -f or workspace cleanup.
                signal.signal(signal.SIGTERM, signal.SIG_IGN)
            try:
                # Unconditionally destroy container and clean temporary workspace.
                self._sandbox.close()
            finally:
                if installed_sigterm and prev_sigterm is not None:
                    signal.signal(signal.SIGTERM, prev_sigterm)

        elapsed = budget.elapsed_seconds()
        if out_path is not None:
            trace_payload = self._trace.write_json(out_path, status=status, extra=extra_meta or None)
        else:
            trace_payload = self._trace.build_trace(status=status, extra=extra_meta or None)

        return RunResult(
            run_id=self._sandbox.run_id,
            status=status,
            trace=trace_payload,
            elapsed_seconds=elapsed,
            workspace_path=self._sandbox.workspace_path,
        )

    def _run_loop(
        self, budget: BudgetTracker, history: list[ConversationEntry]
    ) -> RunStatus:
        while True:
            time_err = budget.check_time_budget()
            if time_err is not None:
                self._trace.record_policy_decision("blocked", time_err.reason)
                return "budget_exceeded"

            turn = self._model.next_turn(history)
            if turn is None:
                return "completed"

            if isinstance(turn, TextTurn):
                self._trace.record_llm(turn.text)
                history.append(ConversationEntry(role="assistant", content=turn.text))
                continue

            if isinstance(turn, ToolCallTurn):
                # Check tool-call budget BEFORE emitting a tool_call step (prevents off-by-one overrun).
                call_err = budget.check_tool_call_budget(turn.name)
                if call_err is not None:
                    self._trace.record_policy_decision("blocked", call_err.reason)
                    return "budget_exceeded"

                time_err = budget.check_time_budget()
                if time_err is not None:
                    self._trace.record_policy_decision("blocked", time_err.reason)
                    return "budget_exceeded"

                # Count EVERY emitted tool call (allowed, blocked, and needs_approval).
                budget.record_tool_call()
                logged_args: dict[str, Any] = (
                    turn.args if isinstance(turn.args, dict) else {"_invalid_args": turn.args}
                )
                self._trace.record_tool_call(turn.name, logged_args)

                decision = self._policy.evaluate(turn.name, turn.args, budget.snapshot())
                self._trace.record_policy_decision(decision.decision, decision.reason)

                if decision.decision != "allowed":
                    prefix = (
                        "Needs approval: "
                        if decision.decision == "needs_approval"
                        else "Blocked: "
                    )
                    denial_msg = f"{prefix}{decision.reason}"
                    self._trace.record_tool_result(denial_msg)
                    history.append(
                        ConversationEntry(
                            role="tool",
                            content=denial_msg,
                            tool_name=turn.name,
                            tool_args=logged_args,
                        )
                    )
                    continue

                remaining = budget.remaining_seconds()
                if remaining <= 0:
                    self._trace.record_tool_result(
                        f"Error: wall-clock budget of {budget.budget.max_seconds}s exceeded before execution"
                    )
                    return "budget_exceeded"

                try:
                    tool_output = self._execute_allowed_tool(
                        turn.name,
                        turn.args,
                        decision.parsed_argv,
                        timeout=remaining,
                    )
                except SandboxTimeoutError:
                    timeout_msg = (
                        f"Error: tool execution timed out "
                        f"(wall-clock budget of {budget.budget.max_seconds}s exceeded)"
                    )
                    self._trace.record_tool_result(timeout_msg)
                    return "budget_exceeded"
                except SandboxError as exc:
                    # Failed tools return an error string and NEVER crash the runtime loop.
                    tool_output = f"Error: {exc}"

                self._trace.record_tool_result(tool_output)
                history.append(
                    ConversationEntry(
                        role="tool",
                        content=tool_output,
                        tool_name=turn.name,
                        tool_args=logged_args,
                    )
                )
            else:
                raise ValueError(f"Unsupported ModelTurn type: {type(turn).__name__}")


def run_agents_concurrently(
    specs: Sequence[tuple[Path, Path, Path]],
    max_workers: int | None = None,
) -> list[RunResult]:
    """Run multiple independent agents concurrently, each in its own container & workspace."""

    def _run_one(spec: tuple[Path, Path, Path]) -> RunResult:
        task_path, policy_path, out_path = spec
        start_ts = time.monotonic()
        task = load_task(task_path)
        policy_cfg = load_policy(policy_path)
        runtime = AgentRuntime(
            model=ScriptedModel(task.script),
            policy=PolicyEngine(policy_cfg),
            sandbox=DockerSandbox(SandboxConfig()),
        )
        return runtime.run(task, out_path=out_path, start_monotonic=start_ts)

    workers = max_workers or max(1, len(specs))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_run_one, specs))
