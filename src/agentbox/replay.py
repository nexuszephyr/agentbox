"""Deterministic offline Policy Replay & What-If Diff over saved trace.json files."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agentbox.policy import (
    BudgetTracker,
    PolicyConfig,
    PolicyEngine,
    PolicyRule,
    load_policy,
)

MAX_TRACE_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class ReplayStepDiff:
    """Comparison of one historical tool call's original vs. replayed policy decision."""

    step: int
    tool: str
    args: dict[str, Any]
    original_decision: str
    original_reason: str
    replayed_decision: str
    replayed_reason: str
    changed: bool


@dataclass(frozen=True)
class ReplayReport:
    """Structured summary of replaying a saved trace under a candidate policy.yaml."""

    trace_path: str
    policy_path: str
    original_status: str
    replayed_status: str
    total_tool_calls: int
    unchanged_count: int
    changed_count: int
    newly_blocked_count: int
    newly_requires_approval_count: int
    newly_allowed_count: int
    budget_halted_at_step: int | None
    diffs: list[ReplayStepDiff]


def _read_trace_json_bounded(trace_path: Path) -> dict[str, Any]:
    """Read and validate a trace.json file with an upper byte bound."""
    if not trace_path.is_file():
        raise ValueError(f"Trace file does not exist: {trace_path}")
    # Prevents host memory exhaustion when loading oversized/crafted trace files.
    size = trace_path.stat().st_size
    if size > MAX_TRACE_BYTES:
        raise ValueError(
            f"Trace file exceeds maximum supported size of {MAX_TRACE_BYTES} bytes"
        )
    data = json.loads(trace_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("trace.json root must be a JSON object")
    steps = data.get("steps")
    if not isinstance(steps, list):
        raise ValueError("trace.json 'steps' field must be a list")
    return data


def _extract_tool_call_pairs(
    steps: list[Any],
) -> list[tuple[int, str, Any, str, str]]:
    """Pair each tool_call step with its immediately following policy_decision step if present."""
    pairs: list[tuple[int, str, Any, str, str]] = []
    idx = 0
    while idx < len(steps):
        entry = steps[idx]
        if isinstance(entry, dict) and entry.get("type") == "tool_call":
            step_num = int(entry.get("step", idx + 1))
            tool = str(entry.get("tool", ""))
            args = entry.get("args", {})
            orig_dec = "unknown"
            orig_reason = ""
            if idx + 1 < len(steps):
                nxt = steps[idx + 1]
                if isinstance(nxt, dict) and nxt.get("type") == "policy_decision":
                    orig_dec = str(nxt.get("decision", "unknown"))
                    orig_reason = str(nxt.get("reason", ""))
            pairs.append((step_num, tool, args, orig_dec, orig_reason))
        idx += 1
    return pairs


def replay_trace(
    trace: dict[str, Any],
    policy_config: PolicyConfig,
    *,
    trace_path: str = "<memory>",
    policy_path: str = "<memory>",
    rules: Sequence[PolicyRule] = (),
) -> ReplayReport:
    """Deterministically replay recorded tool calls through PolicyEngine & BudgetTracker.

    Note: Replay evaluates recorded calls offline without spawning containers or
    re-querying a real LLM; it identifies the exact first policy divergence and
    per-call impact under the candidate policy.
    """
    if not isinstance(trace, dict) or not isinstance(trace.get("steps"), list):
        raise ValueError("Invalid trace object: expected dict with 'steps' list")

    original_status = str(trace.get("status", "unknown"))
    engine = PolicyEngine(policy_config, rules=rules)
    # Deterministic monotonic clock (0.0s) keeps offline replay 100% reproducible.
    budget = BudgetTracker(
        policy_config.budget,
        start_monotonic=0.0,
        clock=lambda: 0.0,
    )

    pairs = _extract_tool_call_pairs(trace["steps"])
    diffs: list[ReplayStepDiff] = []

    unchanged = 0
    changed = 0
    newly_blocked = 0
    newly_requires_approval = 0
    newly_allowed = 0
    budget_halted_at: int | None = None

    time_zero_err = budget.check_time_budget()

    for step_num, tool, raw_args, orig_dec, orig_reason in pairs:
        logged_args: dict[str, Any] = (
            raw_args if isinstance(raw_args, dict) else {"_invalid_args": raw_args}
        )

        if time_zero_err is not None:
            if budget_halted_at is None:
                budget_halted_at = step_num
            rep_dec = "budget_exceeded"
            rep_reason = time_zero_err.reason
        elif budget_halted_at is not None:
            rep_dec = "budget_exceeded"
            rep_reason = (
                f"Run already halted on budget at step {budget_halted_at} "
                f"(max_tool_calls={policy_config.budget.max_tool_calls})"
            )
        else:
            # Mirror AgentRuntime: check tool-call budget BEFORE recording/evaluating the call.
            call_err = budget.check_tool_call_budget(tool)
            if call_err is not None:
                budget_halted_at = step_num
                rep_dec = "budget_exceeded"
                rep_reason = call_err.reason
            else:
                # Unconditionally count every emitted tool call (allowed, blocked, needs_approval).
                budget.record_tool_call()
                decision = engine.evaluate(tool, raw_args, budget.snapshot())
                rep_dec = decision.decision
                rep_reason = decision.reason

        is_changed = orig_dec != rep_dec
        if is_changed:
            changed += 1
            if orig_dec == "allowed" and rep_dec in {"blocked", "budget_exceeded"}:
                newly_blocked += 1
            elif orig_dec == "allowed" and rep_dec == "needs_approval":
                newly_requires_approval += 1
            elif orig_dec in {"blocked", "needs_approval"} and rep_dec == "allowed":
                newly_allowed += 1
        else:
            unchanged += 1

        diffs.append(
            ReplayStepDiff(
                step=step_num,
                tool=tool,
                args=logged_args,
                original_decision=orig_dec,
                original_reason=orig_reason,
                replayed_decision=rep_dec,
                replayed_reason=rep_reason,
                changed=is_changed,
            )
        )

    if budget_halted_at is not None or time_zero_err is not None:
        replayed_status = "budget_exceeded"
    elif original_status in {"completed", "stopped", "budget_exceeded"}:
        replayed_status = "completed"
    else:
        replayed_status = original_status

    return ReplayReport(
        trace_path=trace_path,
        policy_path=policy_path,
        original_status=original_status,
        replayed_status=replayed_status,
        total_tool_calls=len(diffs),
        unchanged_count=unchanged,
        changed_count=changed,
        newly_blocked_count=newly_blocked,
        newly_requires_approval_count=newly_requires_approval,
        newly_allowed_count=newly_allowed,
        budget_halted_at_step=budget_halted_at,
        diffs=diffs,
    )


def _write_json_atomic(out_path: Path, payload: dict[str, Any]) -> None:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
    try:
        tmp_path.write_text(json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8")
        os.replace(tmp_path, out_path)
    except BaseException:
        # Prevents orphaned temporary files if write or os.replace fails.
        tmp_path.unlink(missing_ok=True)
        raise


def replay_trace_file(
    trace_path: Path,
    policy_path: Path,
    out_path: Path | None = None,
) -> ReplayReport:
    """Load trace.json and policy.yaml from disk, replay deterministically, and optionally save JSON."""
    trace = _read_trace_json_bounded(trace_path)
    policy_config = load_policy(policy_path)
    report = replay_trace(
        trace,
        policy_config,
        trace_path=str(trace_path),
        policy_path=str(policy_path),
    )
    if out_path is not None:
        _write_json_atomic(out_path, asdict(report))
    return report


def format_replay_summary(report: ReplayReport) -> str:
    """Format a concise human-readable terminal summary of policy replay diffs."""
    lines = [
        "=== Policy Replay Summary ===",
        f"Trace:  {report.trace_path} (original status: {report.original_status})",
        f"Policy: {report.policy_path} (replayed status: {report.replayed_status})",
        (
            f"Tool calls: {report.total_tool_calls} total | "
            f"{report.unchanged_count} unchanged | {report.changed_count} changed "
            f"(newly blocked: {report.newly_blocked_count}, "
            f"newly needs_approval: {report.newly_requires_approval_count}, "
            f"newly allowed: {report.newly_allowed_count})"
        ),
    ]
    if report.budget_halted_at_step is not None:
        lines.append(f"Budget halt: would stop at step #{report.budget_halted_at_step}")

    changed_diffs = [d for d in report.diffs if d.changed]
    if not changed_diffs:
        lines.append("Changes: none (all tool call decisions identical under new policy)")
    else:
        lines.append("Decision flips:")
        for d in changed_diffs:
            lines.append(
                f"  - step #{d.step} [{d.tool}]: "
                f"{d.original_decision} -> {d.replayed_decision} ({d.replayed_reason})"
            )
    return "\n".join(lines)
