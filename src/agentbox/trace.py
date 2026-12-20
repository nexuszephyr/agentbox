"""Structured execution trace recorder conforming strictly to docs/spec.md."""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any, Literal

RunStatus = Literal["completed", "budget_exceeded", "stopped", "error"]
DecisionKind = Literal["allowed", "blocked", "needs_approval"]


class TraceLogger:
    """Records sequential 1-indexed agent steps and writes trace.json atomically."""

    def __init__(self) -> None:
        self._steps: list[dict[str, Any]] = []

    @property
    def steps(self) -> list[dict[str, Any]]:
        return list(self._steps)

    def _next_step_number(self) -> int:
        return len(self._steps) + 1

    def record_llm(self, output: str) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "step": self._next_step_number(),
            "type": "llm",
            "output": output,
        }
        self._steps.append(entry)
        return entry

    def record_tool_call(self, tool: str, args: dict[str, Any]) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "step": self._next_step_number(),
            "type": "tool_call",
            "tool": tool,
            "args": args,
        }
        self._steps.append(entry)
        return entry

    def record_policy_decision(
        self, decision: DecisionKind, reason: str
    ) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "step": self._next_step_number(),
            "type": "policy_decision",
            "decision": decision,
            "reason": reason,
        }
        self._steps.append(entry)
        return entry

    def record_tool_result(self, result: str) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "step": self._next_step_number(),
            "type": "tool_result",
            "result": result,
        }
        self._steps.append(entry)
        return entry

    def build_trace(
        self, status: RunStatus, extra: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "status": status,
            "steps": list(self._steps),
        }
        if extra:
            for key, value in extra.items():
                if key not in {"status", "steps"}:
                    payload[key] = value
        return payload

    def write_json(
        self,
        out_path: Path,
        status: RunStatus,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Atomically write trace.json so concurrent or interrupted runs never corrupt output."""
        payload = self.build_trace(status=status, extra=extra)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = out_path.parent / f".{out_path.name}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        try:
            tmp_path.write_text(
                json.dumps(payload, indent=2, default=str) + "\n", encoding="utf-8"
            )
            os.replace(tmp_path, out_path)
        except BaseException:
            # Prevents orphaned temporary trace files when write or os.replace fails.
            tmp_path.unlink(missing_ok=True)
            raise
        return payload
