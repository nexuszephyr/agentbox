"""YAML policy loader, shell command sanitizer, budget tracker, and PolicyEngine."""

from __future__ import annotations

import math
import shlex
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Protocol

import yaml

from agentbox.sandbox import validate_workspace_relative_path

KNOWN_TOOLS: frozenset[str] = frozenset({"read_file", "write_file", "shell"})

# Ordered list of shell operators/metacharacters blocked before tokenization.
FORBIDDEN_SHELL_METACHARS: tuple[str, ...] = (
    "\x00",
    "\n",
    "\r",
    "$(",
    "`",
    ";",
    "&",
    "|",
    ">",
    "<",
)

DecisionKind = Literal["allowed", "blocked", "needs_approval"]


@dataclass(frozen=True)
class ShellPolicy:
    """Allowlist configuration for the `shell` tool."""

    allowed_commands: frozenset[str] = frozenset()


@dataclass(frozen=True)
class BudgetPolicy:
    """Hard tool-call and wall-clock budget limits for a single agent run."""

    max_tool_calls: int = 100
    max_seconds: float = 120.0


@dataclass(frozen=True)
class PolicyConfig:
    """Immutable parsed representation of policy.yaml with Day 3 extension storage."""

    allowed_tools: frozenset[str] = frozenset()
    shell: ShellPolicy = field(default_factory=ShellPolicy)
    require_approval: frozenset[str] = frozenset()
    budget: BudgetPolicy = field(default_factory=BudgetPolicy)
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyDecision:
    """Outcome of a single policy or budget check."""

    decision: DecisionKind
    reason: str
    parsed_argv: tuple[str, ...] | None = None


@dataclass(frozen=True)
class PolicyContext:
    """Per-call runtime snapshot passed into PolicyEngine and Day 3 PolicyRules."""

    tool_calls_used: int
    elapsed_seconds: float
    remaining_seconds: float
    extra: dict[str, Any] = field(default_factory=dict)


class PolicyRule(Protocol):
    """Day 3 extension hook: return blocked/needs_approval to restrict, or None/allowed to continue."""

    def check(
        self,
        tool: str,
        args: dict[str, Any],
        ctx: PolicyContext,
        config: PolicyConfig,
    ) -> PolicyDecision | None: ...


class ApprovalHandler(Protocol):
    """Day 3 extension hook for tools listed in tools.require_approval."""

    def request_approval(
        self, tool: str, args: dict[str, Any], ctx: PolicyContext
    ) -> tuple[bool, str]: ...


class NonInteractiveApprovalHandler:
    """Default fail-closed approval handler for non-interactive runs."""

    def request_approval(
        self, tool: str, args: dict[str, Any], ctx: PolicyContext
    ) -> tuple[bool, str]:
        # Prevents tools requiring human approval from ever executing unattended.
        return (
            False,
            f"Tool '{tool}' requires human approval (non-interactive run; not executed)",
        )


def _as_str_frozenset(raw: Any, field_name: str) -> frozenset[str]:
    if raw is None:
        return frozenset()
    if not isinstance(raw, list) or not all(isinstance(item, str) for item in raw):
        raise ValueError(f"Policy field '{field_name}' must be a list of strings")
    return frozenset(raw)


def _as_non_negative_int(raw: Any, default: int, field_name: str) -> int:
    if raw is None:
        return default
    # Rejects booleans (bool subclasses int in Python) and non-integers.
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"Policy field '{field_name}' must be an integer")
    return max(0, raw)


def _as_non_negative_float(raw: Any, default: float, field_name: str) -> float:
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"Policy field '{field_name}' must be a number")
    value = float(raw)
    # Prevents YAML .inf/.nan values from disabling wall-clock budget enforcement.
    if not math.isfinite(value):
        raise ValueError(f"Policy field '{field_name}' must be a finite number")
    return max(0.0, value)


def load_policy(path: Path) -> PolicyConfig:
    """Load and validate policy.yaml using yaml.safe_load with fail-closed defaults."""
    raw_text = path.read_text(encoding="utf-8")
    # Prevents arbitrary Python object deserialization via unsafe PyYAML loaders.
    data = yaml.safe_load(raw_text)
    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("Policy YAML root must be a mapping")

    raw_tools = data.get("tools")
    if raw_tools is None:
        raw_tools = {}
    if not isinstance(raw_tools, dict):
        raise ValueError("Policy section 'tools' must be a mapping")

    allowed_tools = _as_str_frozenset(raw_tools.get("allowed"), "tools.allowed")
    require_approval = _as_str_frozenset(
        raw_tools.get("require_approval"), "tools.require_approval"
    )

    raw_shell = raw_tools.get("shell")
    if raw_shell is None:
        raw_shell = {}
    if not isinstance(raw_shell, dict):
        raise ValueError("Policy section 'tools.shell' must be a mapping")
    allowed_commands = _as_str_frozenset(
        raw_shell.get("allowed_commands"), "tools.shell.allowed_commands"
    )

    raw_budget = data.get("budget")
    if raw_budget is None:
        raw_budget = {}
    if not isinstance(raw_budget, dict):
        raise ValueError("Policy section 'budget' must be a mapping")

    max_tool_calls = _as_non_negative_int(
        raw_budget.get("max_tool_calls"), 100, "budget.max_tool_calls"
    )
    max_seconds = _as_non_negative_float(
        raw_budget.get("max_seconds"), 120.0, "budget.max_seconds"
    )

    # Preserve unknown top-level and nested sections for Day 3 / forward compatibility.
    extra: dict[str, Any] = {
        k: v for k, v in data.items() if k not in {"tools", "budget"}
    }
    tools_extra = {
        k: v for k, v in raw_tools.items() if k not in {"allowed", "shell", "require_approval"}
    }
    shell_extra = {k: v for k, v in raw_shell.items() if k != "allowed_commands"}
    if shell_extra:
        tools_extra["shell"] = shell_extra
    if tools_extra:
        extra["tools"] = tools_extra
    budget_extra = {
        k: v for k, v in raw_budget.items() if k not in {"max_tool_calls", "max_seconds"}
    }
    if budget_extra:
        extra["budget"] = budget_extra

    return PolicyConfig(
        allowed_tools=allowed_tools,
        shell=ShellPolicy(allowed_commands=allowed_commands),
        require_approval=require_approval,
        budget=BudgetPolicy(max_tool_calls=max_tool_calls, max_seconds=max_seconds),
        extra=extra,
    )


def parse_and_validate_shell_command(
    command: Any, allowed_commands: frozenset[str]
) -> tuple[tuple[str, ...] | None, str | None]:
    """Validate and tokenize a shell command string without invoking any shell.

    Returns (argv_tuple, None) when allowed, or (None, reason) when blocked.
    """
    if not isinstance(command, str) or not command.strip():
        return None, "Shell 'command' must be a non-empty string"

    # Prevents shell injection, command chaining, pipes, redirection, backgrounding, and substitution.
    for metachar in FORBIDDEN_SHELL_METACHARS:
        if metachar in command:
            return None, f"Forbidden shell metacharacter or operator detected: {metachar!r}"

    try:
        tokens = shlex.split(command, posix=True)
    except ValueError as exc:
        return None, f"Malformed shell command syntax: {exc}"

    if not tokens:
        return None, "Shell command produced no executable tokens"

    base_cmd = tokens[0]
    # Prevents path-prefixed command bypasses (e.g., /bin/sh, ./ls) and basename spoofing.
    if "/" in base_cmd or "\\" in base_cmd:
        return None, f"Path-qualified command '{base_cmd}' is not permitted"
    # Prevents option-like tokens from being misinterpreted as docker exec flags.
    if base_cmd.startswith("-"):
        return None, f"Command name cannot start with '-': '{base_cmd}'"
    # Enforces strict exact-match allowlist against tools.shell.allowed_commands.
    if base_cmd not in allowed_commands:
        return None, f"Shell command '{base_cmd}' is not in allowed_commands"

    return tuple(tokens), None


class BudgetTracker:
    """Tracks per-run tool-call count and strict monotonic wall-clock deadline."""

    def __init__(
        self,
        budget: BudgetPolicy,
        start_monotonic: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._budget = budget
        self._clock = clock
        self._start = clock() if start_monotonic is None else start_monotonic
        self._deadline = self._start + budget.max_seconds
        self._tool_calls_used = 0

    @property
    def budget(self) -> BudgetPolicy:
        return self._budget

    @property
    def tool_calls_used(self) -> int:
        return self._tool_calls_used

    def elapsed_seconds(self) -> float:
        return max(0.0, self._clock() - self._start)

    def remaining_seconds(self) -> float:
        return max(0.0, self._deadline - self._clock())

    def check_time_budget(self) -> PolicyDecision | None:
        """Return blocking PolicyDecision when monotonic wall-clock deadline has passed."""
        # Enforces strict wall-clock max_seconds cap from run start.
        if self._budget.max_seconds <= 0 or self._clock() >= self._deadline:
            return PolicyDecision(
                decision="blocked",
                reason=(
                    f"Budget exceeded: wall-clock limit of {self._budget.max_seconds}s reached "
                    f"(elapsed {self.elapsed_seconds():.2f}s)"
                ),
            )
        return None

    def check_tool_call_budget(self, tool: str) -> PolicyDecision | None:
        """Return blocking PolicyDecision if another tool call would exceed max_tool_calls."""
        # Prevents exceeding max_tool_calls (counts allowed, blocked, and needs_approval calls).
        if self._tool_calls_used >= self._budget.max_tool_calls:
            return PolicyDecision(
                decision="blocked",
                reason=(
                    f"Budget exceeded: max_tool_calls ({self._budget.max_tool_calls}) reached "
                    f"before calling '{tool}'"
                ),
            )
        return None

    def record_tool_call(self) -> int:
        """Increment tool-call counter unconditionally for every emitted tool call."""
        self._tool_calls_used += 1
        return self._tool_calls_used

    def snapshot(self) -> PolicyContext:
        return PolicyContext(
            tool_calls_used=self._tool_calls_used,
            elapsed_seconds=self.elapsed_seconds(),
            remaining_seconds=self.remaining_seconds(),
        )


class PolicyEngine:
    """Stateless, code-enforced tool policy evaluator with Day 3 extension hooks."""

    def __init__(
        self,
        config: PolicyConfig,
        rules: Sequence[PolicyRule] = (),
        approval_handler: ApprovalHandler | None = None,
    ) -> None:
        self._config = config
        self._rules = tuple(rules)
        self._approval_handler: ApprovalHandler = (
            approval_handler if approval_handler is not None else NonInteractiveApprovalHandler()
        )

    @property
    def config(self) -> PolicyConfig:
        return self._config

    def evaluate(
        self, tool: str, args: Any, ctx: PolicyContext
    ) -> PolicyDecision:
        """Evaluate a tool call in strict precedence order: allowlist -> args -> rules -> approval."""
        # Rejects unknown tools even if a misconfigured YAML mentions them.
        if not isinstance(tool, str) or tool not in KNOWN_TOOLS:
            return PolicyDecision(
                decision="blocked",
                reason=f"Unknown tool '{tool}' is not supported",
            )
        # Enforces tools.allowed strictly in code before argument validation or approval.
        if tool not in self._config.allowed_tools:
            return PolicyDecision(
                decision="blocked",
                reason=f"Tool '{tool}' is not in tools.allowed",
            )
        if not isinstance(args, dict):
            return PolicyDecision(
                decision="blocked",
                reason=f"Arguments for tool '{tool}' must be a JSON object",
            )

        parsed_argv: tuple[str, ...] | None = None

        if tool == "read_file":
            path_err = validate_workspace_relative_path(args.get("path"))
            # Prevents obvious traversal, null bytes, and absolute paths at the policy layer.
            if path_err is not None:
                return PolicyDecision(
                    decision="blocked",
                    reason=f"Invalid read_file 'path': {path_err}",
                )
        elif tool == "write_file":
            path_err = validate_workspace_relative_path(args.get("path"))
            # Prevents obvious traversal, null bytes, and absolute paths at the policy layer.
            if path_err is not None:
                return PolicyDecision(
                    decision="blocked",
                    reason=f"Invalid write_file 'path': {path_err}",
                )
            if not isinstance(args.get("content"), str):
                return PolicyDecision(
                    decision="blocked",
                    reason="Invalid write_file 'content': must be a string",
                )
        elif tool == "shell":
            argv, shell_err = parse_and_validate_shell_command(
                args.get("command"),
                self._config.shell.allowed_commands,
            )
            if shell_err is not None or argv is None:
                return PolicyDecision(
                    decision="blocked",
                    reason=shell_err or "Shell command rejected by policy",
                )
            parsed_argv = argv

        # Run registered Day 3 PolicyRule extensions before approval.
        # Only restrictive decisions short-circuit so one rule cannot bypass later deny rules or require_approval.
        for rule in self._rules:
            override = rule.check(tool, args, ctx, self._config)
            if override is not None and override.decision != "allowed":
                return PolicyDecision(
                    decision=override.decision,
                    reason=override.reason,
                    parsed_argv=None,
                )

        # Enforces tools.require_approval; non-interactive default never executes.
        if tool in self._config.require_approval:
            approved, approval_reason = self._approval_handler.request_approval(
                tool, args, ctx
            )
            if not approved:
                return PolicyDecision(
                    decision="needs_approval",
                    reason=approval_reason,
                    parsed_argv=None,
                )
            return PolicyDecision(
                decision="allowed",
                reason=approval_reason,
                parsed_argv=parsed_argv,
            )

        return PolicyDecision(
            decision="allowed",
            reason=f"Tool '{tool}' allowed by policy",
            parsed_argv=parsed_argv,
        )
