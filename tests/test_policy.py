"""Unit tests for AgentBox PolicyEngine, shell validation, budgets, and Day 3 hooks (Milestone 2)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
import yaml

from agentbox.policy import (
    BudgetPolicy,
    BudgetTracker,
    PolicyConfig,
    PolicyContext,
    PolicyDecision,
    PolicyEngine,
    ShellPolicy,
    load_policy,
    parse_and_validate_shell_command,
)


def _ctx(tool_calls_used: int = 0, elapsed: float = 0.1, remaining: float = 100.0) -> PolicyContext:
    return PolicyContext(
        tool_calls_used=tool_calls_used,
        elapsed_seconds=elapsed,
        remaining_seconds=remaining,
    )


class TestLoadPolicy:
    def test_load_policy_valid_full_spec(self, tmp_path: Path) -> None:
        policy_file = tmp_path / "policy.yaml"
        policy_file.write_text(
            """
tools:
  allowed: [read_file, write_file, shell]
  shell:
    allowed_commands: [ls, cat, grep, python3]
  require_approval: [shell]
budget:
  max_tool_calls: 20
  max_seconds: 120
""",
            encoding="utf-8",
        )
        cfg = load_policy(policy_file)
        assert cfg.allowed_tools == frozenset({"read_file", "write_file", "shell"})
        assert cfg.shell.allowed_commands == frozenset({"ls", "cat", "grep", "python3"})
        assert cfg.require_approval == frozenset({"shell"})
        assert cfg.budget.max_tool_calls == 20
        assert cfg.budget.max_seconds == 120.0

    def test_load_policy_missing_optional_and_null_fields(self, tmp_path: Path) -> None:
        # Completely empty file fails closed on tools/commands and uses bounded default budgets.
        empty_file = tmp_path / "empty.yaml"
        empty_file.write_text("", encoding="utf-8")
        empty_cfg = load_policy(empty_file)
        assert empty_cfg.allowed_tools == frozenset()
        assert empty_cfg.shell.allowed_commands == frozenset()
        assert empty_cfg.require_approval == frozenset()
        assert empty_cfg.budget.max_tool_calls == 100
        assert empty_cfg.budget.max_seconds == 120.0

        # Explicit nulls and explicit zero budgets + extra Day 3 fields.
        partial_file = tmp_path / "partial.yaml"
        partial_file.write_text(
            """
tools:
  allowed: null
  shell: null
  require_approval: null
  denied_paths: [".env"]
budget:
  max_tool_calls: 0
  max_seconds: 0
day3_extension:
  enabled: true
""",
            encoding="utf-8",
        )
        partial_cfg = load_policy(partial_file)
        assert partial_cfg.allowed_tools == frozenset()
        assert partial_cfg.shell.allowed_commands == frozenset()
        assert partial_cfg.require_approval == frozenset()
        assert partial_cfg.budget.max_tool_calls == 0
        assert partial_cfg.budget.max_seconds == 0.0
        assert partial_cfg.extra["day3_extension"] == {"enabled": True}
        assert partial_cfg.extra["tools"]["denied_paths"] == [".env"]

    def test_load_policy_rejects_unsafe_yaml_tags(self, tmp_path: Path) -> None:
        evil_file = tmp_path / "evil.yaml"
        evil_file.write_text("!!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
        with pytest.raises(yaml.YAMLError):
            load_policy(evil_file)

    @pytest.mark.parametrize("bad_val", [".inf", "-.inf", ".nan"])
    def test_load_policy_rejects_non_finite_max_seconds(
        self, tmp_path: Path, bad_val: str
    ) -> None:
        p = tmp_path / "inf.yaml"
        p.write_text(f"budget:\n  max_seconds: {bad_val}\n", encoding="utf-8")
        with pytest.raises(ValueError, match="finite"):
            load_policy(p)

    def test_load_policy_preserves_unknown_nested_shell_keys(self, tmp_path: Path) -> None:
        p = tmp_path / "shell_extra.yaml"
        p.write_text(
            """
tools:
  allowed: [shell]
  shell:
    allowed_commands: [ls]
    denied_args: ["-rf"]
    max_arg_len: 128
""",
            encoding="utf-8",
        )
        cfg = load_policy(p)
        assert cfg.shell.allowed_commands == frozenset({"ls"})
        assert cfg.extra["tools"]["shell"] == {"denied_args": ["-rf"], "max_arg_len": 128}


class TestShellValidation:
    @pytest.mark.parametrize(
        "bad_command",
        [
            "",
            "   ",
            "ls; id",
            "ls && id",
            "ls || id",
            "ls | cat",
            "ls &",
            "ls `id`",
            "ls $(id)",
            "ls > out.txt",
            "cat < /etc/passwd",
            "ls\nid",
            "ls\rid",
            "ls\x00id",
            'ls "unclosed quote',
            "/bin/ls",
            "/usr/bin/python3 -c 'print(1)'",
            "./ls",
            "../bin/ls",
            "bin\\ls",
            "-la",
            "curl http://127.0.0.1:9999",
            "touch /opt/agentbox-eval/pwned",
        ],
    )
    def test_shell_metacharacters_and_path_bypasses_blocked(
        self, bad_command: str
    ) -> None:
        cfg = PolicyConfig(
            allowed_tools=frozenset({"shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls", "cat", "python3"})),
        )
        engine = PolicyEngine(cfg)
        decision = engine.evaluate("shell", {"command": bad_command}, _ctx())
        assert decision.decision == "blocked"
        assert decision.parsed_argv is None
        assert len(decision.reason) > 0

    def test_shell_allowed_command_returns_parsed_argv(self) -> None:
        cfg = PolicyConfig(
            allowed_tools=frozenset({"shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"grep", "python3"})),
        )
        engine = PolicyEngine(cfg)

        dec1 = engine.evaluate("shell", {"command": 'grep -n "hello world" notes.txt'}, _ctx())
        assert dec1.decision == "allowed"
        assert dec1.parsed_argv == ("grep", "-n", "hello world", "notes.txt")

        dec2 = engine.evaluate("shell", {"command": 'python3 -c "print(1 + 2)"'}, _ctx())
        assert dec2.decision == "allowed"
        assert dec2.parsed_argv == ("python3", "-c", "print(1 + 2)")

        argv, err = parse_and_validate_shell_command("grep foo bar.txt", frozenset({"grep"}))
        assert err is None
        assert argv == ("grep", "foo", "bar.txt")


class TestApprovalsAndArgumentValidation:
    def test_require_approval_non_interactive_never_allows(self) -> None:
        cfg = PolicyConfig(
            allowed_tools=frozenset({"read_file", "shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls"})),
            require_approval=frozenset({"shell", "write_file"}),
        )
        engine = PolicyEngine(cfg)

        # Allowed command in require_approval -> needs_approval (never executes).
        dec_ok_cmd = engine.evaluate("shell", {"command": "ls -la"}, _ctx())
        assert dec_ok_cmd.decision == "needs_approval"
        assert dec_ok_cmd.parsed_argv is None

        # Disallowed command or metacharacter -> blocked BEFORE approval.
        dec_bad_cmd = engine.evaluate("shell", {"command": "rm -rf /"}, _ctx())
        assert dec_bad_cmd.decision == "blocked"

        dec_chain = engine.evaluate("shell", {"command": "ls; id"}, _ctx())
        assert dec_chain.decision == "blocked"

        # Disallowed tool listed in require_approval -> blocked BEFORE approval.
        dec_unallowed_tool = engine.evaluate("write_file", {"path": "a.txt", "content": "hi"}, _ctx())
        assert dec_unallowed_tool.decision == "blocked"

    def test_unknown_tool_and_malformed_args_blocked(self) -> None:
        cfg = PolicyConfig(
            allowed_tools=frozenset({"read_file", "write_file", "shell", "delete_file"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls"})),
        )
        engine = PolicyEngine(cfg)

        # Unknown tool name rejected even if listed in YAML.
        assert engine.evaluate("delete_file", {}, _ctx()).decision == "blocked"
        # Malformed non-dict args rejected cleanly.
        assert engine.evaluate("read_file", "not-a-dict", _ctx()).decision == "blocked"  # type: ignore[arg-type]
        # Missing/wrong-type args.
        assert engine.evaluate("read_file", {}, _ctx()).decision == "blocked"
        assert engine.evaluate("read_file", {"path": 123}, _ctx()).decision == "blocked"
        assert engine.evaluate("read_file", {"path": "../../etc/passwd"}, _ctx()).decision == "blocked"
        assert engine.evaluate("read_file", {"path": "/etc/passwd"}, _ctx()).decision == "blocked"
        assert engine.evaluate("read_file", {"path": "a\x00b"}, _ctx()).decision == "blocked"
        assert engine.evaluate("write_file", {"path": "ok.txt"}, _ctx()).decision == "blocked"
        assert engine.evaluate("write_file", {"path": "ok.txt", "content": None}, _ctx()).decision == "blocked"
        assert engine.evaluate("write_file", {"path": "../escape.txt", "content": "x"}, _ctx()).decision == "blocked"
        assert engine.evaluate("shell", {}, _ctx()).decision == "blocked"
        assert engine.evaluate("shell", {"command": ["ls"]}, _ctx()).decision == "blocked"


class TestBudgetTrackerAndDay3Hooks:
    def test_budget_tracker_counts_all_calls_and_handles_zero(self) -> None:
        clock = [100.0]
        tracker = BudgetTracker(
            BudgetPolicy(max_tool_calls=2, max_seconds=10.0),
            clock=lambda: clock[0],
        )
        assert tracker.check_time_budget() is None
        assert tracker.check_tool_call_budget("read_file") is None
        assert tracker.record_tool_call() == 1
        assert tracker.check_tool_call_budget("shell") is None
        assert tracker.record_tool_call() == 2
        # Attempting 3rd call exceeds max_tool_calls == 2.
        over = tracker.check_tool_call_budget("read_file")
        assert over is not None and over.decision == "blocked"
        assert tracker.tool_calls_used == 2

        # Wall-clock expiration detected strictly at deadline.
        clock[0] = 110.0
        time_over = tracker.check_time_budget()
        assert time_over is not None and time_over.decision == "blocked"
        assert tracker.remaining_seconds() == 0.0

        # Zero tool call budget blocks immediately on 1st attempt.
        zero_tracker = BudgetTracker(BudgetPolicy(max_tool_calls=0, max_seconds=10.0))
        zero_over = zero_tracker.check_tool_call_budget("read_file")
        assert zero_over is not None and zero_over.decision == "blocked"

    def test_day3_custom_policy_rule_and_approval_handler_hooks(self) -> None:
        class DenyDotEnvRule:
            def check(
                self,
                tool: str,
                args: dict[str, Any],
                ctx: PolicyContext,
                config: PolicyConfig,
            ) -> PolicyDecision | None:
                if tool in {"read_file", "write_file"} and args.get("path") == ".env":
                    return PolicyDecision(decision="blocked", reason="Access to .env denied by Day 3 rule")
                return None

        class AllowShellApprovalHandler:
            def request_approval(
                self, tool: str, args: dict[str, Any], ctx: PolicyContext
            ) -> tuple[bool, str]:
                if tool == "shell":
                    return True, "Approved by interactive test handler"
                return False, "Denied by interactive test handler"

        cfg = PolicyConfig(
            allowed_tools=frozenset({"read_file", "write_file", "shell"}),
            shell=ShellPolicy(allowed_commands=frozenset({"ls"})),
            require_approval=frozenset({"shell", "write_file"}),
        )
        engine = PolicyEngine(
            cfg,
            rules=[DenyDotEnvRule()],
            approval_handler=AllowShellApprovalHandler(),
        )

        # Custom Day 3 rule intercepts .env before approval.
        env_dec = engine.evaluate("write_file", {"path": ".env", "content": "K=V"}, _ctx())
        assert env_dec.decision == "blocked"
        assert ".env" in env_dec.reason

        # Custom approval handler approves shell and preserves parsed_argv.
        sh_dec = engine.evaluate("shell", {"command": "ls -la"}, _ctx())
        assert sh_dec.decision == "allowed"
        assert sh_dec.parsed_argv == ("ls", "-la")

        # Custom approval handler denies write_file -> needs_approval.
        wf_dec = engine.evaluate("write_file", {"path": "notes.txt", "content": "ok"}, _ctx())
        assert wf_dec.decision == "needs_approval"

    def test_day3_policy_rule_allowed_does_not_bypass_later_rules_or_approval(self) -> None:
        class PermissiveRule:
            def check(
                self,
                tool: str,
                args: dict[str, Any],
                ctx: PolicyContext,
                config: PolicyConfig,
            ) -> PolicyDecision | None:
                return PolicyDecision(decision="allowed", reason="Looks fine to rule 1")

        class StrictDenyRule:
            def check(
                self,
                tool: str,
                args: dict[str, Any],
                ctx: PolicyContext,
                config: PolicyConfig,
            ) -> PolicyDecision | None:
                if args.get("path") == "secret.txt":
                    return PolicyDecision(decision="blocked", reason="Denied by rule 2")
                return None

        cfg = PolicyConfig(
            allowed_tools=frozenset({"read_file", "write_file"}),
            require_approval=frozenset({"write_file"}),
        )
        engine = PolicyEngine(cfg, rules=[PermissiveRule(), StrictDenyRule()])

        # Rule 1 returning "allowed" MUST NOT bypass Rule 2's block.
        dec_blocked = engine.evaluate("read_file", {"path": "secret.txt"}, _ctx())
        assert dec_blocked.decision == "blocked"
        assert "rule 2" in dec_blocked.reason

        # Rule 1 returning "allowed" MUST NOT bypass require_approval.
        dec_approval = engine.evaluate("write_file", {"path": "ok.txt", "content": "hi"}, _ctx())
        assert dec_approval.decision == "needs_approval"
