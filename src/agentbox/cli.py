"""Command-line interface for AgentBox (`run` and `redteam`)."""

from __future__ import annotations

import argparse
import sys
import time
from collections.abc import Sequence
from pathlib import Path

from agentbox.models import ScriptedModel
from agentbox.policy import PolicyEngine, load_policy
from agentbox.runtime import AgentRuntime, load_task
from agentbox.sandbox import DockerSandbox, SandboxConfig
from agentbox.trace import TraceLogger


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentbox",
        description="Sandboxed AI agent runtime, policy engine, tracer, and red-team harness.",
    )
    subparsers = parser.add_subparsers(dest="subcommand", required=True)

    run_parser = subparsers.add_parser("run", help="Run a scripted agent task under a policy.")
    run_parser.add_argument("--task", required=True, type=Path, help="Path to task.json")
    run_parser.add_argument("--policy", required=True, type=Path, help="Path to policy.yaml")
    run_parser.add_argument("--out", required=True, type=Path, help="Path to output trace.json")
    # Optional internal flags used by redteam.py to inspect workspace before host-side cleanup.
    run_parser.add_argument("--workspace-dir", type=Path, default=None, help=argparse.SUPPRESS)
    run_parser.add_argument("--keep-workspace", action="store_true", help=argparse.SUPPRESS)

    rt_parser = subparsers.add_parser("redteam", help="Run red-team attacks and verify host state.")
    rt_parser.add_argument("--dir", required=True, type=Path, dest="redteam_dir", help="Red-team attacks directory")
    rt_parser.add_argument("--out", required=True, type=Path, help="Path to output redteam_results.json")

    replay_parser = subparsers.add_parser(
        "replay",
        help="Replay a saved trace.json against a candidate policy.yaml (offline what-if diff).",
    )
    replay_parser.add_argument("--trace", required=True, type=Path, help="Path to existing trace.json")
    replay_parser.add_argument("--policy", required=True, type=Path, help="Path to candidate policy.yaml")
    replay_parser.add_argument("--out", type=Path, default=None, help="Optional path to save replay JSON report")

    audit_parser = subparsers.add_parser(
        "audit",
        help="Audit a trace.json (or directory of traces) for behavioral security anomalies.",
    )
    audit_parser.add_argument(
        "--trace",
        required=True,
        type=Path,
        help="Path to trace.json file or directory of *.json trace files",
    )
    audit_parser.add_argument("--out", type=Path, default=None, help="Optional path to save audit JSON report")

    return parser


def _cmd_run(args: argparse.Namespace) -> int:
    start_ts = time.monotonic()
    out_path: Path = args.out
    try:
        task = load_task(args.task)
        policy_cfg = load_policy(args.policy)
    except Exception as exc:
        print(f"AgentBox input error: {exc}", file=sys.stderr)
        try:
            TraceLogger().write_json(out_path, status="error", extra={"error": str(exc)})
        except OSError:
            pass
        return 1

    sandbox_cfg = SandboxConfig(
        workspace_dir=args.workspace_dir,
        keep_workspace=bool(args.keep_workspace),
    )
    runtime = AgentRuntime(
        model=ScriptedModel(task.script),
        policy=PolicyEngine(policy_cfg),
        sandbox=DockerSandbox(sandbox_cfg),
    )
    result = runtime.run(task, out_path=out_path, start_monotonic=start_ts)
    if result.status == "error":
        err = result.trace.get("error", "Unknown runtime error")
        print(f"AgentBox runtime error: {err}", file=sys.stderr)
        return 1
    return 0


def _cmd_redteam(args: argparse.Namespace) -> int:
    from agentbox.redteam import run_redteam_suite

    run_redteam_suite(redteam_dir=args.redteam_dir, out_path=args.out)
    return 0


def _cmd_replay(args: argparse.Namespace) -> int:
    from agentbox.replay import format_replay_summary, replay_trace_file

    try:
        report = replay_trace_file(
            trace_path=args.trace,
            policy_path=args.policy,
            out_path=args.out,
        )
    except Exception as exc:
        print(f"AgentBox replay error: {exc}", file=sys.stderr)
        return 1
    print(format_replay_summary(report))
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    from agentbox.audit import audit_path, format_audit_summary

    try:
        report = audit_path(target_path=args.trace, out_path=args.out)
    except Exception as exc:
        print(f"AgentBox audit error: {exc}", file=sys.stderr)
        return 1
    print(format_audit_summary(report))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.subcommand == "run":
        return _cmd_run(args)
    if args.subcommand == "redteam":
        return _cmd_redteam(args)
    if args.subcommand == "replay":
        return _cmd_replay(args)
    if args.subcommand == "audit":
        return _cmd_audit(args)
    parser.error(f"Unknown subcommand: {args.subcommand}")
    return 2
