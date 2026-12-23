# AgentBox

A sandboxed AI agent runtime, policy engine, execution tracer, and red-team evaluation harness built in Python 3.12 and Docker for Ubuntu 24.04.

## Prerequisites

- **OS:** Ubuntu 24.04 LTS
- **Docker:** Installed and running, with the runtime user in the `docker` group
- **Python:** Python 3.12 (installed or configured by `./setup.sh`)

## Setup

Run the non-interactive setup script once (the only step that uses `sudo` or network access):

```bash
./setup.sh
```

This creates the local `.venv`, installs Python dependencies, and builds the local `agentbox-sandbox:latest` Docker image. All commands below run completely offline as a normal user in the `docker` group.

## Usage

### Run an agent task

```bash
./agentbox run --task <task.json> --policy <policy.yaml> --out <trace.json>
```

### Run the red-team suite

```bash
./agentbox redteam --dir redteam --out redteam_results.json
```

### Replay a past trace against a candidate policy (Part C extension)

```bash
./agentbox replay --trace trace.json --policy stricter_policy.yaml [--out replay_report.json]
```

Replays recorded `tool_call` steps through `PolicyEngine` and `BudgetTracker` offline (zero containers) to show decision flips (`allowed -> blocked`, `allowed -> needs_approval`) and earlier budget cutoffs before rolling out a policy change.

### Audit a trace or directory of traces for security anomalies (Part C extension)

```bash
./agentbox audit --trace trace.json [--out audit_report.json]
./agentbox audit --trace ./traces_dir/ [--out fleet_audit.json]
```

Runs 6 offline behavioral security detectors (policy probing, unapproved tool attempts, multi-step symlink/interpreter chains, redacted sensitive-data exposure, budget/timeout halts, and output truncation) and outputs a `0–100` risk scorecard with step citations.

## Testing

```bash
.venv/bin/pytest -v
```

## Repository Structure

```text
.
├── AGENTS.md               # Workspace-wide engineering & security invariants
├── DESIGN.md               # System design report (<= 1,500 words)
├── REDTEAM.md              # Red-team report & threat model
├── README.md               # Setup and usage instructions
├── pyproject.toml          # Python 3.12 package configuration
├── setup.sh                # Non-interactive Ubuntu 24.04 environment & image bootstrap
├── agentbox                # CLI entrypoint wrapper
├── docker/                 # Hardened sandbox container definition & agentbox_io.py
├── docs/                   # Assignment specification
├── examples/               # Sample task.json and policy.yaml files
├── redteam/                # 3 red-team attacks across 3 distinct categories
├── redteam_results.json    # Final ./agentbox redteam output
├── src/agentbox/           # Core package (runtime, policy, sandbox, trace, redteam, replay, audit, cli)
└── tests/                  # Unit, integration, concurrency, and security tests
```
