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
├── setup.sh                # Non-interactive environment & image bootstrap (Phase 1+)
├── agentbox                # CLI entrypoint wrapper (Phase 1+)
├── docker/                 # Hardened sandbox container definition
├── docs/                   # Assignment specification
├── examples/               # Sample task.json and policy.yaml files
├── redteam/                # 3 red-team attacks across 3 distinct categories
├── redteam_results.json    # Final ./agentbox redteam output (Phase 4+)
├── src/agentbox/           # Core Python package
└── tests/                  # Unit, integration, concurrency, and security tests
```
