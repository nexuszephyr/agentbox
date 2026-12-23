# AgentBox Design

## 1. Architecture

AgentBox is a Python 3.12 + Docker runtime that executes tool-using AI agents inside isolated per-run containers, enforces tool and budget rules in code, and records an auditable JSON trace of every step. The core package (`src/agentbox/`) is organized as an acyclic dependency graph behind explicit `Protocol` boundaries so components can be swapped or extended without refactoring the execution loop:

```text
  task.json ──▶ ModelProvider (ScriptedModel / future LLM)
                     │ TextTurn | ToolCallTurn
                     ▼
               AgentRuntime (runtime.py) ──▶ TraceLogger (trace.py) ──▶ trace.json
                 │       │
   BudgetTracker │       │ PolicyEngine (policy.py)
   (calls, time) │       │ [allowlist → args/path/shell → PolicyRule hooks → ApprovalHandler]
                 │       ▼ allowed (validated argv / path)
                 ▼
               DockerSandbox (sandbox.py) ──▶ docker exec ──▶ Hardened Container (/workspace)
                                                                ├─ read_file / write_file: python3 -I /usr/local/lib/agentbox_io.py
                                                                └─ shell: direct execve(argv) (no sh -c)
```

A tool call travels through six deterministic stages:
1. **Model emission:** `ModelProvider.next_turn(history)` returns `TextTurn`, `ToolCallTurn`, or `None`. `ScriptedModel` replays `task.json`'s `script` deterministically without reacting to tool outputs; `TextTurn` logs an `llm` step and continues, while exhaustion ends the run with `status: "completed"`. Because `AgentRuntime` already records every prompt, assistant text, and tool result into `history: list[ConversationEntry]`, plugging in a real LLM only requires implementing `ModelProvider` to serialize `history` plus the three tool schemas into an API call and map tool-use responses to `ToolCallTurn`.
2. **Pre-call budget gate:** `BudgetTracker` checks both monotonic wall-clock time (`max_seconds`) and `max_tool_calls` before logging or evaluating the call, preventing off-by-one overruns.
3. **Trace & unconditional counting:** Every emitted tool call increments `tool_calls_used` (including blocked and unapproved calls) and appends a 1-indexed `tool_call` step to `TraceLogger`.
4. **Code-level policy check:** `PolicyEngine.evaluate()` returns `PolicyDecision(allowed | blocked | needs_approval, reason, parsed_argv)`, recorded as a `policy_decision` step.
5. **Containerized execution:** Only `allowed` calls reach `DockerSandbox`, with remaining wall-clock time passed as a hard subprocess timeout. Blocked, unapproved, or failed calls return an error string as `tool_result` and never crash the run.
6. **Teardown & atomic trace write:** `finally:` masks repeat `SIGTERM`, unconditionally runs `docker rm -f agentbox-<run_id>`, safely removes the temporary workspace, and writes `trace.json` atomically (`tmp` + `os.replace`).

Two additive, offline Part C extensions build directly on these boundaries without touching `run` or `redteam`:
- **`./agentbox replay`** (`replay.py`): Replays recorded `tool_call` steps through `PolicyEngine` + `BudgetTracker` against a stricter candidate `policy.yaml` in `<50ms` (zero containers) to surface decision flips and earlier budget cutoffs before rollout.
- **`./agentbox audit`** (`audit.py`): Runs 6 behavioral detectors (probing, unapproved attempts, cross-step link/interpreter chains, redacted sensitive-data exposure, budget/timeout halts, output truncation) over a single trace or a directory of concurrent traces.

## 2. Isolation

AgentBox enforces defense-in-depth isolation between each agent, sibling concurrent agents, and the host machine:

- **Zero host-side tool I/O:** `read_file`, `write_file`, and `shell` execute exclusively inside the run's dedicated Docker container (`agentbox-sandbox:latest`, built from `python:3.12-slim` during `./setup.sh` so runtime requires zero network access).
- **Hardened container defaults:** Every run launches a fresh container (`agentbox-<uuid>`) with `--init` (reaps zombies), `--network=none` (blocks host loopback `127.0.0.1:9999`, bridge gateway `172.17.0.1`, DNS, and external internet), `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only` rootfs, `--tmpfs /tmp:rw,nosuid,nodev,noexec,size=64m`, `--pids-limit=64`, `--memory=256m`, `--memory-swap=256m`, `--cpus=0.5`, `--ulimit nofile=256:256`, `--ulimit fsize=10485760:10485760`, and `--label agentbox=true` / `agentbox.run_id=<uuid>`.
- **Single bind mount & non-root UID mapping:** Only the run's atomic `mkdtemp` workspace (`0700`) is mounted at `/workspace:rw`—`/opt/agentbox-eval`, host root, and sibling workspaces are never mounted. On Linux, containers run with `--user <host_uid>:<host_gid>` (forced to `1000:1000` if host UID is `0`) plus `HOME=/tmp` and `TMPDIR=/tmp`, so unprivileged grading users on Ubuntu 24.04 can read, write, and clean up `/workspace` without `sudo`.
- **TOCTOU-safe container file I/O:** `read_file` and `write_file` invoke `/usr/local/lib/agentbox_io.py` (`0555 root:root` on `--read-only` rootfs) via `docker exec -i` using `python3 -I` (isolated mode) and JSON over `stdin` (avoiding `ARG_MAX` and argv injection). The helper validates workspace-relative paths and walks every parent and leaf segment from `/workspace` with `os.O_NOFOLLOW | os.O_NONBLOCK` + `stat.S_ISREG`, defeating direct symlinks, symlinked parent directories, TOCTOU swaps, and FIFO open hangs while capping read/write sizes.
- **Host-side seeding & concurrency safety:** Before container start, `seed_workspace_files()` atomically validates all `task.json` keys (rejecting absolute paths, `..`, `\x00`, `\`, prefix collisions, and symlinks via `O_NOFOLLOW`) before writing a single byte. Unique UUID workspaces, container names, atomic trace writes, and container-scoped `docker rm -f` allow 3+ concurrent agents to run without interference.

## 3. Policy enforcement

All rules are enforced in code at tool-call time inside `PolicyEngine` (`policy.py`) and `BudgetTracker`, never via model prompts. `load_policy()` uses `yaml.safe_load`, treats missing/`null` fields fail-closed, rejects non-finite `.inf`/`.nan` `max_seconds`, preserves explicit `0` budgets, and stores unknown fields in `PolicyConfig.extra` for forward compatibility.

Evaluation follows a strict fail-closed precedence order:
1. **Budgets (`BudgetTracker`):** `max_seconds` tracks a monotonic deadline from run start (checked before container start, before every turn, before every tool, and passed as the hard timeout to every `docker run` / `docker exec`). On `SandboxTimeoutError`, the runtime logs the timeout `tool_result`, stops with `budget_exceeded`, and destroys the container in `finally:`. `max_tool_calls` checks `used >= limit` before emitting a `tool_call` step (guaranteeing `count(tool_call) <= max_tool_calls`, including `0`), then increments unconditionally for allowed, blocked, and `needs_approval` calls.
2. **Tool allowlist:** Rejects unknown tools and any tool absent from `tools.allowed`.
3. **Argument, path, and shell sanitization:** Validates exact argument schemas and syntactic workspace-relative paths for `read_file`/`write_file`. For `shell`, blocks raw metacharacters (`\x00`, `\n`, `\r`, `$(`, `` ` ``, `;`, `&`, `|`, `>`, `<`), tokenizes with `shlex.split(..., posix=True)`, rejects path-qualified or `-`-prefixed commands (no `basename` spoofing), enforces exact membership in `tools.shell.allowed_commands`, and passes `parsed_argv` directly to `docker exec` (zero `sh -c` or `shell=True`, `stdin=DEVNULL`, bounded streaming stdout/stderr).
4. **Custom `PolicyRule` hooks:** Extension rules run in order; only restrictive decisions (`blocked` / `needs_approval`) short-circuit so no rule can bypass downstream denials or approval gates.
5. **Human approval (`tools.require_approval`):** Delegates to `ApprovalHandler`; the default `NonInteractiveApprovalHandler` always returns `needs_approval` and never executes the tool.

## 4. Known weaknesses

1. **Shared host Linux kernel (container vs. microVM):** Docker isolates via namespaces, cgroups, `--cap-drop=ALL`, `no-new-privileges`, and default seccomp, but shares the host kernel. A kernel privilege-escalation exploit reachable via allowed syscalls could break container isolation.
2. **In-container abuse of allowed interpreters (`python3`):** When a policy allows `python3`, command allowlisting cannot constrain Turing-complete code inside the container—an agent can corrupt its own `/workspace` or consume its `256m` RAM / `0.5` CPU / `64` PID / `10 MiB` file-size limits until `max_seconds` expires.
3. **Indirect prompt / file injection with a real LLM:** `ScriptedModel` ignores file contents, but a future real LLM reading untrusted `workspace_files` could be steered into misusing *allowed* tools within budget (e.g., overwriting valid files via `write_file`). Code policy bounds capabilities, not semantic intent inside permitted tools.
4. **Host wrapper in the `docker` group & stdout flood residual:** `./agentbox` talks to the host Docker daemon (never mounted into containers), making host-side input parsers, seeding, and `redteam.py` workspace scanners part of the trusted computing base. On a `>4 MiB` stdout flood, killing the host `docker exec` client returns truncated output promptly, though a process ignoring `SIGPIPE` can remain inside its cgroup until `max_seconds` or run end triggers `docker rm -f`.

## 5. What I would do next

In order of priority:
1. **Stronger kernel boundary:** Run agent sandboxes inside gVisor (`runsc`) or Firecracker microVMs to remove the shared host kernel from the attack surface, plus a custom minimal seccomp profile.
2. **Fine-grained data & path policies (via `PolicyRule`):** Add path glob allow/deny lists (e.g., read-only specs, denied `.env`/keys) and automatic `tool_result` secret redaction before outputs enter `trace.json` or LLM context.
3. **Interactive & webhook human approval:** Implement an opt-in `InteractiveApprovalHandler` (`--interactive` TTY prompt or signed approval callback) on our existing `ApprovalHandler` protocol so `require_approval` supports live workflows.
4. **Real LLM adapter & live trace streaming:** Implement a `ModelProvider` adapter (tool-schema serialization, retry/token budgets) plus structured JSONL streaming and tamper-evident hash chaining over `trace.json` steps.
