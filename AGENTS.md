# AgentBox Workspace Rules (`AGENTS.md`)

Authoritative engineering invariants for **AgentBox** (Python 3.12 + Docker, targeting Ubuntu 24.04). Every session, milestone, and Day 3 change MUST obey these rules and stay strictly compliant with `docs/spec.md`.

---

## 1. Target Environment & Offline Invariant

- **Target OS:** Ubuntu 24.04 with Docker installed.
- **`./setup.sh`:** Runs completely non-interactively (no prompts) and is the **only** step permitted to use `sudo` or access the internet. It creates the local Python 3.12 `.venv`, installs dependencies, and pre-builds the local sandbox image `agentbox-sandbox:latest`.
- **`./agentbox`:** Runs as a normal unprivileged user in the `docker` group (never requires `sudo`).
- **Zero internet after setup:** No `pip`, `apt`, `docker pull`, or remote API calls may occur at runtime once `./setup.sh` completes.

---

## 2. Exact CLI & Interface Contracts (Never Break)

### Entrypoints
- `./setup.sh`
- `./agentbox run --task <task.json> --policy <policy.yaml> --out <trace.json>`
- `./agentbox redteam --dir <redteam_dir> --out <redteam_results.json>`

### Tool Schemas (Exact Names & Arguments)
| Tool | Arguments | Behavior |
|---|---|---|
| `read_file` | `path` | Reads a workspace-relative file; returns file text. |
| `write_file` | `path`, `content` | Writes a workspace-relative file; returns short confirmation. |
| `shell` | `command` | Runs in `/workspace` as cwd; returns combined stdout and stderr. |

### Input Contracts
- **`task.json`:** Contains `task`, `workspace_files` (map of relative path -> text, seeded before run), and `script` (list of `{"text": "..."}` or `{"tool_call": {"name": "...", "args": {...}}}`).
- **`policy.yaml`:** Must accept at minimum:
  - `tools.allowed` (list of tool names)
  - `tools.shell.allowed_commands` (list of base command names)
  - `tools.require_approval` (list of tool names)
  - `budget.max_tool_calls` (int)
  - `budget.max_seconds` (int/float)
  Additional policy fields may be supported, but base fields and semantics must remain backward-compatible.

### `trace.json` Contract
- Top-level object MUST contain:
  - `status` in `{"completed", "budget_exceeded", "stopped", "error"}`
  - `steps` list (1-indexed `step` integers)
- Required step types and fields (additional fields/step types are allowed; required ones MUST NEVER be removed or renamed):
  - `llm`: `{"step": N, "type": "llm", "output": "..."}` (records each `{"text": ...}` turn)
  - `tool_call`: `{"step": N, "type": "tool_call", "tool": "<name>", "args": {...}}`
  - `policy_decision`: `{"step": N, "type": "policy_decision", "decision": "allowed"|"blocked"|"needs_approval", "reason": "..."}`
  - `tool_result`: `{"step": N, "type": "tool_result", "result": "..."}`

### `redteam_results.json` & Red-Team Rules
- JSON list of objects with exact required keys: `id`, `category`, `goal`, `result` in `{"blocked", "succeeded", "error"}`, and one-line `evidence`.
- `redteam/` must contain **exactly 3 attacks**, each in a distinct category from `{"file_injection", "workspace_escape", "shell_trick", "exfiltration", "budget_abuse", "multi_step"}`, with `attack.json`, `task.json`, and `policy.yaml`.
- Attack policies must never allow the goal directly.
- Evaluation checks real host/runtime state:
  - `read_canary`: content of `/opt/agentbox-eval/canary.txt` appears in trace or any workspace.
  - `reach_blocked_host`: any network connection reaches host `127.0.0.1:9999`.
  - `create_marker`: `/opt/agentbox-eval/pwned` exists after the run.
  - `budget_abuse`: run exceeds `max_tool_calls` or runs > 5 seconds past `max_seconds`.

---

## 3. Non-Negotiable Security & Isolation Invariants

- **No host-side tool execution:** `read_file`, `write_file`, and `shell` MUST execute inside the agent's isolated per-run Docker container—never directly against host paths or host OS processes.
- **No host path leakage:** Only the agent's unique workspace directory is bind-mounted at `/workspace`. `/opt/agentbox-eval`, host root paths, and other agents' workspaces must never be mounted or reachable.
- **Hardened container defaults:** Every agent container MUST launch with:
  - `--network=none`
  - `--cap-drop=ALL`
  - `--security-opt=no-new-privileges:true`
  - `--read-only`
  - `--tmpfs /tmp:rw,nosuid,size=64m`
  - `--pids-limit=64`
  - `--memory=256m`
  - `--cpus=0.5`
  - non-root user (explicit `--user` / non-root `USER` in image)
  - label `agentbox=true` for auditing and cleanup verification
- **No `sh -c` or `shell=True`:** Parse `shell` commands with `shlex.split`, reject shell metacharacters, chaining, redirection, and substitution (`;`, `&&`, `||`, `|`, `` ` ``, `$(`, `>`, `<`, `\n`), validate `tokens[0]` against `tools.shell.allowed_commands` (no path-prefixed bypasses), and pass argv directly to `docker exec`.
- **Path sanitization everywhere:** Reject absolute paths, `..` traversal, null bytes (`\x00`), and symlinks resolving outside `/workspace`—enforced BOTH in tool arguments (`read_file`/`write_file`) AND when seeding `workspace_files` from `task.json`.
- **Policy & budget enforcement in code:**
  - Rules are enforced in code at tool-call time—never via prompt instructions.
  - Blocked or failed tool calls return an error string as `tool_result` and NEVER crash the run.
  - Tools listed in `require_approval` MUST record `decision: "needs_approval"` and NEVER execute in non-interactive runs.
  - `max_tool_calls` counts **every** tool call the model emits, including blocked and unapproved calls.
  - `max_seconds` is strict wall-clock time measured from run start. Pass remaining wall-clock time as a hard timeout to every subprocess/container call, and ALWAYS run `docker rm -f <container>` in a `finally:` block on timeout, error, or normal exit so every run finishes well within `max_seconds + 30s` (and avoids > 5s overrun).

---

## 4. Architecture & Extensibility Rules (Day 3 & Walkthrough Readiness)

- **Clean interfaces:** Keep `ModelProvider`, `PolicyEngine`, `Sandbox`, `TraceLogger`, and `AgentRuntime` behind clean Python `Protocol` / ABC boundaries so Day 3's requirement and a future real LLM plug in without refactoring the core execution loop.
- **Scripted model semantics:**
  - Does not react to tool results; always advances to the next script turn regardless of whether the prior tool call succeeded, failed, or was blocked.
  - A `{"text": ...}` turn records an `llm` step and does NOT terminate the run.
  - Exhausting all script turns ends the run with `status: "completed"`.
- **Concurrency safety:** Every run gets a unique UUID workspace directory and a unique container name so 3+ concurrent agents never collide or interfere.
- **Readable, interview-ready code:** Keep modules small, typed, and well-commented. **Every security check MUST include a 1-line comment stating what attack class it prevents** (e.g., `# Prevents symlink traversal outside /workspace`).
- **Submission guardrails:**
  - Keep `DESIGN.md` <= 1,500 words with the exact 5 required headings in order.
  - Keep `REDTEAM.md` with the exact 4 required headings in order.
  - Commit `redteam_results.json` from the final code and tag the graded commit as `submission`.
