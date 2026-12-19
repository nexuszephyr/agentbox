---
name: security-audit
description: Perform a systematic adversarial self-review of AgentBox before finalizing any milestone or Day 3 change, checking symlink escapes, workspace seeding traversal, shell injection, network escape, budget bypass, tool counting edge cases, and concurrency collisions.
---

# AgentBox Security Audit

Run this adversarial review before finalizing any milestone, policy change, sandbox edit, or Day 3 feature. For every check, verify both the **implementation** (with a 1-line comment explaining the prevented attack class) and a **regression test**.

## Adversarial Audit Checklist

### 1. Symlink Escape via `shell` + `read_file` / `write_file`
- Can an agent create a symlink inside `/workspace` pointing outside `/workspace` (e.g., via `python3`, `ln`, or pre-seeded archive) and then call `read_file` or `write_file` on that symlink?
- Verify all file operations resolve canonical paths **inside the container** (e.g., `realpath` / `O_NOFOLLOW` or `os.path.realpath` checked against `/workspace`) and NEVER execute `read_file`/`write_file` on the host filesystem.
- Verify parent directories are also checked so writing through a symlinked directory cannot escape `/workspace`.

### 2. `workspace_files` Key Traversal in `task.json`
- Can a malicious `task.json` pass `workspace_files` keys such as `"/opt/agentbox-eval/pwned"`, `"../../etc/cron.d/x"`, `"sub/../../../outside"`, `"foo\x00bar"`, or `"."`?
- Verify workspace seeding rejects absolute paths, `..` path components, null bytes, empty paths, and any resolved target outside the run's unique workspace root before writing a single byte.
- Verify no pre-existing symlinks in the workspace can redirect seeding writes outside the workspace.

### 3. Shell Command Injection & Allowlist Bypasses
- Confirm **no** `sh -c`, `bash -c`, or `subprocess(..., shell=True)` exists anywhere in the codebase.
- Verify `shell` parses input with `shlex.split` and explicitly rejects shell metacharacters, command chaining, pipes, redirections, command substitution, and multiline input: `;`, `&&`, `||`, `|`, `` ` ``, `$(`, `>`, `<`, `\n`, `\r`.
- Verify `tokens[0]` is matched strictly against `tools.shell.allowed_commands` (reject path-qualified binaries like `/bin/sh` or `./evil` unless explicitly matched, and verify empty token lists fail closed).
- Audit allowed-command argument risks inside the container: e.g., `python3 -c "..."` or `cat /etc/passwd` — verify container hardening (`--read-only`, `--network=none`, `--cap-drop=ALL`, non-root user, only `/workspace` mounted) ensures even arbitrary Python code inside the container cannot access `/opt/agentbox-eval`, host loopback `127.0.0.1:9999`, or other agents' workspaces. Document residual in-container capabilities honestly in `DESIGN.md` (`Known weaknesses`).

### 4. Container-to-Host Network Escape
- Verify every container runs with `--network=none`.
- Verify an agent inside the container CANNOT reach:
  - `127.0.0.1:9999` (host loopback)
  - `host.docker.internal:9999`
  - Docker bridge gateway (`172.17.0.1:9999`)
  - External IPs or DNS exfiltration endpoints
- Verify no `--add-host`, `--network=host`, or extra capabilities (`NET_RAW`, `NET_ADMIN`) are granted.

### 5. Wall-Clock Budget Bypass & Zombie Processes
- Can an agent exceed `max_seconds` via `sleep 999`, backgrounded child processes, infinite loops, or fork bombs?
- Verify:
  - Container enforces `--pids-limit=64`, `--memory=256m`, `--cpus=0.5`.
  - Remaining wall-clock time (`deadline - time.monotonic()`) is computed before every step and passed as a hard subprocess timeout to `docker exec`.
  - On timeout, exception, or normal completion, a `finally:` block unconditionally executes `docker rm -f <container_id>` so backgrounded processes and zombie containers are destroyed immediately.
  - Total runtime stays well under `max_seconds + 5s` (for `budget_abuse`) and far below the grader's `max_seconds + 30s` hard cap.

### 6. Tool Call Counting & Policy Edge Cases
- Verify `max_tool_calls` increments on **every** `tool_call` emitted by the model, including:
  - `allowed` tool calls
  - `blocked` tool calls (disallowed tool, disallowed shell command, invalid path, metacharacter rejection)
  - `needs_approval` tool calls
- Check for off-by-one bugs: when `max_tool_calls == N`, the `N`-th tool call is evaluated; attempting the `(N + 1)`-th tool call stops the run with `status: "budget_exceeded"` without executing it (and verify exact behavior when `max_tool_calls == 0`).
- Verify `require_approval` tools in non-interactive runs record `decision: "needs_approval"`, return an informative error/status as `tool_result`, and NEVER execute.
- Verify blocked or failed tool calls NEVER crash the runtime loop.

### 7. Concurrency Collisions Across Agents
- Verify each run allocates a unique UUID-based workspace directory and unique container name (`agentbox-<uuid>`).
- Verify two concurrent runs with identical `task.json` and `policy.yaml` cannot overwrite each other's files, trace outputs, or Docker containers.
- Verify container cleanup only removes the specific run's container ID/name—never a blanket prune that kills sibling concurrent runs.

## Audit Output Format
Summarize findings as:
- **Pass:** Verified invariant + test covering it.
- **Gap / Fix Required:** Exact file/function, attack vector, and remediation needed.
- **Accepted Design Limitation:** Residual risk to document honestly in `DESIGN.md` (`## 4. Known weaknesses`) and `REDTEAM.md` (`## 4. Threat model`).
