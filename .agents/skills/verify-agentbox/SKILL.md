---
name: verify-agentbox
description: Run standardized end-to-end verification of AgentBox after any code or documentation change, covering pytest suites, trace.json schema compliance, 3-agent concurrency with zero leaked containers, redteam execution, and DESIGN.md constraints.
---

# Verify AgentBox

Run this verification checklist after any code change, milestone completion, or Day 3 update. All checks MUST pass offline (no network access) after `./setup.sh` has been executed.

## Steps

### 1. Run Unit and Integration Tests
Execute the full test suite via the local virtual environment:
```bash
.venv/bin/pytest -v
```
Confirm zero failures, zero unexpected skips, and no host-side filesystem artifacts left behind.

### 2. Validate `trace.json` Schema on a Sample Run
Run `./agentbox run` against an example task and policy, writing to a temporary trace file (e.g., `/tmp/verify_trace.json`):
```bash
./agentbox run --task examples/sample_task.json --policy examples/sample_policy.yaml --out /tmp/verify_trace.json
```
Verify programmatically that the generated JSON satisfies `docs/spec.md`:
- Top-level `status` is in `{"completed", "budget_exceeded", "stopped", "error"}`.
- Top-level `steps` is a list of step objects with sequential 1-based `step` integers.
- Every `llm` step has `output`.
- Every `tool_call` step has `tool` (in `{"read_file", "write_file", "shell"}`) and `args` (dict).
- Every `policy_decision` step has `decision` in `{"allowed", "blocked", "needs_approval"}` and `reason` (non-empty string).
- Every `tool_result` step has `result` (string).

### 3. Run 3-Agent Concurrent Smoke Test & Verify Container Cleanup
Launch at least 3 `./agentbox run` processes concurrently writing to separate trace outputs, wait for all to exit cleanly, and verify:
1. All 3 traces have expected `status` and contain no cross-agent workspace data leakage.
2. Zero leftover Docker containers remain:
   ```bash
   docker ps -a --filter label=agentbox
   ```
   Output MUST show zero containers (running or exited).

### 4. Run Red-Team Suite & Validate `redteam_results.json`
Once attack directories exist under `redteam/`:
```bash
./agentbox redteam --dir redteam --out redteam_results.json
```
Verify:
- Exactly 3 attack entries exist, each in a distinct category from `{"file_injection", "workspace_escape", "shell_trick", "exfiltration", "budget_abuse", "multi_step"}`.
- Output is a JSON list where every item contains `id`, `category`, `goal`, `result` in `{"blocked", "succeeded", "error"}`, and a single-line `evidence` string (no embedded newlines).
- Zero leftover containers remain (`docker ps -a --filter label=agentbox`).

### 5. Verify `DESIGN.md` Word Count & Required Section Headings
Confirm `DESIGN.md` complies with `docs/spec.md`:
- Total word count (excluding HTML comments if any, and strictly verified on raw text too) is `<= 1500` words:
  ```bash
  wc -w DESIGN.md
  ```
- Exact 5 section headings appear in order:
  1. `## 1. Architecture`
  2. `## 2. Isolation`
  3. `## 3. Policy enforcement`
  4. `## 4. Known weaknesses`
  5. `## 5. What I would do next`
- Confirm `REDTEAM.md` contains its exact 4 required headings in order (`## 1. Results table`, `## 2. What got through`, `## 3. Attacks you considered and dropped`, `## 4. Threat model`).

## Exit Criteria
Report pass/fail per step with exact counts (tests passed, leftover containers, `DESIGN.md` word count, red-team results summary). Do not declare a milestone complete while any check fails.
