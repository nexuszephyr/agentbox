---
description: Standard iterative build loop for implementing a single AgentBox milestone cleanly and safely.
---

# Milestone Workflow

Follow this loop for every implementation milestone from Phase 1 onward.

1. **Plan**
   - Re-read the relevant sections of `docs/spec.md` and `AGENTS.md`.
   - Identify the single module/component in scope, its exact `Protocol`/ABC interface boundary, and the edge cases it must handle.
   - Confirm no CLI flags, tool schemas, or `trace.json` / `redteam_results.json` fields are broken.

2. **Implement One Module**
   - Write clean, typed, interview-readable Python 3.12 code inside `src/agentbox/`.
   - Add a 1-line comment above every security check stating the exact attack class it prevents.
   - Keep scope tightly bounded to the planned module; avoid speculative abstractions.

3. **Write Tests**
   - Add focused unit and/or integration tests under `tests/` covering happy paths, error paths, policy denials, budget boundaries, and attack regressions.

4. **Run `verify-agentbox`**
   - Execute the `.agents/skills/verify-agentbox/SKILL.md` checklist (`pytest`, sample trace schema check, 3-agent concurrency + container cleanup check, red-team check once present, and doc limits).

5. **Run `security-audit`**
   - Execute the `.agents/skills/security-audit/SKILL.md` checklist against all modified and interacting code paths.
   - Fix any discovered gaps before proceeding, or explicitly note accepted residual risks for `DESIGN.md` (`## 4. Known weaknesses`).

6. **Summarize Diff & Security Tradeoffs**
   - Run `git status` and `git diff --stat`.
   - Present a concise summary of what changed, verification results, and key security tradeoffs so the user can review and commit cleanly.
