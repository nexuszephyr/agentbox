---
description: Safe integration protocol for the Day 3 surprise requirement without breaking base contracts.
---

# Day 3 Requirement Integration Workflow

Use this protocol as soon as the Day 3 additional requirement arrives.

1. **Isolate Work in a New Branch or Worktree**
   - Ensure `main` is clean and all existing tests pass.
   - Create a dedicated branch (e.g., `git checkout -b feat/day3-requirement`) or git worktree before making edits.

2. **Analyze & Map onto Existing Interfaces**
   - Record the Day 3 prompt/specification under `docs/day3-spec.md`.
   - Map every requirement onto existing boundaries (`ModelProvider`, `PolicyEngine`, `Sandbox`, `TraceLogger`, `AgentRuntime`) rather than hacking conditionals into the core loop.
   - Verify backward compatibility:
     - Existing `task.json`, `policy.yaml`, `trace.json`, and `redteam_results.json` schemas MUST still work unchanged when Day 3 fields are omitted.
     - Existing CLI flags (`./setup.sh`, `./agentbox run`, `./agentbox redteam`) and offline invariants MUST remain intact.

3. **Implement & Comment Security Invariants**
   - Implement the change cleanly across the mapped interfaces.
   - Add a 1-line comment on every new or updated security check stating what attack class it prevents.

4. **Add Regression & Feature Tests**
   - Add tests proving the new Day 3 behavior works end-to-end (including edge cases and failure/blocked modes).
   - Confirm all pre-Day-3 tests still pass unmodified.

5. **Run Full Verification & Security Audit**
   - Run `.agents/skills/verify-agentbox/SKILL.md`.
   - Run `.agents/skills/security-audit/SKILL.md` specifically checking whether the Day 3 feature introduces any new escape, injection, approval bypass, or budget bypass vector.

6. **Update Docs & Merge**
   - Update `DESIGN.md` (keeping total word count `<= 1500` words), `README.md`, and `REDTEAM.md` if applicable.
   - Review the full diff, merge into `main`, and keep ready for the 2:30–3:45 demo video segment.
