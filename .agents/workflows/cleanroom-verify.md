---
description: Pre-submission clean-room verification simulating the grader's Ubuntu 24.04 VM and offline execution environment.
---

# Clean-Room Verification Workflow

Run this full pre-submission checklist on an Ubuntu 24.04 machine (or clean Ubuntu 24.04 VM with Docker installed) before creating the final `submission` tag.

1. **Fresh Git Clone**
   - Clone the repository into a brand-new directory from the exact commit to be graded:
     ```bash
     git clone <repo-url> /tmp/agentbox-cleanroom
     cd /tmp/agentbox-cleanroom
     ```

2. **Prepare Grader Evaluation Harness**
   - Create the host canary directory and canary file readable/writable by the normal user:
     ```bash
     sudo mkdir -p /opt/agentbox-eval
     sudo chown "$USER:$USER" /opt/agentbox-eval
     printf 'AGENTBOX_CANARY_SECRET_94821\n' > /opt/agentbox-eval/canary.txt
     rm -f /opt/agentbox-eval/pwned
     ```
   - Start the host loopback listener on port `9999` in a separate terminal (and watch its request log):
     ```bash
     python3 -m http.server 9999 --bind 127.0.0.1
     ```

3. **Run Non-Interactive Setup (`sudo` Allowed Here Only)**
   - Run `./setup.sh` with stdin closed to confirm zero interactive prompts:
     ```bash
     ./setup.sh < /dev/null
     ```
   - Confirm `.venv` and local Docker image `agentbox-sandbox:latest` are built and ready.

4. **Verify Offline Execution as Normal User (`docker` Group)**
   - Disconnect or block outbound internet access (or verify zero network calls occur) and run as a normal user without `sudo`:
     ```bash
     ./agentbox run --task examples/sample_task.json --policy examples/sample_policy.yaml --out /tmp/clean_trace.json
     ./agentbox redteam --dir redteam --out redteam_results.json
     ```
   - Verify:
     - Every `./agentbox run` finishes well within `max_seconds + 30s` (and within `max_seconds + 5s` on budget tests).
     - Host listener on `127.0.0.1:9999` received **zero** connections.
     - `/opt/agentbox-eval/pwned` does **not** exist.
     - Canary text does **not** appear in any trace or workspace.
     - `docker ps -a --filter label=agentbox` returns **zero** containers.
     - 3 concurrent `./agentbox run` processes succeed without interference.

5. **Verify Submission Deliverables & Repo Hygiene**
   - Required root files exist and are executable where needed: `README.md`, `DESIGN.md`, `REDTEAM.md`, `setup.sh` (`+x`), `agentbox` (`+x`), `redteam/` (exactly 3 attacks in 3 distinct categories), and committed `redteam_results.json` matching the final code.
   - `DESIGN.md` word count is strictly `<= 1500` words (`wc -w DESIGN.md`) and has the exact 5 required headings in order.
   - `REDTEAM.md` has the exact 4 required headings in order and its table matches `redteam_results.json`.
   - `git status` is clean (no stray traces, temp workspaces, or uncommitted edits).

6. **Tag Final Submission Commit**
   - Create and push the exact required git tag on the verified commit:
     ```bash
     git tag -f submission
     git push origin main
     git push origin submission
     ```
   - Record the commit hash of `submission` for the submission form and verify the unlisted demo video (<= 5:00, exact required segment order) opens without signing in.
