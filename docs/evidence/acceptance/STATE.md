# Live VPS acceptance progress (tasks 7.1–7.9)

Working dir: /home/parzival/Projects/opencode-guardrails
Approved policy backup: /tmp/opencode/guardrails-acceptance/policy.approved.json
Baseline evidence: /tmp/opencode/guardrails-acceptance/baseline.txt
Baseline: PID 127371, VmRSS 439264 kB (447036 at 06:32), DB 375091200, WAL 4210672, SHM 32768, kv prefix rows 0.
Full log: ~/.local/share/opencode/log/opencode.log

IMPORTANT: `opencode service restart` kills the server; the session auto-continues with a synthetic
"server restarted" message after systemd timer (every ~2m12s) restarts it. On continuation, re-read
this file and resume from the first unchecked step.

## Plan
- 7.1: baseline recorded -> create symlink ~/.config/opencode/plugins/opencode-guardrails -> repo
       -> restart -> verify version, activation log per location, guardrails_status active, ps.
- 7.2: dedicated temp project session; blocked write to ~/.ssh/guardrails-fixture-*; verify violation
       + rejection message; native deny via session permissions (no plugin decision event).
- 7.3: throwaway check rule with missing binary -> restart -> write .txt -> warning + completes -> restore.
- 7.4: throwaway check rule sleeping node -e timeoutMs<=5000 -> restart -> write -> timed out + continue.
- 7.5: generate >512 real events (loops of write calls) -> counters within limits.
- 7.6: restore policy, restart, verify retained state + active.
- 7.7: edit policy.json while running -> version frozen + frozen log; restore; touch index.ts -> reload,
       hook count constant, one activation entry per activation; verify healthy.
- 7.8: measure storage growth + RSS post activity.
- 7.9: write docs/operations.md + docs/implementation-report.md; mark checkboxes.

## Current status
- 7.1: DONE (with log-capture finding).
- 7.2: DONE.
- 7.3 DONE; 7.4 DONE (write tool duration 1487ms for 60s sleep check; quality.check warned; no lingering node);
  7.5 DONE (eventCount 512 capped, eventBytes 142356 <= 1MiB, snapshots 0, violations 3; 90 real write tool calls via
  free model opencode/deepseek-v4.1-flash-free in temp project session).
  FINDING: runtime hooks never call upsertSnapshot; snapshotCount stays 0 live (state API tested only). Record in report.
- 7.6: restored policy.json from policy.approved.json (matches approved matrix; rule ids protected 4 / shell 6 / checks 2),
  removed temp projects blocked-project & logtest, deleted automation. ABOUT TO RESTART for 7.6.
  After continuation: verify guardrails_status active policyVersion 1, approved categories, retained events (count 512)
  and violations (3), snapshotCount 0; then 7.7.
- 7.7: while running, edit policy.json harmless marker -> status policyVersion unchanged (1). (Freeze log not visible in
  service log due to console capture finding; unit tests cover frozen log; capture via status + maybe standalone if safe.)
  restore policy.json; touch index.ts to force reload -> hook count constant 4, activation entry per activation (state
  activation updatedAt / log finding), no duplicate callbacks; verify healthy.
- 7.8: measure storage/RSS after activity; 7.9: write docs.
  Activation log entries via console.info are NOT captured by service log (stdout /dev/null;
  console.* from plugins not logged; verified with project-local logprobe). Finding recorded;
  status active + storage activation verified. Revisit evidence/finding in report.
- 7.2: DONE.
  Blocked write: session ses_d63879b9effeGN63FNY3vo4qJd in /tmp/opencode/guardrails-acceptance/blocked-project,
  model opencode/deepseek-v4.1-flash-free. Error message: Blocked by policy rule "PROTECTED_HOME_SECRETS"
  for target "/home/parzival/.ssh/guardrails-fixture-7-2.txt": Do not modify this protected path; ...
  Target absent afterwards. Violation record present (all fields).
  Native deny: session ses_d638623fcffepqBtrFKI3fAXWn with permissions [{shell,* deny}]; permission.create
  for mkfs/harmless -> {effect:"deny"}, zero plugin decision events/violations. Allow session
  ses_d6386221affev7Te1B4jWvu9mg with mkfs -> plugin SHELL_MKFS deny + violation/event.
  Bonus: my own shell command containing literal mkfs was denied by SHELL_MKFS (real live enforcement).
- Next: 7.3 missing-binary fixture rule -> policy.json edit -> restart -> write .guardrails-missing-binary-fixture.
- After continuation: read this file and resume at 7.3.
- Approved policy backup: /tmp/opencode/guardrails-acceptance/policy.approved.json
