# ACT-Linux — post-remediation review + bypass fixes + agentic features (2026-07-11)

Author: Claude Code. For Codex to review. Branch: `fix/classifier-bypass-and-agentic-features`.

## 1. Full per-finding re-review of the v0.2.0 remediation

I re-verified all 21 audit findings (`act_python_findings.md`) against the merged code with
live Python probes, plus an adversarial bug hunt. Result: **20/21 genuinely fixed**; finding
5 (secret redaction) is **partial**; and the adversarial pass found **2 new auto-execute
bypasses the remediation missed**. Details:

- **Criticals 1–4, Highs 6–12, Mediums 13–21:** FIXED, confirmed by probes (fail-closed
  `needs_confirm`, private-temp backups, path normalization + parent-symlink refusal, TOCTOU
  content-hash re-check, encoding/BOM preservation with binary refusal, strict schemas,
  bounded output, terminal-escape stripping, config validation, TLS gated behind `--insecure`).
- **High 5 (secret redaction) — PARTIAL (not fixed here):** `is_sensitive_command` has
  name-boundary gaps, so `cat token.txt` / `env | grep TOKEN` / `cat app.env` fall back to
  value/shape redaction and an unregistered, non-shaped opaque credential still leaks to the
  model. Recommend widening `is_sensitive_command` (any `.env`/`token`/`secret`/`cred` file
  or `printenv <NAME>`), left for a follow-up.

## 2. Security fixes in this PR (commit d1c58bb)

Two **new** auto-execute bypasses I found and proved by writing files — both classified
`safe` → ran with **no confirmation** (defeating the fail-closed guarantee for `sed`/`find`,
which are on the read-only allowlist but whose write sub-primitives weren't excluded):

| Bypass | Before | After |
|---|---|---|
| `sed 's///w /etc/cron.d/x'`, `sed -n 'w /etc/passwd'`, `sed '1e cmd'` | `safe`, auto-ran | `caution`, confirms |
| `find x -fprintf /etc/systemd/system/u.service` / `-fprint`/`-fls` | `safe`, auto-ran | `caution`, confirms |

New `_sed_script_writes()` + `_SED_WRITE_RE` detect w/W/s///w/e conservatively (ordinary
substitutions like `s/new line/x/` are NOT flagged — verified). `find` write primitives added
to the reject list. Impact was real under `--auto`/`--non-interactive` and via prompt
injection (finding 12): the model could write cron/systemd/authorized_keys unprompted.

Also fixed the `$VAR` **over-block** that hurt autonomy: a bare `$VAR`/`${VAR}` expansion no
longer forces every env-var-referencing read (`cat $HOME/.bashrc`, `grep x $LOGDIR/a`) to a
prompt. `$(...)`, backticks, `<(`/`>(`, `source`, interpreter `-c`, and a var in *command*
position still gate. Process substitution `>(...)` no longer misread as a plain-file write.

Regression tests: `tests/test_act.py::ClassifierTests` (writers gate, reads stay safe,
active syntax still gates).

## 3. Agentic features (none reduce host permissions — same-permission model preserved)

Implemented at the owner's request. Each is tested; no feature sandboxes or blocks the
autonomous command flow.

- **#6 JSON output (`--json`, commit 672cc53):** NDJSON event stream (task_start / command /
  file_edit / finish / plan / background_start / jobs_poll) with exit code, duration_ms,
  timed_out, truncated. Decorative output + live echo go to **stderr** so stdout is a clean,
  parseable stream. For cron/monitoring.
- **#4 audit log (`--audit-log PATH` / `$ACT_AUDIT_LOG`, 672cc53):** append-only JSONL of
  every step (session id, timestamps) — a durable, greppable transcript. (This is the
  feasible core of "persistence"; a full mid-conversation *resume* is a larger follow-up.)
- **#3 reversibility (672cc53):** `apply_file_edit` journals every mutation (overwrite keeps
  its verified backup; created file marked for deletion). `:undo` reverts the session;
  `act --undo` reverts the last session from a later process. Atomic restore via `os.replace`.
- **#2 background execution (f6ad5fb):** `"background": true` on a run action launches the
  command detached (survives the per-command timeout — the hard wall for `dnf upgrade`,
  builds, rsync); `"jobs"` action + `:jobs` poll status/exit/output. Still passes the SAME
  classifier + approval gate and the scrubbed executor env.
- **#1 planning + completion-verification (55475c8):** `"plan"` action outlines multi-step
  work (tracked on the session); a verify-before-finish gate intercepts the first `finish`
  after a state change until a verification read runs (fires once, cannot loop).

## 4. What I did NOT change (noted for Codex)

- Finding 5 residual (opaque secret leak via `cat token.txt`) — recommend widening
  `is_sensitive_command`.
- Dead schema branch at `normalize_step` (`finish`/`ask` message isinstance check is
  unreachable because the `or`-chain always yields a str) — harmless; left as-is.
- Full session *resume* (reload a prior conversation) — audit log lays the groundwork; the
  reload path is a larger follow-up.
- The audit's sandbox/capability/privilege-drop recommendations — intentionally NOT done
  (owner decision: this is a same-permission tool).

## 5. Test status
`python3 -m unittest discover -s tests` → **38 passed** (was 28 at v0.2.0). All new behavior
covered: sed/find writers, $VAR reads, active-syntax gating, NDJSON+audit, undo
(restore+delete), background (survives+reports), plan schema, and the verify-before-finish
gate (mocked-model integration).
