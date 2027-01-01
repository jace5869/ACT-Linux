# Changelog

## 0.9.0 — 2027-01-01

**Try it again and watch both sides, and what is different**

- **`:watch COMMAND`** notes where the logs of both servers end, runs the command and shows only what is new on both sides, in
  order. You do not need to know which log matters. Plain `:watch` says "Do it now, then press Enter" for a login, a click or a job.
- **`:compare stig`** (or a topic, or `all`) lists what differs between this server and the connected one: packages, services,
  kernel settings, sshd, crypto policy, SELinux, firewall, mounts, boot, PAM, limits, audit rules, chrony, accounts, file rights.
  Start on the new server and connect to a finished one. ACT can work through the differences here, with your approval where it
  matters, and compares again. `:compare save FILE` writes a .txt or .csv. It never says compliant: your STIG scan is the proof.
- **`:peer save idm you@idm01...`**, then `:peer idm`. `:peer list` shows the names.
- Passwords and keys are taken out before anything is shown or sent. A hidden value still counts as different.

**To set up:** install 0.9.0 on both servers. Nothing else.

**Tested** on RHEL 8, 9 and 10 compatible containers and a container with systemd and firewalld. **Not tested** on a RHEL host with
SELinux and fapolicyd enforcing. Not compared yet: certificates, sudo rules, contents of files.

## 0.8.1 — 2026-12-31

**A fix on the other server**

- While two servers are connected, ACT can also repair the other one. It shows the reason, the exact command and asks
  **Run it on idm01?** Only your yes to that command runs it, one time. It always asks, also in auto mode.
- Dangerous commands (reboot, firewall, SELinux, deleting, passwords) are shown in red and need the whole word `yes`.
  Keys pressed before the question do not count. A command that does not fit in the window is not asked.
- After a yes ACT looks at the server again before it calls the step done. After a no or a failure it goes on. The report lists
  what was done, what failed, what was not checked and what is left to do.
- Both servers log every change before it runs. `:peer timeout N` sets the time limit (300 seconds).

**To set up:** install 0.8.1 on both servers. To keep a server read only, allow your user only
`/usr/local/bin/act --peer-serve` with sudo. A full sudo rule allows changes after your yes.

**Tested** as 0.8.0: real SSH and sudo passwords on RHEL 8, 9 and 10 compatible containers, a real IdM server.
**Not tested** on a RHEL host with SELinux and fapolicyd enforcing.

## 0.8.0 — 2026-12-31

**Two servers at once**

- `act --peer [user@]host` or `:peer [user@]host` lets one session look at a second server over your own SSH
  login and sudo. ACT compares both sides for the same minutes and reports the cause, what to do here and what to do there.
- **On both servers** ACT runs any command that only reads and reads any text file, logs and settings anywhere, also
  compressed old logs. You do not have to say what to look at.
- **It never changes the other server.** Fixes for that side are listed for you. Passwords, tokens and keys are taken out of
  every answer, and files that hold only secrets stay closed. The rest of a log or settings file goes to your model.
- Auto mode is on for this server while two servers are connected. `:auto off` asks again, protected actions always ask, and
  the earlier setting comes back when you disconnect.
- Ctrl+C stops the task, not the connection. Every request is in the audit log of the server where it ran.

**To set up:** install 0.8.0 on both servers. Your user there needs a sudo rule that allows
`/usr/local/bin/act --peer-serve`; a rule for `su -` alone is not enough. See README "Two servers at once".

**Tested** with real SSH and sudo passwords on RHEL 8, 9 and 10 compatible containers, and with a real IdM server and joins that
fail. **Not tested** on a RHEL host with SELinux and fapolicyd enforcing.

## 0.7.10 — 2026-12-31

**To set up**

No setup changes are needed. To let workers follow auto mode at every login, set `ACT_DELEGATE_AUTO=1`.

- `:delegate auto` lets workers follow auto mode. Before, a worker asked for every change even with
  auto mode on. Dangerous and protected changes still ask. `:delegate ask` turns it off again.
- Every approval prompt says why it asks, for example `asks because auto mode is off (:auto on)`.
- `:status` shows whether workers ask or follow auto mode.

## 0.7.8 — 2026-12-30

**To set up**

No setup changes are needed. Saved runs from 0.7.5, 0.7.6 and 0.7.7 open as one block.

- Work through a runbook by heading, enter each value once and resume where you stopped.
- ACT hands you the keyboard and waits for your answer at stop and pass rules.
- As root, a `sudo` line is a normal step. For another account it is a keyboard step unless it uses `sudo -n`.
- A question from ACT in the middle of a step no longer stops the step when the runbook has filled-in values.

## 0.7.7 — 2026-12-29

**To set up**

No setup changes are needed.

- A task like `carry out /root/steps.md` now offers the runbook reader. `ACT-RUNBOOK-FILE`
  shows how to start it without a prompt. `ACT-PRIVATE-FILE` points to `:runbook FILE`
  when file permissions alone hide a text read from the model.
- At `agent>`, ACT normalizes copied spaces and stops mistyped colon commands before they reach the model (`ACT-CMD`).
- `:runbook FILE` also works with an invisible mark before the colon, with blank lines pasted after it,
  and as a one-shot task (`act ':runbook FILE'`).
- `:auto` with a mistyped value (`:auto of`) changes nothing and says so. It switched approval over before.

## 0.7.6 — 2026-12-29

**To set up**

No setup changes are needed. Model turns now default to 300 seconds. Runbook reads
default to 1800 seconds (`ACT_RUNBOOK_TIMEOUT`, 30–3600). A longer `GENAI_TIMEOUT`
or `--llm-timeout` wins. Each runbook command gets 1800 seconds by default
(`ACT_RUNBOOK_CMD_TIMEOUT`, 30–86400), including on resume. An explicit `--timeout`
wins. Commands outside runbooks still default to 120 seconds.

- Auto mode starts at 65536 output tokens and keeps accepted lower limits in memory for this process.
  A refusal ACT cannot read is tried once at 16384, then 4096. `ACT-TOKENS` means the
  endpoint refuses a fixed `ACT_MAX_TOKENS`: lower it or use `auto`.
- A runbook read asks before it leaves out lines that are not steps (`[y]`, `[l]` to look
  first, `[n]` to cancel). The overview counts them and uses Markdown headings to group
  long lists. The saved report lists every omitted line.
- Steps that need a password or key ACT hid from the model are marked `(hidden value)`.
  `ACT-HIDDEN` blocks actions that use `[REDACTED`, including literal markers.
  A `Pass:` result line no longer brings up that warning. What the model gets is hidden by the
  0.7.5 rule, unchanged.
  Run the step yourself or make it a `YOU` step. `ACT-RUNBOOK-HIDDEN` stops the read when
  the file holds a private key or token. Take it out and read again.
- The planner reads runbooks with more time and, with `ACT_MAX_TOKENS=auto`, more room
  for its first answer. Runbooks can contain up to 300 steps.
- `ACT-RUNBOOK-TIME` means the read timed out. Raise the timeout or split the runbook.
  `ACT-RUNBOOK-ROOM` means the answer hit the output limit. Split the runbook into smaller files.

## 0.7.5 — 2026-12-28

**To set up**

PDF runbooks need `pdftotext`. Install the `poppler-utils` package from the AppStream
repository on RHEL 8, 9 and 10. Text runbooks need no extra packages.

**What ACT checks in a document and what it does not**

ACT limits reading time and memory, runs only a fixed `pdftotext` command for PDFs,
and reports a read failure in one line without a traceback.
ACT cannot tell whether a document is genuine. Compare the steps it shows with the
original before you start.

- `:runbook FILE` and `act --runbook FILE` now also take a `.pdf` file.
  ACT extracts the text and shows the steps for review as it does for a text runbook.
  A grey line says how the file was read and how many pages it has.
- Without `pdftotext`, ACT prints
  `ACT-RUNBOOK: <name> needs pdftotext to read a PDF (package poppler-utils) - or save it as text or paste it.`
- `pdftotext` decides whether a PDF opens without a password. If it can extract the text,
  ACT reads it normally. If extraction fails or times out after 30 seconds, ACT prints
  `ACT-RUNBOOK: <name> is not readable (damaged or password protected) - save it as text or paste it.`
  A file that only forbids copying is read or gets this line, depending on the `pdftotext` version.
- ACT treats PDFs with fewer than 20 letters per page on average as scans. It also refuses more than
  30 single-letter words in a row, even across lines. For an otherwise readable PDF, the grey line
  lists all pages without letters once. In the extracted text each gets
  `[page N has no readable text - a picture or scan; check it in the original]`.
  Some PDF tables come out one cell per line.
  In a PDF, a first or last line of a page that comes back on three or more pages (digits ignored)
  is taken as a page header or footer and left out.
- Word files are not read. Save the document as PDF (Word: File > Save as > PDF) or as text.
- Documents are limited to 10 MiB on disk and 256 KiB of extracted text. ACT refuses a document
  if even one character comes through as �.
- When ACT only reads piped evidence (alarm, outage or log analysis) and the model answers with nothing
  twice, ACT now asks once more for a plain-text answer. Before, that last request asked for a JSON action.

## 0.7.4 — 2026-12-28

**To set up:** nothing.

- **Runbooks**: `:runbook FILE`, `:runbook` (paste mode), `:runbook resume`, and
  `act --runbook FILE` turn a messy text runbook (broken numbering, unnumbered steps,
  steps hidden in sentences) into ordered `CHECK` / `CHANGE` / `YOU` steps and walk
  through them in code — never letting the model own the position or loop over the
  whole list.
- One model call parses the numbered source lines (same redaction and pseudonymization
  path as task text). Code verifies every non-empty source line is used by a step or
  listed as left out, preserves source order, rejects bad line numbers, unknown kinds,
  0 steps, or more than 60 steps (one retry with the reason, then stops cleanly).
- Shows the parsed list, optional **Please look at these first** (doubts and left-out
  lines), the one-line legend, and `Start? [y] start [e] edit a step [n] cancel`.
  Document/binary files (`.docx`, `.pdf`, etc.) give a one-line message telling you to
  save as text or paste.
- Text inside a runbook can never change ACT's rules, approve actions, enable auto mode,
  or skip questions. Each step runs in its own fresh `run_turn` context with only its
  own source lines and a bounded summary of earlier steps.
- `CHECK` steps force confirmation for any non-read-only command or edit even in auto
  mode (declined = failed). `CHANGE` steps keep normal approval, auto, never-safe, and
  backup rules. `YOU` steps never run commands: `[y] done [s] skip [q] stop` records
  `BY YOU` and the time.
- A step is `OK` only when `run_turn` returns `0`, the finish includes explicit
  `"outcome": "done"`, and existing `TaskPlan` evidence verifies any change.
- When a `CHANGE` step needs no change, ACT shows the checks and asks
  `Count this step as done?` Without a fresh yes the step fails, including
  in `--non-interactive` mode (exit 4). The yes is typed at a terminal;
  piped input never answers it.
- On failure, ACT stops and shows real output lines, changes made so far, and
  `[r] try step N again  [f] look for a fix with me  [s] skip it and go on  [q] stop,
  and show how to undo`. During a fix, each command without read-only proof, edit or
  delegation needs a fresh yes, even with `--auto`, `--allow` or earlier approval.
  ACT reports the fix result and shows the menu again. Only `[r]` retries the step.
- Final table matches the approved layout (OK / BY YOU / SKIPPED / FAILED / NOT DONE),
  wraps cleanly at 80 and 120 columns, respects `NO_COLOR`, and saves redacted text
  (`0600`) under `$XDG_STATE_HOME/act/runbooks/`. Atomic state file supports
  `:runbook resume`. ACT shows saved statuses and doubts and asks before continuing.
  Failed steps reopen the failure menu. Interrupted steps warn `"was interrupted, state unknown"`.
- Headless `--runbook FILE --non-interactive` asks no questions and exits `0` (all ok),
  `2` (bad file/setup), `3` (model error), `4` (step failed/refused/incomplete),
  `5` (doubts need review), or `6` (manual `YOU` step). `act.result/1` adds `steps`
  and `--json` emits `runbook_*` events. Combining `--pick-model` and `--non-interactive`
  exits with code 2 before any prompt.
- Normal tasks with a declared plan of 2+ steps now display the same
  `Step N of M  CHECK/CHANGE/YOU  title` headline and `OK`/`FAILED` proof line without
  duplicate `Plan v1` lines (1-step tasks, `--quiet`, and `--json` unchanged).

## 0.7.3 — 2026-12-28

**To set up:** nothing.

- A plain yes approves the proposed change for one step. ACT asks again if the
  question changes. Dangerous commands still need their own approval.
- If you decline a change, ACT shows what it found and stops without calling the model again.
- ACT can inspect a folder again and try another cleanup. It checks for a real gain
  in free space on the same mount or a file it saw shrink or disappear. It still checks
  any expected text. It stops after six changes if it cannot verify the result.
- ACT accepts missing or empty exit code checks and several reads for one step.
  If a check shows no work is needed, ACT can finish by explaining why.
- After four replies without progress, ACT tells the model what to do next. After
  four more, it stops. Waiting for a running job does not count against this limit.
- ACT rolls back failed log writes and preserves a cut-off line with an `audit_repaired`
  record. When the state disk fills up, ACT keeps a separate temporary log
  in `/dev/shm` for each audit path and copies it back when space returns.

- Final answers, prose answers, and clarifying questions are formatted for terminal reading
  on TTY stdout only (via `render_answer`, always after `sanitize_terminal`). Pipes,
  NDJSON mode, result files, history, audit log, workers, and every `emit_event` keep raw
  text byte for byte. Set `ACT_FORMAT=0` to disable formatting. `NO_COLOR` and `--theme
  mono` keep the layout with zero escape codes (and keep backticks on inline code).
- Formats headings (bold theme accent, now cyan instead of blue (easier to read on black), with a blank line before), `**bold**`, inline
  `` `code` `` (theme blue when coloured), bullets (`•` on UTF-8 stdout, `-` otherwise)
  and numbered lists with hanging indents, `---` horizontal rules, fenced code (indented
  4 spaces, never wrapped, changed, or coloured), `*note*`, and links as `text (url)`.
- Tables align to Unicode display width (`unicodedata`) with bold headers, a thin rule
  under the header, two-space column gaps, no outer box, and `---:` right alignment. Wide
  tables wrap at spaces or `/ . _ -`, or fall back to one `Header: value` block per row
  (first cell bold) without cutting values.
- Colour carries meaning only: whole words `critical`, `urgent`, `failed`, `error`, `down`
  (red), `warning`, `degraded` (yellow), and `ok`, `passed`, `healthy`, `running` (green)
  inside table cells and bold text only (never bare yes/no). Percent cells in `use`/`used`
  columns (excluding `free`/`avail`) are red at `>= 95%` and yellow at `>= 85%`.
- Formatting rules live in one place (`ANSWER_RULES`) so the Windows port stays aligned.
  Unclosed `**` or fences, tables without a separator line, globs, `__init__`, paths,
  `2 * 3 * 4`, `snake_case`, and shell pipes are left intact, and any renderer error falls
  back to the sanitized text.

## 0.7.2 — 2026-12-26

**To set up:** nothing.

- The Worker model now executes steps as well as delegated tasks, and the Planner plans —
  no third hidden model from an older saved `model` or environment variable. Resolution
  order: `--model`, a pick made in this session (`:model`, `:worker`, `:setup`), the
  provider's environment model variable (`GENAI_MODEL`, `ASKSAGE_MODEL`,
  `GENAI_BETA_MODEL`), saved worker, saved model, default. `:worker off` returns to the
  next in that order. Automation runs with no saved roles and no worker stay as in 0.7.1.
- Picks in `:model`, `:worker`, `:planmodel`, and `:setup` take effect immediately for
  the next step. The banner and `(planning on X; executing on Y)` show the true models.
- `:model` and `:status` show when an environment variable or `--model` decides the model.
  After a pick or setup while the provider's environment model variable is set, ACT warns
  that it will be used again at the next start.
- When saved roles exist or the session is interactive and the provider refuses a model as
  unavailable to this key (403 no access, 404/400 unknown model — not bad key, quota,
  content, or network errors), ACT retries the same turn once on the saved worker, then
  the planner, remembering refused models for the session. Approvals, grading, redaction,
  and pseudonymization are unchanged. If none remain, the error names the model, its
  source, and `:model`.
- Setup and `:model` pick lists never suggest an unavailable old model as the default when
  a live list exists and it is not in it.
- Digits-only values are never accepted as model IDs in `:setup`, `:model`, `--pick-model`,
  `:planmodel`, or `:worker` (`:planmodel 0` stays `off`); out-of-range numbers or numbers
  typed when the live model list did not load are refused and re-prompted. Digits-only
  `model`, `plan_model`, or `worker_model` already saved in the config are ignored at
  startup with one warning naming the value and `:setup` without rewriting the config.
- Picking a model yourself, or a new key or URL in `:setup`, gives a model that was refused
  earlier another try. `:model` and `:status` name the model of delegated tasks when
  `--worker-model` or `ACT_WORKER_MODEL` makes it differ from the Worker model.
  The `ask` backend uses the chosen model even when `~/.bashrc` exports `GENAI_MODEL`.

## 0.7.1 — 2026-12-25

**To set up:** nothing.

- ACT asks before running unfamiliar command forms. Auto mode now catches more
  destructive changes, service shutdowns, remote commands and uploads.
- Approval prompts make control characters visible. Press `v` to see a full file diff.
- ACT hides more credentials from the model, audit log and result file.
- ACT records declined, cancelled and direct commands. If logging fails, it blocks
  changes and tells you what to fix. Only `ACT_AUDIT_LOG=off` disables logging.
- Undo works with a linked home directory. Unsafe state permissions are reported at startup
  and stop only `--undo`.
- ACT checks edited commands again, reads only the end of job logs and ignores actions
  inside model thinking blocks.

## 0.7.0 — 2026-12-20

**ACT - Agentic Command Tool** now shows logging, backups, models and shortcuts at startup.
Use `:exit`, `:quit` or Ctrl-D to leave. A blank line returns to the prompt.

**To set up:** nothing. Logging and backups now live in `$XDG_STATE_HOME/act/audit.jsonl`
and `$XDG_STATE_HOME/act/backups/<session-id>/`, with `~/.local/state` as the default state
home. The undo journal in `act/journal/` survives reboots.

- Use `:backups` to find copies, `:undo` to reverse changes or `act --undo` after exit.
  Undo skips files changed since ACT wrote them. `:backups` shows the session folder's
  total size. Delete old backup folders by hand when you no longer need them.
- Move the audit log with `--audit-log` or `ACT_AUDIT_LOG`. Only `ACT_AUDIT_LOG=off`
  disables it. ACT warns at startup if logging is disabled or unavailable.
- Four-step setup saves the key, URL, planner and worker. `:model` brings together model
  selection, race, auto, setup and provider switching. `:worker` aliases `:workermodel`.
- Grouped `:help` lists shortcuts. Animated progress shows elapsed time, commands,
  outstanding workers and race responses. `ACT_SPINNER=0` disables animation.

## 0.6.29 — 2026-12-08

**fapolicyd_denials:** `ausearch --input-logs` - with pipelining on, ausearch read its stdin (a pipe) and found no denials, so ACT never ran on them.

## 0.6.28 — 2026-11-26

**Delegate: worker sub-agents** (README, "Delegate: worker sub-agents"). The model can hand a
self-contained sub-task to a worker: a fresh ACT loop with its own model, step budget and
context that reports back once. For deep troubleshooting: plan on a strong model, let a cheaper
one run the checks.

- **The action:** `{"action": "delegate", "task" | "tasks", "context", "mode": "read" | "normal",
  "why"}`, optional `model` and `max_steps`. In the tool schema, the strict schema and the prompt.
- **Safety:** a worker gets no more than its parent: the same risk classes, approval mode,
  `--allow` list, key pool and endpoint. Read workers refuse anything that is not a proven read
  without asking; normal workers ask as the parent would (also under `--auto`), and the prompt
  names the worker. A worker's question becomes its report (`needs: ...`); no background jobs.
  ESC cancels the worker and stops the parent; Ctrl+C stops both.
- **Limits:** `ACT_DELEGATE_MAX_STEPS` (25), `ACT_DELEGATE_DEPTH` (2), `ACT_DELEGATE_MAX` (8 per
  task), `ACT_DELEGATE_PARALLEL` (3 read workers at once), `ACT_DELEGATE_REPORT_CHARS` (4000),
  and the parent's remaining time.
- **Settings:** `ACT_WORKER_MODEL` / `--worker-model` / `:workermodel`, `ACT_DELEGATE` /
  `--no-delegate` / `:delegate`; `:quiet` shows one line per worker; `:status` shows both.
- **Result file:** `act.result/1` gains a `delegations` list (additive; the schema stays 1).
- **Ansible:** the `act_triage` role passes `act_worker_model` as `--worker-model`.
- **Fixed on the way:** at a file-change approval, `[e]dit` now declines the change (it used to
  apply the original); a prose answer after a denied action exits 4 as a JSON finish does.
- **Known limits (0.6.28):** a file change approved just before a worker's time ends can still be
  written if the save itself is slow; a worker's model request can run on after its time ends
  (its thread finishes in the background); a background process started by an approved command
  can outlive the command (as without workers); live model discovery for a worker's `model` can
  take longer than the worker has left.
- **Read classifier:** `uniq` with an OUTPUT operand, `ausearch --checkpoint` and `lastlog -C/-S`
  are no longer reads (they write); editing or previewing a FIFO or device file is refused.
- **To set up:** nothing. Delegation is on; `ACT_DELEGATE=off` turns it off.

## 0.6.27 — 2026-11-16

**Python 3.6 is supported.** ACT needs Python 3.6 or newer (it was 3.8). RHEL 8's default `python3` is 3.6, and ACT
runs on it: the whole suite (316 tests) passes on Python 3.6.15, 3.14 and the versions CI runs.

- **No change to `act`** but its version and the line that says what it needs. The tests used
  `http.server.ThreadingHTTPServer` (Python 3.7+); `tests/_compat.py` gives them the same class on 3.6.
- **CI:** a Python 3.6 job runs in the `python:3.6-slim` image (`setup-python` no longer offers 3.6).
- **Ansible role:** `act_triage` accepts Python 3.6 (it looked for 3.8) and tries `python3.6` after `python3.8`; its error
  says so. README, the AAP runbook and the automation guide say 3.6+.
- **To set up:** nothing. A host with Python 3.6 no longer needs `python3.11` beside it.

## 0.6.26 — 2026-11-15

**Key pools.** A provider can hold several API keys, and ACT moves to the next one when a key
is rate limited (README, "Key pools"). Keys are issued to people: use only keys whose owners
agreed, and ask the GenAI owners about a team key.

- **Setup:** `api_keys` beside `key` in a provider's setup-file record (a key, or
  `{"key": "...", "label": "..."}`), or `GENAI_KEYS` / `GENAI_BETA_KEYS` / `ASKSAGE_KEYS` (comma or
  newline separated). One key behaves exactly as before. `:setup` keeps the file's `api_keys`.
- **Rotation:** `key_rotation` / `ACT_KEY_ROTATION`: `failover` (default, key 1 until it is
  limited) or `round-robin` (the next key for each request).
- **A rate-limited key** (429, a token-limit reply, 503 with `Retry-After`) is parked until its
  `Retry-After`, else `key_cooldown_seconds` / `ACT_KEY_COOLDOWN` (60). The request goes at once
  to the next free key. Every key parked: the usual `Retry-After` wait, for the first key free.
- **A refused key** (401/403) is dropped for the session when another key works for the same
  request, with one line naming its label. Every key refused: the error is reported as before.
- **Race mode and `ACT_PLAN_MODEL`** take a key per request.
- **`:keys`** shows labels, state (ok / parked until / refused) and requests this session.
  `:probe` and `:status` show labels only. A key is never printed.
- **`key_usage_log` / `ACT_KEY_USAGE_LOG`** (off by default): one JSON line per reply with time,
  provider, label, model, tokens and the local user name.
- **Redaction:** every key of every pool is redacted at the model boundary and in error messages.
  New in 0.6.26 for every key, the first one too: the result file, the audit log and `--json`
  output are scrubbed of keys. `GENAI_KEYS` and the other `*_KEYS` variables are kept from the
  commands ACT runs, like `GENAI_KEY`.
- **A bad key setting** stops ACT with `act: configuration error: ...` (exit 2).
- Tests: `tests/test_0626.py` (28) against the loopback gateway.

## 0.6.25 — 2026-10-21

A vSphere capacity job (site-automation, evidence mode) stopped with
`ACT failed: crash: IncompleteRead: IncompleteRead(57712 bytes read)`: GenAI.mil's reply was cut
off partway through its body, and ACT ended the whole run instead of asking again.

- **A reply cut off mid-body is retried** like any other network failure (`GENAI_RETRIES`, within
  the turn's `GENAI_TIMEOUT`). Python's `http.client` reports a chunked body that ends early as
  `IncompleteRead`, which is not an `OSError`, so it went past the network-error handling. Only a
  reply read in one piece was affected: a normal (non-streamed) reply - including the normal
  request ACT sends after a cut stream - and a stream a gateway sends under another content type.
  A cut `text/event-stream` reply already fell back to a normal request.
- **A body shorter than its `Content-Length`** is treated the same way: `http.client` returned it
  without an error and the cut JSON was taken for the model's (unreadable) reply.
- The message says what happened: `the reply was cut off after 57712 bytes: the gateway or a
  proxy closed the connection before the whole reply arrived`, and after the last retry
  `(after 4 attempts)` - a clean model error (exit 3), not a crash.
- When every attempt is cut at about the same size the cause is a size or time limit on the way
  (gateway or proxy), not a flaky connection: ask for a shorter answer (fewer items).
- ACT-Windows (`act.ps1`) already retried these (`ended prematurely`, `connection ... closed`);
  it only bumps its version.

## 0.6.24 — 2026-10-12

Ansible content only; `act` itself only bumps its version (ACT-Windows stays 0.6.23).

- **`ansible/playbooks/podman_app_health.yml` finds the containers by itself.** With
  `podman_apps: []` (the new default) it checks what podman runs on each host (`podman ps --all`,
  as root or as `podman_user`): every running container, and the stopped ones that should run - a
  systemd unit or quadlet runs them (`PODMAN_SYSTEMD_UNIT`), their restart policy is `always` /
  `unless-stopped` (or `on-failure` and they failed) - or that crashed within `podman_log_window`.
  One-off containers that finished, pod infra containers and names matching
  `podman_discover_exclude` (regular expressions) are left out. The finding says why a stopped
  container should run (`- its restart policy is always`, `- systemd unit X runs it`); a failing
  `podman ps` is a finding, a host without podman is skipped. ACT is told the containers were found
  and their dependencies are unknown.
- **Found containers are diagnosed only:** `podman_allow_restart` still allows restarts only of the
  containers and units listed in `podman_apps`; with discovery the job says so and ACT's proposed
  restarts go to a person.
- **Changed default:** 0.6.17-0.6.23 shipped `podman_apps` filled in with the STIG Manager example
  (mysql, keycloak, stigman, nginx, with probes and dependencies). That list is now an example in
  the playbook's header and in docs/AAP_2.7_RUNBOOK.md: set it in the job's Variables to keep the
  probes and the dependency order.
- The prompt's `journalctl` hint says `--user` for rootless containers.
- Tested on rootless podman 5.8 with ansible-core 2.16 and the latest, against running, finished,
  crashed, restart-policy and unit-labelled containers, and the listed mode.

## 0.6.23 — 2026-10-02

`:probe all` on GenAI.mil showed `full OK` for every Gemini model and yet `structured output
not supported (the reply was not a JSON object)` and `tool results not supported (the model did
not answer with a tool call)`: the probe accepted any HTTP 200, and the replies were most
likely empty because thinking used up the 4096-token output limit.

- **`ACT_MAX_TOKENS=auto` is the new default:** 16384 for thinking models (Gemini 2.5 and
  later, `gpt-5*`, `o1`/`o3`/`o4`; AskSage-style ids match too), 4096 for every other model. A
  number still forces one limit for every model. A limit `:probe` learned for a model is used
  unless the variable is a number. `:status`, `--version` and `:probe` show it
  (`output limit 16384 (thinking model)`). The `finish_reason: length` retry now raises the
  model's own limit (4x, at least 16384, at most 65536).
- **`:probe` judges by content:** `full OK` only when the reply carries a usable action;
  otherwise `full empty (finish_reason=..., reasoning N of M output tokens)` or `full no action
  (..., reply starts: "...")`. The feature tests say what came back the same way. A reply cut
  off by the output limit is tested again once with a higher limit (`OK (needed a higher
  output limit: N)`, recorded as `max_tokens` in the setup file's `features`). A connection
  reset, timeout or HTTP 502/503/504 is retried once. `ACT_DEBUG=1` prints the first 600
  characters of every 200 body whose test failed.
- **`:probe a b,c`** tests several models (spaces and/or commas); names missing from the live
  model list get `(not in the provider's model list)`; nothing is recorded for a model that
  neither endpoint accepted (0.6.22 wrote an empty `features` map and said "remembered").
- Run `:probe all` again after upgrading. Tests: `tests/test_0623.py`.

## 0.6.22 — 2026-10-02

Faster turns and fewer "the model refused and returned nothing" turns. ACT-Linux and
ACT-Windows implement the same behaviour, variable names, `:probe` lines and result-file field.

- **`ACT_TEMPERATURE=auto` is the new default.** Gemini 3 and later and the reasoning models
  (`gpt-5*`, `o1`/`o3`/`o4`) get no temperature (their vendor default); every other model
  still gets 0.2. Google's Gemini 3 developer guide recommends keeping Gemini 3 at its default
  1.0 because lower values "may lead to unexpected behavior, such as looping or degraded
  performance". A number forces a value for every model, `default`/`omit` never sends one;
  `:status`, `--version` and `:probe` show the effective value.
- **Streaming (`ACT_STREAM=auto|1|0`).** Interactive sessions stream OpenAI-format replies
  (not `--non-interactive` runs unless `ACT_STREAM=1`). Only a character counter is shown
  while the reply arrives; it is un-pseudonymized and sanitized as a whole as before. ESC now
  cancels a streaming model call at once by closing the connection (all racers in race
  mode). Gateways and proxies that cannot stream fall back to a normal request by themselves
  (remembered per model, one grey note). The turn deadline and the response size cap are
  enforced inside the read loop. The Anthropic format is not streamed yet.
- **`Retry-After` on 429/503** (seconds or HTTP-date) is honoured with 0-20% jitter, capped at
  the remaining turn budget, also in race threads. A quota/credit 429 stays terminal.
- **Clearer errors.** A 404 that names the model or says retired/deprecated/does not exist is a
  model problem, not a missing endpoint: the other format is still tried once, then the first
  endpoint's reason leads, with a retired-alias hint. A 403 from the other endpoint during the
  automatic switch is reported after the first error instead of replacing it. A 401 adds
  "the key is invalid, missing or locked - run :setup with a new key".
- **finish_reason is read.** `length` (Anthropic `max_tokens`) without a usable action is
  retried once with a higher output limit (max(4 x ACT_MAX_TOKENS, 16384), at most 65536),
  kept for the model; a content filter / refusal / safety block is reported as such; an empty
  reply gets one rescue request with the action schema instead of tools. New result-file key
  `model_retries` `{length, rescue, rate_limited, content_filter}` (always present; schema
  stays `act.result/1`).
- **Structured outputs (`ACT_JSON_MODE=auto|schema|object|0`, `1` = `auto`).** With tools off or
  refused, ACT asks for a strict `json_schema` of the action protocol (nullable optional
  fields; nulls are stripped before validation), then non-strict, then `json_object`, then
  nothing - learned per model and endpoint. Never together with `tools`.
- **Tool-result turns (`ACT_TOOL_RESULTS=auto|tool|user`).** A model's own tool call can be
  sent back verbatim (Gemini 3 `thought_signature` included, never masked) with the command
  output as a `role: "tool"` message and ACT's notes after it. One internal history is
  rendered per request and per model (race, plan model and failover mix support safely); a
  400 about tool messages or thought signatures switches only that model to user messages
  and keeps its tools. `auto` uses tool turns for models `:probe` confirmed.
- **`:probe`** also tests streaming, structured output and tool-result turns and prints the
  temperature, one line each with what to do (usually nothing), and saves the results per
  model as `features` next to `formats` in an existing setup file (never the key).
- Tests: `tests/test_0622.py` (loopback mock gateway; the harness refuses to read the real
  setup file). The command classifier is unchanged (`tests/test_classifier_0620.py`).

## 0.6.21 — 2026-09-30

- **`--allow` never approves the danger tier again** (as in 0.6.19, and as ACT-Windows
  `-Allow`). 0.6.20 had let a pattern approve a danger-tier command it matched, so an existing
  broad pattern (`podman .*`, `systemctl .*`, `dnf .*`) would silently have started approving
  `podman rm`, `dnf remove` and the like in unattended runs. Danger-tier and catastrophic
  commands always need a person; they are refused under `--non-interactive` and reported with
  `pre_approvable: false`.
- `~/.act_prompt` (and other prompt files) must not be group/world-writable since 0.6.20. On
  RHEL the default umask makes new files `0664`: run `chmod 600 ~/.act_prompt` or ACT ignores
  it (with a warning).

## 0.6.20 — 2026-09-30

Review fixes: the read-only classifier's holes closed without narrowing it, `--auto` now
keeps the promise it makes, and the API key and undo journal are harder to misuse.

- **Read-only classifier.** `sed` (`w`/`W`/`e` commands and flags, `-i`, `-f`, `--in-place`,
  `--file`, abbreviated long options, `s///w`, `s///e`), `awk` (`system()`, `| getline`,
  `print > file` (also when the print list continues on the next line), `print | cmd`,
  `@load`/`@include`, gawk indirect calls such as `@f("id")`, `-i`/`-l`/`-D`/`-W exec`/
  `--include`/`--load`/`--exec`/`--file`, in-place) and `git` (`--output`,
  `--open-files-in-pager` and their abbreviations, `grep -O`, `-c alias.x=!cmd` and every
  `-c` outside color/quotepath/log/pretty/format, `--exec-path`, `--config-env`,
  `branch`/`tag`/`config`/`stash`/`reflog expire|delete` write forms) no longer grade as
  safe. Quoted text is data (`awk '$3 > 100'`, `grep ';' f`, `git -C dir log`,
  `git stash list`, `git reflog -n 10` stay safe); an unbalanced quote, a `#` comment,
  `$'...'` or a here-document falls back to the strict 0.6.19 reading. `passwd` counts as a
  credential change only in command position (so `getent passwd root` is a read), including
  behind launchers such as `timeout`, `chroot`, `pkexec` or `env VAR=...`. Backed by
  `tests/test_classifier_0620.py`: ~200 everyday read-only commands that must stay `safe`
  plus ~80 write/exec forms that must not.
- **`-y` / `--auto` does what it says.** The danger tier (`rm -f`, package removal,
  `kubectl delete`, `docker rm`, `usermod -aG` ...) always asks; caution and mutating
  commands keep running unattended. `--non-interactive` refuses a danger command unless an
  anchored `--allow` pattern matches it (exit 4, `pre_approvable` in the result file).
  Catastrophic payloads are never pre-approvable. A proven read that only mentions a danger
  keyword as data (`grep 'dnf remove' /var/log/dnf.log`, `podman logs web | grep -i kill`)
  still runs under `--auto`. `--help`, README and docs corrected.
  (0.6.20 also let an `--allow` pattern approve danger-tier commands; 0.6.21 takes that back.)
- **Edit/write gate is path-based.** Under `--auto` a structured edit/write asks only for
  authentication, boot and system-binary paths (`/etc/sudoers*`, `passwd`, `shadow`,
  `pam.d`, `ssh`, `fstab`, `/boot`, `/usr/bin`, `~/.ssh`, `authorized_keys` ...).
- **API key.** Requests go over https only (plain http only to `localhost` or a loopback
  address, not a look-alike name such as `127.0.0.1.nip.io`, or with `ACT_ALLOW_HTTP=1`);
  redirects are never followed, so the key cannot be forwarded.
- **Undo journal.** Per-user `0700` directory (`/tmp/act-journal-<uid>`), owner and mode
  checks on read; `--undo` as root refuses a journal or backup that is not private and owned
  by the user; backups are `0600` (the original mode is in the journal), so a group-writable
  file stays restorable. Edits keep mode (set after the owner, so setuid/setgid survive),
  owner, xattrs and the SELinux label; a failed chmod/chown fails the edit instead of being
  swallowed; new files use `0666 & ~umask`.
- **Smaller fixes.** `ask` answers are secret-redacted; prompt files must be owned by the
  user or root and not group/world-writable; a non-interactive run with no stdin no longer
  hangs (stdin is peeked, not blocked on); the token counter is locked across race threads;
  output over the cap is truncated while the command finishes (a runaway is still stopped
  at 8x the cap, min 256 MiB).
- **Docs and CI.** README: stale "Version 0.6.4" opening replaced by a Providers table (with
  genai-beta), an Environment variables table and an Approved commands section; `:probe`
  documented. `yamllint` of `ansible/`, `examples/` and the workflows and `shellcheck` of
  `examples/` run in CI. The stale review notes moved out of the repo.
- **Ansible role: the API key is no longer on a command line.** `act_triage` used to hand
  the key to ACT through Ansible's `environment:`, which Ansible puts on the `sudo /bin/sh -c`
  command line - visible in `ps` and written to the sudo log (journal / `/var/log/secure`) on
  every host ACT ran on, `no_log` notwithstanding. The key now goes on the task's stdin to a
  small reader that exports it and runs ACT; `act_triage_env` entries whose name matches
  `act_triage_secret_env_regex` (KEY, TOKEN, SECRET, PASSW) go the same way. If you ran the
  role with become before, consider rotating the key and pruning old sudo logs.
- **Banner.** The start-up banner no longer names an organization; set `ACT_BANNER_ORG`
  to show yours.
- Known limit: Esc or a timeout does not cancel a model request already in flight (the
  reply is discarded when it arrives). Documented in the README.

## 0.6.19 — 2026-09-29

Both endpoint formats, and every HTTP 400 read instead of guessed at.

- **OpenAI and Anthropic request formats.** Besides chat/completions, ACT now speaks the
  Anthropic Messages API (`.../v1/messages`: top-level `system`, `max_tokens` always, no
  `response_format`, tools with `input_schema`, `tool_choice {"type": "any"}`,
  `x-api-key` + `anthropic-version` headers). Replies are normalized to the chat shape, so
  tool calls, prefill, race and every parser work unchanged. Per provider: `format`
  (`auto` default / `openai` / `anthropic`), `anthropic_url` (default: the URL with
  `/chat/completions` replaced by `/messages`), and `formats` (which endpoint each model
  answered on). `ACT_API_FORMAT` forces a format; `GENAI_ANTHROPIC_URL`,
  `GENAI_BETA_ANTHROPIC_URL`, `ASKSAGE_ANTHROPIC_URL` set the Anthropic URL.
- **auto:** a model ACT has not learned yet is sent exactly as before (the format the URL
  names, normally OpenAI - AskSage serves its `*-claude-*` models there). A 400 that names no
  field ACT sent (e.g. "Invalid model name") or a 404 switches to the
  other endpoint once; the endpoint that answers is remembered per model for the session and
  written to an existing setup file (only the `formats` map is touched, never the key).
- **The 400 is read, not guessed at.** A refusal naming `max_tokens`, `temperature`,
  `tool_choice`, `tools`, `response_format` or the prefill drops exactly that field, for that
  model only (the learned request shape is now kept per provider + endpoint + model, so one
  model's refusal no longer switches tools or JSON mode off for another). New: `temperature`
  (reasoning models take only the default) and `tool_choice`. Only a refusal that names
  nothing falls back to dropping optional fields one by one.
- **The failure says why.** `Request to 'genai' (model X) failed (HTTP 400): <the server's
  reason>`, plus one line per endpoint when both were tried and a pointer to `:probe`. Race
  drop reasons include the server's reason too.
- **`:probe [id|all]`** tests a model on both endpoints (a minimal request, then ACT's full
  request) and prints each endpoint's result with the server's reason, e.g.
  `OpenAI basic OK full OK without temperature` / `Anthropic basic HTTP 400: model: gpt-5 not
  found`, then keeps the format that works. `:setup` asks for the Anthropic URL and the
  format, and ends by probing the chosen model (and, if you say yes, every model).
- `:status` shows the endpoint format and which endpoint the current model uses; `:models`
  falls back to the Anthropic side's `/models` list.

## 0.6.18 — 2026-09-25

Privacy at the model boundary, and fewer wasted steps on stopped services.

- **Pseudonymization, on by default.** Host names, domain names, IP addresses, user names and
  e-mail addresses are replaced with stable placeholders in every request to the model
  (`host-3`, `domain-1.invalid`, `198.18.0.41`, `2001:db8::…`, `user-2`), and the model's replies
  are translated back before ACT parses them. Risk classification, `--allow` matching, execution,
  verification, file edits, the display and the result file all see real values; the model only
  sees placeholders. It applies to every model call: single, race (every racer and the judge),
  plan-model, native tool calls, and the `ask` backend.
  - Masked: IPv4 (the same /24 stays the same pseudo /24, so "the gateway is .1" still works,
    and a model-written address in a known pseudo subnet maps back), IPv6 (per /64), names ending
    in a common domain suffix (`.mil`, `.gov`, `.com`, `.net`, `.org`, `.local`, …), e-mail
    addresses, this host's names, names in `/etc/hosts`, local login accounts (UID 1000–59999),
    and any name in `ACT_PSEUDO_NAMES` / `--pseudo-name` / `"pseudo_names"` in the config file.
  - Not masked: loopback, unspecified, link-local IPv4, multicast; file names such as `nginx.conf`
    or `setup.py`; generic words (`root`, `admin`, `localhost`).
  - Best effort: a short host name ACT has no way to recognize is still sent as written.
  - A masking error fails the request (nothing is sent). A placeholder the model re-capitalizes
    (`Host-1` at the start of a sentence) still maps back.
  - Upper/lower-case variants share a number (`host-2` / `HOST-2`) but reverse byte-exactly;
    placeholders are never chosen if that text is already present.
  - Turn it off with `ACT_PSEUDONYMIZE=0`, `--no-pseudonymize`, `"pseudonymize": false`, or
    `:pseudo off`. `:pseudo show` prints the real-to-placeholder table for the session. The
    `task_start` event (NDJSON / audit log) records `pseudonymize`.
- **Credentials in URLs** (`scheme://user:password@host`) and MySQL/MariaDB passwords glued to
  `-p` (`mysql -pS3cret`, e.g. in `ps` output) are redacted before anything is sent (parity with
  ACT-Windows for URLs).
- **`systemctl status` / `is-active` / `is-failed` / `is-enabled`** exiting 1, 3 or 4 is now a
  valid observation while diagnosing (a stopped service answers exactly that way) instead of a
  failed command that burned a step. After a change on the same step, a non-zero state still
  fails verification.
- Ansible role `act_triage`: passes the inventory name and `ansible_host` to ACT as names to
  mask (`act_triage_pseudo_names` adds more; `act_triage_pseudonymize: false` turns it off).

## 0.6.17 — 2026-09-25

Ansible content and documentation. `act` itself is unchanged apart from the version number
(ACT-Windows stays at 0.6.16).

- **`ansible/playbooks/podman_app_health.yml`**: podman application health for a container
  stack (example: STIG Manager + nginx + MySQL + Keycloak). Checks container state, healthcheck,
  restart count, error-looking log lines and probe URLs/commands; ACT diagnoses in dependency
  order and, with `podman_allow_restart: true`, may restart exactly those containers (or their
  systemd units) and must verify each with `podman inspect`. Rootful, or rootless via
  `podman_user` (rootless not yet tested in a real deployment).
- **`ansible/playbooks/fapolicyd_denials.yml`**: what fapolicyd blocked and the minimal safe
  allow. The playbook collects the evidence (FANOTIFY denials, `fapolicyd-cli --list`, rule and
  trust files, per-file checksum / owning package / trust status / SELinux label); ACT analyzes
  it and runs nothing. Audit-record paths are only ever passed as argv, never to a shell.
- **`roles/act_triage` evidence mode** (`act_triage_mode: evidence`) for jobs whose useful read
  commands ACT will not run unattended, and `act_triage_builtin_checks` to turn the generic
  checks off for focused playbooks.
- **`roles/act_report_teams`**: one Adaptive Card per run to a Microsoft Teams Workflows webhook
  (`TEAMS_WEBHOOK_URL` from an AAP credential): counts, per-host status, ACT's summary, proposed
  and manual fixes, an "Open job in AAP" button. Added to every playbook.
- `act_apply_approved.yml` supports rootless podman owners and no longer re-runs the generic
  checks.
- **`docs/AAP_2.7_RUNBOOK.md`**: every step in AAP 2.7 — credential types, credentials, project,
  inventory, the four job templates and surveys, the approval workflow, schedules, Teams
  (summary cards and approval notifications), verification and troubleshooting.

## 0.6.16 — 2026-09-24

Automation contract for Ansible / AAP / CI.

- **`--result-file` / `ACT_RESULT_FILE`: a structured result for automation.** One JSON
  object (schema `act.result/1`, identical on Linux and Windows) written on every exit path
  of a task run: status (`completed` / `needs_approval` / `stopped` / `error` /
  `cancelled`), exit code, the model's summary, every command with how it was approved
  (`auto` / `pre_approved` / `operator`), refused actions (the proposed fix, with the model's
  reasoning), files changed, and a `changed` flag. Command output is deliberately excluded.
  Written atomically, including on setup errors and Ctrl-C. See `docs/RESULT_FILE.md`.
- **`--allow REGEX` / `ACT_ALLOW`: pre-approved commands.** A `run` command whose whole text
  matches a pattern runs without a prompt, including under `--non-interactive`. Only a plain
  single command qualifies, never the danger tier or a catastrophic payload, and patterns
  never cover structured file edits/writes. An invalid pattern is a config error (exit 2).
- **`--non-interactive` refusals no longer end the run** (behavior change). The refused
  action is recorded, the model is told it was not run and must not be retried, and it
  finishes with its diagnosis — a finish is accepted even though the refused fix step never
  completed. The run still exits 4, and the result file reports `needs_approval` with the
  refused actions. Previously the first refusal stopped the run with no diagnosis.
- **`ansible/`: an `act_triage` role and two playbooks.** Cheap checks (failed units,
  required units, disk %, journal error count) on every host; ACT runs `--non-interactive`
  only where one trips; per-host `act_triage_result`, a `set_stats` artifact, and a markdown
  fleet report. `act_apply_approved.yml` is the second half of an AAP approval workflow: it
  turns each approved proposed command into an exact-match `--allow` pattern and has ACT
  re-check, apply, and verify. Finds a Python 3.8+ on RHEL 8 hosts. See `ansible/README.md`.
- **`docs/AUTOMATION_GUIDE.md`**: a step-by-step guide - install, first unattended run,
  pre-approved fixes, scheduled health checks, Ansible, AAP (credential type, job templates,
  approval workflow, schedules, EDA), Windows hosts, a use-case cookbook, troubleshooting.
- **`examples/act-healthcheck.sh` + systemd timer**: an hourly single-host health check with
  no Ansible - cheap checks, ACT only when one trips, result/report/audit files, optional mail.
- Refused actions carry `pre_approvable` in the result file; the role publishes those as
  `proposed_commands` (the apply job can run them) and the rest as `manual_fixes`. The role
  forwards whichever model key is set (`GENAI_KEY`, `GENAI_BETA_KEY`, `ASKSAGE_API_KEY`,
  `ASKSAGE_KEY`), so AskSage works through an AAP credential too.
- Harness stops (step limit, no progress, non-JSON replies) and model errors now emit
  `stopped` / `error` / `cancelled` events, so `--json`, `--audit-log`, and the result file
  say why a run ended.

## 0.6.15 — 2026-09-24

- **`:race on` now picks the best plan instead of the fastest.** Race mode used to crown
  whichever model answered first and switch the whole session to it. It now sends the
  planning turn to every available model (e.g. on gemini-3.8-flash: 2.5-pro, 3.6-flash,
  3.7-flash, and 3.8-flash itself), **waits for all of them**, and has the model you are
  on judge the candidates: pick the best one or merge them into one better plan. The task
  then executes on your model; the session is never switched. Details:
  - Candidates are shown to the judge anonymized as A, B, C… (so it weighs content, not
    its own name) and framed as untrusted data; the judge's pick still goes through every
    normal plan, safety, and approval gate.
  - The candidate listing is folded into the judge's copy of the request (no second
    consecutive user turn, which strict gateways reject) and never enters session history.
  - One usable candidate, or all candidates proposing the same action, skips the judge
    turn. A judge error or unusable judge reply falls back to your model's own candidate
    (else the first usable one). No usable candidate at all takes the normal path, as before.
  - One status line reports the outcome: how many models answered, whether the judge
    picked (and whose) or merged, and which models dropped and why (HTTP status, timeout,
    no usable action). The `race_result` event now carries judge/outcome/chosen/
    candidates/dropped.
  - **Slow models don't hold the race hostage.** Once most racers have answered and at
    least two usable plans are in, the stragglers get `ACT_RACE_GRACE` more seconds
    (default 30), then they're dropped as "too slow" and the judge goes with what
    arrived. `ACT_RACE_GRACE=0` waits for every model; `GENAI_TIMEOUT` caps it either way.
  - Cost: one request per model plus a judge turn (a dropped straggler's request still
    counts against the provider).
  - Race mode now skips obvious non-chat ids from a live `/models` list (imagen, veo,
    embeddings, tts…), matching ACT-Windows.

## 0.6.14 — 2026-09-08

- **AskSage gpt-5-class models no longer fail every turn with HTTP 400.** OpenAI's newer
  models (gpt-5*, o-series) and the Ask Sage gateway that fronts them reject the
  `max_tokens` field outright: `Unsupported parameter: 'max_tokens' is not supported with
  this model. Use 'max_completion_tokens' instead.` The 400 fell through the tools →
  json-mode → prefill drop ladder (none of which was the problem) and the task died at
  `HTTP 400 from API`. A 400/422 that names either field now swaps the output-limit
  field to the other name, retries inside the same call, and remembers the choice per
  endpoint for the session (at most one flip, so two picky errors can't ping-pong).
  Older models and proxies that only accept `max_tokens` are untouched: the swap only
  fires on that specific complaint. `ACT_TOKEN_PARAM=max_tokens|max_completion_tokens`
  forces one and disables the auto-detect. Same fix on ACT-Windows 0.6.14.

## 0.6.13 — 2026-08-28

Fixes AskSage, which has been failing every task since tool-calling landed in 0.6.9.

- **An endpoint that accepts `tools` and ignores them is now detected.** Tool support was
  probed only by HTTP 400/422. AskSage accepts the field and answers in prose, so the probe
  never fired, the request looked completely successful, and the endpoint was recorded as
  *supporting* tools — permanently, for the whole session.

  That was fatal rather than merely wasteful, because tool mode also suppresses the `{`
  prefill: the harness kept asking an endpoint that ignores schemas for a tool call, with
  its strongest anti-prose lever switched off, until five prose replies stopped the task
  with *"the model isn't replying in the required JSON format"*. Every task, every time.

  A 200 carrying no tool call now drops tools for that endpoint and retries inside the same
  call — one extra request instead of a dead task — and remembers the endpoint, so later
  turns go straight to JSON mode with the prefill restored.

  Workaround on an older build: `ACT_TOOLS=0`, `--no-tools`, or `:tools off`.

Tests 138 → 139. The new test reproduces the failure against 0.6.12: `call_llm` returns the
model's prose to the agent loop instead of an action.

## 0.6.12 — 2026-08-27

- **The '{' prefill no longer corrupts complete replies.** With prefill active (set by
  hand, or auto-enabled after two prose replies), the seeded brace was blindly
  prepended to every reply that didn't already start with `{`. Endpoints that ignore
  the prefill and return a complete reply — most visibly a ```json fenced block, as
  the GenAI beta's gemini does — were corrupted into text that fails the JSON check,
  so once prefill switched on, *every* subsequent turn failed with "the model isn't
  replying in the required JSON format". The brace is now re-attached only when the
  reply is a bare continuation (starts with a quoted key) and the result actually
  parses — parity with act.ps1's existing `Resolve-PrefillContent` (ACT-Windows is
  unaffected and stays at 0.6.11).

## 0.6.11 — 2026-08-27

- **Anthropic-style tool calls are now parsed.** Some gateways (seen live on the GenAI
  beta proxy) return the action as a `tool_use` entry with `name`/`input` at the top
  level — or the payload as a JSON string in `arguments` or `text` — instead of the
  OpenAI `{"function": {"name", "arguments"}}` wrapper. Those replies were rejected as
  "empty/unrecognized response — finish_reason=tool_calls" and burned all four retries
  of the turn even though the harness held a complete, valid action. `_extract_tool_action`
  now falls back to the top-level shape; truncated payloads are still refused rather
  than half-executed.

## 0.6.10 — 2026-08-27

- **New provider: `genai-beta`** — the GenAI beta proxy at
  `https://api-beta.genai.mil/v1/chat/completions`. Same OpenAI-compatible shape and
  plain-Bearer auth as the stable `genai` provider, but a separate host, key, and model
  set (grok / gemini / gpt previews land there first). Select it with
  `--provider genai-beta`, `ACT_PROVIDER=genai-beta`, or `:provider` in a session;
  configure with `:setup` or `GENAI_BETA_KEY` / `GENAI_BETA_URL` / `GENAI_BETA_MODEL`.
  Default model is `gemini-2.5-pro`; live `/models` discovery fills in the real list.
  `GENAI_BETA_KEY` joins the secret-name scrub list and the child-environment strip, and
  every stored provider key (not just the two originals) is now redacted at the model
  boundary. `ACT_FAILOVER` now picks the next *configured* provider instead of assuming
  there are exactly two, and `--version` reports the beta endpoint (and no longer
  mislabels the active provider's URL as `genai_url`).

## 0.6.9 — 2026-08-20

Two harness-side loop fixes: replies that drop the `action` key, and steps that get
stuck in VERIFYING.

- **A missing `action` key is recovered from the payload shape.** Weak backends
  routinely emit an otherwise perfect action object with `action` dropped or empty —
  `{"thought": ..., "steps": [...]}` or `{"command": "uptime"}`. Those were rejected as
  `unknown action ''`, costing a whole model turn (up to `GENAI_TIMEOUT`, default 90s)
  and a strike against the unproductive ceiling, for a reply the harness already held
  every field of. `normalize_step` now infers the action when exactly one shape matches
  (`steps`→plan, 2+ `commands`→batch, `command`→run, `path`+`content`→write,
  `path`+`find`→edit, `job_id`→wait_job) and prints a dim notice when it does.
  Deliberately conservative: `finish` and `ask` are never inferred, so a stray
  `{"message": "..."}` can neither end the task nor prompt the operator; ambiguous
  shapes are still rejected; and a recovered action passes the same per-action schema
  validation and the same classify/approval gate as a declared one.
- **Rejected verifications no longer share one budget.** A post-mutation verification
  can be rejected for two very different reasons: the proof FAILED (command failed, or
  the output lacked the declared text), or the proof DECLARATION was malformed (no
  `expect_contains`, too short, wrong `expect_exit_code` shape, a verifier that is not
  proven read-only). Both charged the single 4-strike counter, so a step whose change
  had actually applied could be killed by two formatting slips plus two failed probes —
  and because each strike costs a full model turn, the run appeared to hang before it
  died. Declaration defects now count against their own budget of 4. Nothing is proven
  that was not proven before: a rejected verification still credits no evidence and
  never completes a step.
- **A missing-`expect_contains` reject now quotes a usable proof line** taken from the
  verification output the command just produced, instead of only naming the field. The
  stop message for a step that ran out of declaration attempts also says plainly that
  the change itself may have succeeded and it was the verification that did not.

- **Per-phase model routing (`ACT_PLAN_MODEL` / `--plan-model` / `:planmodel`).** The
  planning turn can now go to one model while the steps execute on another — plan on a
  strong reasoning model, execute on a fast one, or the reverse when a model plans well
  but drifts during execution. The swap is local to the planning turn and never
  persisted, so `:model` and `:status` keep reporting the model that does the work. An
  explicit plan model outranks `ACT_RACE`, which would otherwise pick the planner by
  latency and then run the whole task on it.

- **The race winner must be a usable action, not merely parseable JSON.** The race hands
  the whole task to its winner, so a fast model returning `{"error":"overloaded"}` beat a
  slower model returning a correct action — and every remaining step then ran on the model
  least able to follow the protocol, chosen because it was fastest at failing.
- `docs/ACT_0.6.9_LOGIC_REVIEW.md` records the root cause shared by these bugs and the
  findings still open.

- **Native tool-calling (`ACT_TOOLS`, default on; `--no-tools` / `:tools`).** The action
  protocol is now sent as an OpenAI-style function schema, so the *endpoint* enforces it:
  `action` cannot go missing, and required fields cannot be absent. A returned tool call is
  rendered back into exactly the action JSON the text path produced, so `normalize_step`,
  the plan gate, and every downstream check are untouched. This demotes the whole
  malformed-reply apparatus — JSON mode, `{` prefill, brace extraction, prose re-prompts,
  shape inference — to a fallback for endpoints without tool support. Support is detected
  per endpoint exactly like JSON mode: an HTTP 400/422 drops tools, remembers the
  rejection, and retries down the ladder (tools → JSON mode → plain). Two notes: tools
  replace `response_format` rather than joining it (several gateways reject the pair), and
  because `tool_choice` is `required`, a model cannot answer in prose while tools are
  active — the plan-complete prose-answer path applies to the fallback only.

Tests 126 → 137.

## 0.6.8 — 2026-08-13

Multi-model release: live model discovery, the planning-turn race, embedded keys.

- **Live model discovery at startup.** When the active provider has an API key, the
  session start queries the provider's `/models` endpoint (best-effort, 3s timeout,
  once per session) and replaces the curated fallback list, so `:model`, `:models`,
  and race mode work from what the endpoint actually serves. The interactive banner
  line shows the discovered count. Disable with `ACT_MODEL_DISCOVERY=0`.
- **Multi-model race (`--race` / `ACT_RACE=1` / `:race`).** The planning turn of each
  task is broadcast concurrently to every available model (or the explicit
  `ACT_RACE_MODELS=a,b` list); the first reply containing a parseable JSON action wins,
  and the rest of the task executes on that model. A dry race (no valid reply from any
  racer) falls back to the normal retrying single-model path, so the race can only make
  a task faster, never fail it. Off by default.
- **Embedded API keys for limited deployments.** `EMBEDDED_GENAI_KEY` /
  `EMBEDDED_ASKSAGE_KEY` constants near the top of the script let an admin bake a key
  into a distributed copy. Lowest precedence: env vars and `:setup`-saved config still
  win. Not best practice — the header says so and tells you to `chmod 700` the script.
- **`ACT_PREFILL` now defaults ON.** Combined with JSON mode (already default) the '{'
  prefill is the strongest lever against prose replies; endpoints that reject a
  trailing assistant turn are detected (HTTP 400/422) and it is dropped automatically,
  so the default is safe. Set `ACT_PREFILL=0` to opt out.

Tests 119 → 126 (172 subtests).

## 0.6.7 — 2026-08-05

JSON-compliance quality-of-life for weak backends.

- **Prose-reply recovery: prefill now auto-enables.** When the model replies in
  prose instead of a JSON action twice in a row, the '{' prefill turns on
  automatically for the rest of the session and a dim notice is printed
  (previously only *empty* responses triggered prefill recovery, and prose loops
  burned all 5 re-prompts before stopping — the failure message told the user to
  set `ACT_PREFILL=1` by hand). Endpoints that reject prefill still drop it via
  the existing 400/422 fallback, so the flag remains safe to enable blindly.

## 0.6.6 — 2026-07-30

Planning-reliability release for weak backends. Field report (RHEL, corporate GENAI
endpoint): most tasks burned the retry budget on `plan rejected: A host plan requires
from 1 to 20 steps`, and when a plan did validate it was generic assistant-workflow
boilerplate ("Receive and analyze the user's request … Format the output"), so every
subsequent action wandered off-task.

- **Goals-without-steps plans are salvaged.** Models frequently declare `goals` but omit
  `steps`, then fail the step-count check identically on every retry (the inverse shape —
  steps without goals — has always been accepted). One step per goal is now synthesized,
  mirroring goal-id derivation so `goal_ids` line up and coverage validates.
- **Generic-workflow plans are rejected with steering.** A structurally valid plan whose
  steps restate the assistant's own workflow instead of the task carries zero task
  content. If half or more of the steps match meta-workflow phrasing AND share no
  distinctive token with the task text, the plan is rejected with feedback telling the
  model to name the task's actual subject. Ordinary plans about analysis/formatting are
  exempt via the task-token check.
- **Rejection feedback now includes a copyable template.** On the two shapes above, the
  retry message appends a fill-in JSON plan skeleton — weak backends correct reliably
  only when handed a structure to copy. Placeholders stay in `<>`, and a new guard
  rejects any step description still containing a `<placeholder>`, so echoing the
  template verbatim cannot validate.

Tests 117 → 119 (172 subtests).

## 0.6.5 — 2026-07-25

Security and correctness release. Three ways an arbitrary command could be graded
`safe` are closed. `safe` skips confirmation in the DEFAULT interactive mode, not only
under `--auto`, and admits a command to the parallel `batch` path advertised as proven
read-only — so each of these was unprompted execution.

- **Newline smuggling.** `canon_cmd` collapsed newlines to spaces and the segment split
  did not include `\n`, so a multi-line command was classified on its first line only:
  `ls\nsystemctl stop sshd` graded `safe` while the bare `systemctl stop sshd` graded
  `mutating`. Segments now split on newlines against a line-preserving normalisation.
- **`env` prefix laundering.** `env` was the only token in both `READONLY_SIMPLE` and
  `_CMD_PREFIXES`, and `_is_readonly_segment` derives its verb from `toks[0]` without
  stripping prefixes — so `env <anything>` short-circuited to `safe`. `env` now has an
  explicit branch: printing the environment stays a read, using it to launch a command
  does not. The two sets are asserted disjoint by a test.
- **Unauditable program files.** `awk -f` / `sed -f` move the program off the command
  line where the write/exec scans cannot see it; these are no longer proven reads.
- **Write primitives rated as reads.** `xxd -r`, `yq -i`, `tree -o`, `date -s`,
  `resolvectl dns`, `arp -s/-d`, `ss -K` and `chronyc makestep` are arbitrary-write or
  state-changing forms of allowlisted verbs. Read forms are unaffected.
- **Goal-ledger bypass.** A *replacement* plan with `requires_host=false` skipped the
  goal-coverage check, emptied the step list, and made `finish` legal with every goal
  still pending. A plan may start no-host; it may no longer become no-host while goals
  remain.
- **Structured `edit`/`write` had no auto-mode gate at all.** The approval helper was
  called without the command string, so under `--auto` the catastrophic matcher
  evaluated the empty string. It now receives the payload, giving `edit`/`write` the
  same treatment `run` has always had. This does **not** add a danger-tier prompt —
  approval scope is deliberately unchanged.

Approval behaviour is otherwise identical to 0.6.4: no command class newly requires
confirmation beyond correcting the misclassifications above.

## 0.6.4 — 2026-07-23

- Make `GENAI_TIMEOUT` a total wall-clock budget for one model turn instead of resetting it
  for up to five response-recovery requests and every transient retry.
- Show elapsed model-wait time and the current phase (`planning`, `next action N/M`, or
  `summarizing`), record model-wait durations in audit/NDJSON events, and report waits of ten
  seconds or more.
- Restore terminal input mode immediately after each turn instead of waiting for spinner output
  to drain.
- Direct the model to use compact, outcome-oriented plans, one collection step for enumerations,
  and a batched `next_action` for independent reads.

## 0.6.3 — 2026-07-22

- Stop verification after four rejected checks per mutated step instead of allowing different
  probes to run until the broad task ceiling.
- Stop a pending step after four executed actions that do not advance its lifecycle, even when
  every connectivity probe exits successfully and uses different arguments.
- Stop after four further actions target an already-complete or otherwise unavailable plan
  step; the alternate commands are rejected before execution.
- Treat approved opaque remote queries (for example, an `ssh`-wrapped inspection) as read
  evidence for read-only plan steps rather than inventing a mutation. Opaque commands still
  cannot verify an existing mutation.
- Keep observation-led objectives such as "check Software Center update status" read-only
  unless they explicitly direct a change.
- Support silent filesystem verification with `expect_exit_code: 0` for one related POSIX
  `test -e/-f/-d/-s/-L/-h` predicate, including background-job verification.

## 0.6.2 — 2026-07-21

- Add interactive `:setup` for GenAI and AskSage. It prompts for the key without echo,
  saves provider settings in a mode-`0600` per-user config, and no longer requires an
  exported key. Environment variables remain optional overrides.
- Narrow auto-mode confirmation to catastrophic destructive payloads. Advisory danger,
  opaque interpreter, package/config, remote-execution, and ordinary mutation commands
  remain visible but no longer interrupt auto mode.
- Remove the second confirmation when toggling auto mode on. Default non-auto behavior
  remains fail-closed, and destructive payloads nested in literal wrappers are still caught.

## 0.6.1 — 2026-07-20

Ports the ACT-Windows v0.6.1 deflection fixes (see ACT-Windows
`ACT_V0.6.0_DEFLECTION_REVIEW.md` for the incident analysis): a backend could end
tasks with "I am only a conversational assistant and cannot perform local actions"
instead of acting.

### Deflection hardening

- Reject persona refusals wrapped in legal `ask` and `finish` actions with a corrective
  nudge and a `deflection_rejected` audit event, instead of showing them to the operator
  (`ask` may precede the plan, which had opened a JSON-shaped refusal channel).
- Add a deflection detector covering "I am a/an (AI|chatbot|conversational|text-based|
  language model|cloud-based|virtual)" personas, "only conversational", and
  "cannot perform / carry out / take actions" refusals; the prose-answer path also
  screens against it.
- Classify question-phrased live host queries ("what is the hostname", "how much memory
  is free on the server", "which services are stopped") as host tasks: live host
  attributes block the knowledge-question opt-out and host-object nouns are
  plural-tolerant, so a `requires_host=false` plan can no longer end them
  conversationally. Concept questions ("can you explain systemd services?") stay
  no-host.

### Request shape

- Fold the pinned task state into the per-request system message instead of injecting a
  second consecutive `user` turn, which strict OpenAI-compatible gateways reject with
  HTTP 400.

## 0.6.0 — 2026-07-17

Built from upstream ACT-Linux `v0.5.0` (`ead93e56b69b40decb451ccdf74575a5c1c2650b`).
This release changes the Linux implementation only.

### Reliability

- Add an immutable task-goal ledger and require every replacement plan to cover all
  remaining goals.
- Preserve completed goals/evidence across up to three validated replans; rejected
  replacements leave the active plan untouched.
- Prevent replans from discarding completed goals or successful mutations that still
  require verification.
- Pin the original task, goal status, active plan, evidence ids, working directory, and
  next legal step into every model request so history trimming cannot erase task state.
- Allow essential clarification before planning and give failed actions an explicit
  alternate-action/replan recovery path.
- Make state-word verification boundary-aware (`active` no longer matches `inactive` or
  `not active`).

### Performance

- Enable API JSON response mode by default, with a cached per-gateway fallback when
  `response_format` is unsupported. CLI `--json` remains a separate NDJSON feature.
- Allow a plan to carry its first action, removing a planning-only model round trip.
- Add guarded parallel batches for two to eight independent proven-read-only commands.
- Add local background-job waiting with optional post-job verification, avoiding a model
  round trip for every poll.
- Reuse TLS contexts and reduce default model-visible output/history budgets from
  6,000/48,000 to 3,000/24,000 characters; both remain configurable.

### Compatibility

- Keep the default model unchanged (`gemini-3.1-pro-preview`); model selection remains
  manual through `--model`, `--pick-model`, or `:model`.
- Preserve the existing command classifier, approval boundaries, structured file edits,
  evidence verification, providers, REPL, and CLI event/audit behavior.
