# ACT - Agentic Command Tool

ACT 0.9.0 is a dependency-free Python command runner for Linux. It asks an
OpenAI- or Anthropic-compatible model endpoint for one action at a time, applies a local permission policy,
executes approved commands with the invoking user's host permissions, and returns
structured observations to the model.

## Providers

ACT talks to one provider at a time; each keeps its own URL, key and model, and `:provider`,
`--provider` or `ACT_PROVIDER` switches between them.

| Provider | `ACT_PROVIDER` | URL variable | Default URL | Key |
|---|---|---|---|---|
| GenAI | `genai` (default) | `GENAI_URL` | `https://api.genai.mil/v1/chat/completions` | `GENAI_KEY` |
| GenAI Beta | `genai-beta` | `GENAI_BETA_URL` | `https://api-beta.genai.mil/v1/chat/completions` | `GENAI_BETA_KEY` |
| Ask Sage | `asksage` | `ASKSAGE_URL` | `https://api.genai.army.mil/server/openai/v1/chat/completions` | `ASKSAGE_KEY` (or `ASKSAGE_API_KEY`) |

`genai-beta` is the beta proxy where previews land first; it is the same shape as `genai`
with its own host, key and model list (`GENAI_BETA_MODEL`, default `gemini-2.5-pro`; `:models`
shows the live list). Provider URLs must be `https://`: plain `http://` is accepted only for
`localhost`/`127.x` (a local model server) or with `ACT_ALLOW_HTTP=1`, and a redirect is never
followed, so the API key cannot be forwarded to another host.

## Key pools

A provider can hold more than one API key. ACT takes a key for each request. When a key is
rate limited, the same request goes at once to the next free key.

**Keys are issued to people.** Use only keys whose owners agreed to share them, and ask the
GenAI owners whether a team key fits your use better.

In the setup file, list the keys under `api_keys`, beside the single `key`. An entry is a key, or
a key with a label (the label names the owner or the key):

```json
{
  "key_rotation": "failover",
  "key_cooldown_seconds": 60,
  "key_usage_log": "~/.local/state/act/keys.jsonl",
  "providers": {
    "genai": {
      "key": "first-key",
      "api_keys": ["second-key", {"key": "third-key", "label": "team key"}]
    }
  }
}
```

Or set `GENAI_KEYS` (`GENAI_BETA_KEYS`, `ASKSAGE_KEYS`): keys separated by commas or new lines,
after `GENAI_KEY` when that is set too. Keys from the environment replace the file's.

- **One key** is a pool of one: ACT behaves as before.
- **Labels** default to `key 1`, `key 2` and so on, in the order given. ACT never prints a key:
  messages name the label, and `:keys` adds the last 4 characters of a long key.
- **`key_rotation`** (`ACT_KEY_ROTATION`): `failover` (the default) uses key 1 until it is
  limited, then the next. `round-robin` takes the next key for each request.
- **Rate limited** (HTTP 429, a token-limit reply, or 503 with `Retry-After`): the key is parked
  until the `Retry-After` time, else for `key_cooldown_seconds` (`ACT_KEY_COOLDOWN`, 60).
  The request is sent again at once on the next free key.
- **Every key parked:** ACT waits as it does today, until the first key is free again.
- **A bad setting** (an `api_keys` entry without a key, an unknown `key_rotation`) stops ACT
  with `act: configuration error: ...` (exit 2).
- **Refused** (HTTP 401 or 403): when another key works for the same request, the refused key is
  not used again this session, and one line names its label. When every key is refused, the
  request itself is the problem and the error is reported as before.
- **Race mode and `ACT_PLAN_MODEL`** use the pool too: each request takes its own key, so racers
  may use different keys.
- **`:keys`** shows each key's label, state (ok, parked until a time, or refused) and requests
  this session. `:probe` and `:status` show labels only.
- **`key_usage_log`** (`ACT_KEY_USAGE_LOG`, off by default): one JSON line per reply with the
  time, provider, label, model, tokens when the reply gives them, and the local user name.
- **Redaction:** every key of every pool is removed from what ACT sends to the model, from error
  messages, the result file (`act.result/1`), the audit log and `--json` output. Commands ACT
  runs never see `*_KEYS` variables.
- Formats and features that `:probe` learns stay per endpoint and model, not per key.

## Delegate: worker sub-agents (0.6.28)

The `delegate` action hands one self-contained sub-task to a worker: a fresh ACT loop with its
own model, step budget and context, that works on its own and reports back. It is meant for
deep troubleshooting: plan on a strong model, let a cheaper model run many similar checks or
follow a log trail, and keep their intermediate output out of the parent's conversation.

```sh
act --plan-model model-a --worker-model model-b \
  'The web service on this host is down. Delegate two read tasks: trace the first journal error back to its cause, and check the service dependencies. Explain which evidence links them.'
```

The model sends `{"action": "delegate", "task": "...", "context": "...", "mode": "read" | "normal",
"why": "..."}` (optional `model`, `max_steps`), or `"tasks": [...]` for several read tasks at once.

- **Fresh context.** The worker sees the system prompt, the parent's `context` and its task,
  never the parent's history. It starts in the parent's working directory.
- **Model.** The action's `model` when the provider lists it (an unknown model is refused, said
  on screen, and the default used). The default comes from `--worker-model`, `ACT_WORKER_MODEL`,
  the saved worker or the fast suggestion described below. A worker never races, and
  `--plan-model` does not apply inside it.
- **One report.** The parent gets one "delegate result" per action: status (`done`, `failed`,
  `budget`, `cancelled`, `refused`), the worker's summary, the commands it ran with exit codes,
  bounded evidence (`ACT_DELEGATE_REPORT_CHARS`), and its token use. The report is redacted and
  treated as untrusted data, like command output. It counts as evidence only when the worker
  ran a real command, and the parent still verifies a change before it finishes.

**Safety: a worker never gets more than its parent.**

- The same risk classes, approval mode, `--allow` list, key pool and endpoint as the parent.
- `mode: read`: a command that is not a proven read, and every file change, is refused without
  asking; the report says what the worker would need (`needs: ...`). Read tasks may run at once.
- `mode: normal`: one worker at a time. By default, workers ask for every change even under
  `--auto`. The prompt names the worker (`[worker 2 · model-b] wants to run: ...`).
  With `--non-interactive` a change needs a matching `--allow` or is denied (exit 4).
- `:delegate auto` (or `ACT_DELEGATE_AUTO=1`) lets `mode: normal` workers follow auto mode: with
  auto mode on, their ordinary changes run without asking. Dangerous and protected changes still
  ask, and so does every worker change during a runbook fix or when your task says to ask first.
  `:delegate ask` turns it off again. It has no effect while auto mode is off.
- A worker cannot ask the operator a question: its question becomes its report
  (`needs: <question>`). It cannot start or wait for background jobs.
- ESC (or quitting at a worker's approval) cancels the worker, and the parent stops as after a
  cancelled command. Ctrl+C stops the workers, then the parent.
- Limits: worker steps, nesting depth, workers per task, and time (the parent's remaining time).

| Setting | Default | Effect |
| --- | --- | --- |
| `ACT_WORKER_MODEL` | saved worker or fast default | Delegate model (`--worker-model`, `:worker` or `:workermodel`). |
| `ACT_DELEGATE` | on | `off` removes the action (`--no-delegate`, `:delegate on\|off`). |
| `ACT_DELEGATE_AUTO` | off | Workers follow auto mode (`:delegate auto\|ask`). |
| `ACT_DELEGATE_MAX_STEPS` | 25 | Model steps per worker; an action may ask for fewer. |
| `ACT_DELEGATE_DEPTH` | 2 | How deep workers may delegate again; 0 turns delegation off. |
| `ACT_DELEGATE_MAX` | 8 | Workers per operator task, nested workers included. |
| `ACT_DELEGATE_PARALLEL` | 3 | Read workers at the same time. |
| `ACT_DELEGATE_REPORT_CHARS` | 4000 | Characters of findings and evidence per worker report. |

`:status` shows both settings. `:quiet on` shows one line per worker (task, status, steps,
tokens) instead of its steps; an approval prompt still shows. The `act.result/1` file has a
`delegations` list (task, model, mode, status, steps, tokens, summary, commands with exit codes).
In the Ansible role, `act_worker_model` passes `--worker-model`.

## Requirements

- Python 3.6 or newer
- `/bin/bash`

## Running

Run `./act` to start a conversation. Press Enter on a blank line to stay at the prompt.
Ctrl-C clears the line. Use `:help` for the command list and `:exit` to quit. `:quit` and
Ctrl-D also end the session. For one task, run `./act 'explain the failing tests'`.
See `./act --help` for command-line options.

### Troubleshooting prompt commands

`ACT-CMD` means ACT could not use a command at `agent>`. A single line starting with
`:` and a letter stays at the prompt if the spelling or syntax is wrong. ACT sends
none of it to the model. Check the suggested spelling or usage, or type `:help` to
see the commands available in this version.

`:runbook FILE` is read the same way when it was copied with odd spaces, with an invisible
mark before the colon or with blank lines after it, and when it is given as a one-shot
task: `act ':runbook /root/steps.md'`.

## Two servers at once

Use one ACT session to investigate a problem across any two Linux servers.
Start on the web server, NFS client or IdM client in these examples. Interactive
sessions can also propose a fix on the other server if its sudo policy allows it.

```sh
# as root (sudo su -), so that protected logs on this server count too
act --peer jane@db01 "Why did web requests start timing out at 10:40? Check PostgreSQL too."
act --peer jane@nfs01 "Why does /mnt/shared hang? Compare the mount and server logs."
act --peer jane@idm01.example.mil "Why did the IdM join fail? Compare /var/log/ipaclient-install.log here with the server logs for the same minutes."
```

Ctrl+C stops the task, not the connection, unless an answer was just on its way.
In a conversation, use `:peer jane@db01` to connect, `:peer` to see
the connection and clock difference, and `:peer off` to disconnect. Only the
operator selects a peer. A new connection replaces the previous one.

**Connecting interactively turns on local auto mode.** Ordinary local changes can
run without asking. Type `:auto off` to require approval again. Protected commands
and sensitive file edits still ask. Disconnecting or losing the peer restores the
previous auto setting. Nothing is saved and worker approval settings stay the same.
For a first investigation where you want to review local changes, start `act`,
connect with `:peer HOST`, then type `:auto off` before entering the task.

### Saved peer names

```text
:peer save idm jane@idm01.example.mil
:peer list
:peer idm
:peer forget idm
```

A saved name also works with `--peer`. ACT says which address it chose when a saved
name takes precedence over a hostname. Use an explicit `user@host` for the literal host.
Names start with a lowercase ASCII letter and contain up to 32 lowercase letters,
digits, underscores or hyphens. The command words and `here` are reserved.
ACT writes only names and addresses to `peers` beside its config file
(default `~/.config/act/peers`), replacing it atomically with mode 0600.
Forgetting a name leaves the current connection open.

### Watch one attempt on both servers

Run ACT as root on the client and connect to the server. Use `:watch COMMAND`
for a local command or `:watch` alone for a login, browser action, AAP job or
interactive program.

```text
:watch curl -fsS https://web02.example.mil/health
:watch
Do it now, then press Enter.
```

ACT obtains any required approval, waits for marks from both helpers, runs the
command once and collects new records two seconds after it ends. The model's
`peer_watch` action accepts an optional `command`, `units` array and `where`
(`here` by default). A command with `where` set to `peer` requires the same
individual review and subsequent verification as `peer_change`.

The timeline shows the command error first, then the local time, server and
file for each record. ACT corrects peer clock skew and converts timestamps to
this server's time zone. JSON events keep UTC. A date marks a change of day.
Errors and denials are marked. Continuations stay with their record, and
undated entries are grouped by file. ACT sends the model a bounded, untrusted
observation to explain the first error on either side.

Each helper tracks files under `/var/log`, the configured audit log, open logs
of requested services' main processes and the journal cursor. Marks expire after
one hour. A renamed file is followed by device and inode. Compression, rapid
truncation and regrowth, worker-only logs, delayed writes and missing journal
cursors can leave gaps. Other activity during the watch can appear too.
Each side scans up to 16 MiB and returns up to 120 KiB. ACT prioritizes errors
and requested units. Use `:watch details` to see skipped files, folded noise
and copied rotations whose starting point ACT could not verify.
ACT checks up to 64 KiB before the mark for open credential blocks. That
history stays out of the timeline. ACT omits audit PROCTITLE records.

### New server against a finished one

1. Run ACT as root on the **new** server. Connect to the finished reference
   with `:peer jane@web02`. Both servers need ACT 0.9.0.
2. Run `:compare stig`, `:compare all` or name topics such as `:compare ssh limits`.
3. Read the counts and the 20 highest-priority differences. **Here** is the
   new server. Use `:compare show ssh` for every SSH difference and
   `:compare expected` for host-specific differences.
4. At **Work through the differences here? topic / n**, type a topic to
   review local changes or `n` to skip them. ACT follows local approval rules,
   always asks for security settings, then checks that topic again and shows
   what remains. The reference stays read-only.
5. Save all rows locally with `:compare save /root/differences.csv` or a
   `.txt` path before disconnecting. ACT asks before replacing a file, saving
   in a protected or system directory, or using a path with a symbolic link.
   Exports use mode 0600 and CSV cells are protected against formulas.
   Run your STIG scan to verify the result.

For hidden settings, both helpers use the same random salt for one comparison.
Only the result, `differs (value hidden)`, appears in the report. ACT excludes
passwords, key material and shadow contents from comparison.

For example, the new server allows six SSH authentication attempts and web02 allows three.

```text
:compare ssh
Comparing here with web02
ssh        1 differ
0 expected differences
setting            here     as on web02
ssh:maxauthtries   6        3
Your STIG scan is the proof.
Work through the differences here? topic / n  ssh
```

`:compare` and `:compare all` request packages, services, sysctl, ssh, crypto,
selinux, firewall, mounts, boot, pam, limits, audit, chrony, accounts and files.
File comparisons cover ownership, permissions and SELinux type. Contents and
hashes are excluded. The `stig` preset and comparisons across RHEL major
versions check package presence only. ACT groups files under packages found
on just one server. Use `:compare show files` to see the individual paths.
Unavailable and incomplete checks are marked separately from equal results.
An absent configuration file contributes no settings. For example, if only
the reference has an audit rule, ACT shows `(missing)` here even when this
server has no `rules.d` directory. If a tool fails or a file is unreadable,
ACT names the source and compares the settings it could read. SSH Match
directives appear in order with their conditions, separately from globals.
The model's `peer_compare` action accepts a `topics` array. The model receives
counts, the top differences and a selection from the requested topic.
A difference is not a finding. Your STIG scan is the proof.

### Set up the connection

1. Install ACT 0.9.0 on both servers. Protocol 2 rejects older peers with ACT-P04. Install the executable on the peer
   at `/usr/local/bin/act`, owned by root in a directory only administrators can
   change. Set `ACT_PEER_PATH` on the leader for another absolute installation path.
   The peer needs no provider configuration or model key.
2. Check that the login can use SSH and can run the exact helper through sudo
   without a terminal requirement. For **read-only** access grant only
   `jane ALL=(root) /usr/local/bin/act --peer-serve`. For changes, additionally
   grant `jane ALL=(root) /usr/local/bin/act --peer-serve --changes` to trusted
   administrators. This grants root command execution. The interactive approval
   prompt belongs to the leader, so anyone who can start the change helper
   directly can also supply commands directly. A rule for `su -` alone does
   not authorize either helper.
3. SSH handles its own login, key, PIN and host key checks. Under `sudo /usr/local/bin/act`
   (RHEL's sudo does not look in `/usr/local/bin` by itself),
   ACT uses the verified original user's SSH account and default login. Specify
   `user@host` to change the remote login. ACT disables forwarding and connection
   sharing. On an interactive connection ACT checks whether the read-only
   helper can start without a sudo password. If it can and `--changes` needs
   a password, ACT asks once. Press Enter or Ctrl+D to continue read-only.
   If you skip that prompt or sudo refuses changes, ACT reconnects read-only
   and reports ACT-P10. Both connections share a limit of two sudo password prompts.
4. As with sudo over SSH, your sudo password goes to the server you connect to, so
   connect only to servers you already trust with it and use `NOPASSWD` for exactly
   the helper forms you authorize to avoid typing it.
   If sudo prompts, ACT asks for the password with terminal echo disabled.
   It allows two attempts, because a third wrong password can lock the account. Neither the password nor a copy of it is
   included in the agent conversation. With `--non-interactive` or no input
   terminal, both SSH and sudo must work without prompts. Local approval policy
   stays unchanged for these runs.

### One yes per change

Only the interactive leader can propose `peer_change` with `command`, `why`
and `step_id`. Standard input and output must share a terminal.
Each command gets its own prompt, even with `--auto`,
`:delegate auto` or `--allow`. Workers, runbooks, batches and non-interactive
sessions cannot use it. Local changes still use `run`.

```text
Reason: Load the corrected configuration.
[idm01] CHANGE  systemctl restart httpd
Run it on idm01? [y]es / [n]o / [e]dit
```

ACT discards queued input at each prompt. Editing shows the new command
and asks again. Commands longer than three terminal lines show their
character count and wrap with a `| ` prefix. ACT refuses to ask if the full
review and question do not fit on screen with one row to spare.
ACT displays non-ASCII characters
as codes such as `<U+0430>` and refuses invisible characters and direction
controls. Non-ASCII commands and commands with a red danger warning require
the full word `yes`, including for forced deletes, firewall, SELinux, credential
or key changes, reboots and package removal. Enter secrets by hand on the
peer. ACT refuses recognized secrets, interactive programs such as `vi` and
`passwd`, and shell command chains.

The leader sends the original approved text and its SHA-256 digest. The helper checks
the digest and runs that exact line once with `/bin/bash -c`, as root in `/`,
with no input. Changes time out after 300 seconds. Use `:peer timeout N` to
set 1–3,600 seconds for this connection. Both servers audit the caller,
leading host, command, reason and exit code when known. The helper must record
the change before starting it. Output goes through the peer's usual cleaning.

After a successful command, ACT requires a fresh `peer_read` on that peer
for the same step. If the turn ends before that read, the report says
**Done, not checked** and adds **(connection lost)** if the link dropped.
When ACT accepts a diagnosis with an incomplete plan, it marks the answer
**Not proven**. A timeout or lost reply
leaves the **state unknown**. Inspect the peer before trying again. ACT never
retries the change automatically. The report lists declined commands under
**To do on idm01**, successful commands under **Done on idm01** and failures
under **Failed on idm01**, even if the turn stops early.

### What the agent can read

While connected, ACT can run read-only diagnostics as root on the peer without
asking again. It can compare service status, search the journal, inspect unit
files, read application settings and audit logs, and check DNS or TCP connectivity.
For example, it can run `journalctl -u httpd | grep timeout | tail` and compare
the results with a rotated application log on another disk.

The `peer_read` tool defaults to the peer. When ACT runs as root, `"side":"here"`
uses the same rules locally. Ordinary `run` commands, workers, jobs and edits
stay local. Helper reads cannot verify a local change.

* `command` accepts one line up to 2,000 characters, including pipes, `&&` and
  globs. The selected server applies its own ACT read rules, independent of
  auto mode and preapprovals. It refuses changes, redirects, unproven commands
  and filters that could disguise credentials.
* `file` (also `log`) reads regular text files by absolute path, including
  gzip, xz and bzip2 rotations. Links are checked against the resolved target.
  `list`, `journal`, `service`, `connect` and the other shortcuts are still available.
* Use `since` and `until` in the selected server's local time (`2026-12-31T10:40`
  or `-15m`), a literal case-insensitive `match`, and `lines` for the newest
  1–1,000 matches. Logs default to 200 lines. Undated files report when a
  time filter could not be applied.

**Peer reads always use the read-only rules.**
They block password databases, private keys, keytabs and other credential stores,
binary files, `/sys`, `/dev` and the process folders in `/proc`. It removes recognized credentials before
returning results. **Cleaned logs, settings and command output go to the
configured model.** Review this access before connecting. Root can read private
files, process arguments and user activity, and automatic cleaning can miss
unlabelled secrets. The leader treats results as untrusted and applies its usual
pseudonymization and model input limits.

### Limits and audit

Each read has 60 seconds. The leader waits 65 seconds. ACT retains the newest
16 MiB of file data and returns up to 120 KiB of text. JSON lines are limited to
64 KiB in and 256 KiB per reply page. Structured replies keep records whole.
The helper closes on EOF, after 3,700 seconds idle or
after eight hours.

Each helper requires a private writable audit log on the server doing the read.
It records the caller, available client address, request fields, outcome and
result size before replying, including refusals. The peer normally writes to
`/root/.local/state/act/audit.jsonl`. Local helper reads use `audit-here.jsonl`
beside the leader's audit log. Leader audit and JSON events include the peer name, label and connection ID.

Local commands show `[here]`. A peer read looks like
`[idm01] log /var/log/httpd/error_log 10:40-10:45`, followed by a short result.
ACT measures the clock difference using the shortest of three round trips.
It asks the model for **What happened** with one corrected timeline, **Cause**,
**To do here** and **To do on idm01**.

### Connection messages

| Code | What to check |
|---|---|
| ACT-P01 | Invalid login, host or path. Check `[user@]host` and `ACT_PEER_PATH`. |
| ACT-P02 | SSH failed. Check the last SSH diagnostic, login, network and host key. |
| ACT-P03 | ACT could not start there. Check installation, executable permissions and fapolicyd. |
| ACT-P04 | Versions differ. Install matching ACT versions. |
| ACT-P05 | Sudo refused or requires an unsupported prompt. Check the exact rule above and `requiretty`. |
| ACT-P06 | Timed out. Check connectivity or narrow the request. |
| ACT-P07 | Peer audit unavailable. Check ownership, permissions and free space. |
| ACT-P08 | Connection lost. Continue locally or reconnect with `:peer HOST`. |
| ACT-P09 | The message names the reason, such as a missing program, disallowed path or invalid file type. |
| ACT-P10 | The peer is read-only. Check that input and output share a terminal and that sudo allows the exact command `act --peer-serve --changes`. |

## Runbooks in 0.7.8

Paste a messy runbook (from email or a wiki — broken numbering, unnumbered steps,
or steps hidden in sentences) and ACT turns it into ordered `CHECK`, `CHANGE`, and `YOU`
steps, then walks through them one step at a time.

### Work through a long file

Open `:runbook /root/steps.md`. After the question about left-out lines, ACT groups
the steps by their source lines under the highest Markdown heading level with at
least two populated sections. With fewer sections you get the usual step list.
The model reads the file once. ACT takes the block names and order from the file.

- Press `y` to start the next open block, or type a block number, including two digits.
  Press `v` and a number to see its steps and subheadings, `e` to edit the step list,
  or `n` to cancel. The editor uses step numbers across the whole file.
- `ACT-RB-21` lists earlier work. Start with the first number shown, press `o` to
  record work already done by hand when offered, or `q` to stop.
- After each block, check the counts and elapsed time. Continue with `y`, pick a number,
  or stop with `q`. ACT offers roll back, rollback, back out, recovery and restore
  blocks only after a failure. You decide whether to start one.
- `:runbook blocks` shows saved progress. Use `:runbook resume` to continue at
  the open step, or `b` to see all blocks. Older saved runs open as one block.
  `ACT-RB-24` means the file changed or is missing. Read the file again.

### Values, keyboard steps and gates

ACT asks at the start of the first block that needs a value. Use `APP_USER=REPLACE_ME`,
`REPLACE_ME_APP_USER` or `${APP_USER:?}` to share a name. Bare `REPLACE_ME` and
`<REPLACE_ME>` use the line number. Enter only nonsecret data on one line. ACT
rejects blanks, control characters and a leading dash. It quotes the value locally
for the shell. `ACT-RB-22` means ACT could not safely resolve a command.
Check the placeholder in the file and read it again.

ACT keeps the answers in private resume state across blocks and restarts. They
stay out of model requests, events and reports. The report lists names only.
Commands can still display values locally. Each command runs in a fresh shell.

- Password, passphrase, token, secret and key placeholders go to `YOU`. Never enter
  credentials as ACT values. Type them only at the client prompt.
- A `sudo` line is keyboard work unless you run ACT as root or the line uses `sudo -n`.
  A `sudo` that opens a shell or an editor itself is always keyboard work.
- For keyboard work such as an editor or `passwd`, press `d` if you did it yourself
  or `q` to stop. On a terminal, `r` can run one eligible command under the usual
  guard and approval rules. The child uses the terminal directly. ACT records its
  exit code and completion time without capturing the conversation.
- Put `STOP` or `do not continue unless` before an action. Press `c` for owner
  confirmation, `d` if already done, or `q` to stop. Put `Pass:`, `Expected:` or
  `Success:` after a check. Compare the result and answer `y` or `n`.
  The report records the rule, your answer and the time. Neither `--auto` nor
  `--allow` answers a gate. `ACT-RB-23` means resume at a terminal. JSON and
  non-interactive runs stop when these steps need input.

The planner gets `ACT_RUNBOOK_TIMEOUT` seconds per read (default 1800) or the model timeout if longer.
Each runbook command gets `ACT_RUNBOOK_CMD_TIMEOUT` seconds (default 1800), including on resume.
Outside a runbook, commands get 120 seconds. An explicit `--timeout` overrides both defaults.
`ACT-RUNBOOK-TIME` means time ran out. `ACT-RUNBOOK-ROOM` means the answer hit the output limit.

- `ACT-RUNBOOK-FILE` means a task names one runbook, but input or output is not a terminal
  or `--non-interactive` is set. ACT continues as a plain task. Use `act --runbook FILE` for steps.
- `ACT-PRIVATE-FILE` means a command read one text file and its permissions alone kept
  the output from the model. If it is a runbook, use `:runbook FILE` without changing permissions.

**What ACT checks in a document and what it does not**

ACT limits reading time and memory, runs only a fixed `pdftotext` command for PDFs,
and reports a read failure in one line without a traceback.
ACT cannot tell whether a document is genuine. Compare the steps it shows with the
original before you start.

- `:runbook FILE` and `act --runbook FILE` accept regular files in UTF-8 text or PDF.
  The limit is 256 KiB for text, including extracted text, and 10 MiB on disk for
  PDFs. ACT refuses a PDF if even one character comes through as a replacement character (�).
- At `agent>` or on the command line, `carry out /root/steps.md` offers `[r]` runbook (Enter) or `[t]` plain task.
- PDFs need `pdftotext` from the `poppler-utils` package, available in the AppStream
  repository on RHEL 8, 9 and 10. Scanned PDFs cannot be read. Without `pdftotext`, ACT prints
  `ACT-RUNBOOK: <name> needs pdftotext to read a PDF (package poppler-utils) - or save it as text or paste it.`
- `pdftotext` decides whether a PDF opens without a password. If it can extract the text,
  ACT reads it normally. If it fails or times out after 30 seconds, ACT prints
  `ACT-RUNBOOK: <name> is not readable (damaged or password protected) - save it as text or paste it.`
  A file that only forbids copying is read or gets this line, depending on the `pdftotext` version.
- ACT refuses PDFs with fewer than 20 letters per page on average or more than 30
  single-letter words in a row, even across lines. If an otherwise readable PDF has
  pages without letters, the grey “Read from” line lists them once. In the extracted
  text each gets `[page N has no readable text - a picture or scan; check it in the original]`.
  In a PDF, a first or last line of a page that comes back on three or more pages (digits
  ignored) is taken as a page header or footer and left out.
- Word files are not read. Save the document as PDF (Word: File > Save as > PDF) or as text.
- `:runbook` — paste mode (same reader as `:paste`; finish with `EOF` or `FINISH`).
- `:runbook resume` — resume from the saved atomic state file in
  `$XDG_STATE_HOME/act/runbooks/state.json` (`0600`). Review saved statuses and doubts
  before continuing. A failed step opens the failure menu first. Interrupted steps warn
  `"was interrupted, state unknown"` and ask before running again.
- Add `--non-interactive` to `act --runbook FILE` for AAP/CI.

Safety and verification rules:

- One model call parses numbered source lines (same redaction and pseudonymization path
  as task text). Code verifies every non-empty line is used by a step or listed as left
  out, enforces source order, and refuses unknown kinds, bad line numbers, 0 steps, or
  more than 300 steps (one retry with the reason, then stops).
- Text inside a runbook can never approve actions, enable auto mode, or change ACT's rules.
- `CHECK` steps require operator approval for any non-read-only command or file edit
  even in `--auto` mode. `CHANGE` steps follow ACT's normal approval, never-safe, and
  backup rules. Only the operator can complete a `YOU` step.
- If a `CHANGE` step finds nothing to change, ACT shows the reason and up to three
  successful read commands and asks `Count this step as done?` Only a fresh `[y]`
  counts, even with `--auto` or `--allow`, and it is typed at a terminal: piped input
  never answers it. A no or EOF opens the failure menu.
  With `--non-interactive`, the step fails and ACT exits with code 4.
- On failure, ACT stops without automatic retries and offers `[r]` try again, `[f]` look
  for a fix, `[s]` skip, or `[q]` stop and show undo steps. During a fix, every command
  ACT cannot prove read-only, every edit and every delegation needs a fresh yes, even
  with `--auto`, `--allow` or earlier approval. ACT reports the fix result and returns
  to the menu. Only `[r]` runs the step again.
- A redacted summary table (`0600`) is saved under `$XDG_STATE_HOME/act/runbooks/`.
- When lines are left out as non-steps, interactive runs ask to leave them out (`[y]`, `[l]` to look first, `[n]` to cancel); the saved report lists them. For long lists the overview also shows Markdown headings from those lines.
- Steps marked `(hidden value)` hold a password or key that ACT hides from the model; ACT cannot type it for you, so make it a `YOU` step (`[e]`) or do it by hand.
- `ACT-RUNBOOK-HIDDEN` stops before any model call when a runbook holds a private key or token.
  `ACT-HIDDEN` blocks proposed commands, checks, edits, writes and delegated tasks
  that use `[REDACTED`. As a precaution, this includes literal markers even when ACT hid nothing.
- Normal tasks with a declared plan of 2+ steps use the same `Step N of M` headline and
  `OK`/`FAILED` proof line (1-step tasks, `--quiet`, and `--json` stay unchanged).

## Approval and disk cleanup in 0.7.3

If you say “ask me before changing anything”, ACT prompts for changes even with `--auto`
or `:auto on`. A plan step can use `"kind":"ask"` for approval or other input. ACT also
recognizes requests such as “wait for my OK”. A plain yes to a proposed change covers one
change step. A clarification or an answer with conditions leaves the normal run
prompt in place. Dangerous commands still need their own approval. ACT reuses a
plain yes only for the same question. An answer completes a question step.
Declining a change stops the task. ACT shows its findings without another model call.
With `--non-interactive`, an ask step stops with exit code 4.

A change request needs evidence of a change. If a check shows no work is needed,
ACT can instead finish with “Nothing was changed” and the reason.
ACT can repeat a read while verifying a change, up to the verification limits. An extra
read can add evidence to a completed step. Ordinary repeat limits still apply.
For cleanup, repeat `df` on the same mount.
The increase in free space must exceed the rounding of both readings. ACT can
also use a file it saw shrink or disappear on the same mount. Otherwise, without
a previous reading, supply `expect_contains`. ACT always checks this text when
provided. After six changes without proof, ACT stops and reports what remains.
If space stays full,
check `lsof +L1` for deleted files held open by a service.

## Logging, backups and undo

ACT appends redacted events to `$XDG_STATE_HOME/act/audit.jsonl` by default. When
`XDG_STATE_HOME` is unset, the state directory is `~/.local/state/act`. ACT creates private
directories (0700) and a private log (0600). It checks ownership and permissions and refuses
links at or below the ACT state directory. A symlinked home or state base resolves once
at startup. If the state directory is unsafe or unwritable, choose a private, writable
`XDG_STATE_HOME` that you own (0700). The log can contain task text and command details.
Treat it as private even with key redaction.

Use `--audit-log PATH` or `ACT_AUDIT_LOG` to move the log. Only the exact setting
`ACT_AUDIT_LOG=off` disables it. Before starting a change, detached job or undo, ACT must
append an audit record. If that fails, ACT refuses the change and reports the cause.
Check free space, ownership and permissions on the directory (0700) and log (0600).
A one-shot run prints the logging notice to stderr unless you use `--quiet` or `--json`.

The log includes declined, interrupted and direct `!` commands. Each new record includes
`prev_sha256`, the SHA-256 digest of the preceding line including its newline. The first
record has no predecessor. This helps detect edits, but anyone with the same account
can replace the entire file and recompute the hashes. Keep independent copies if you
need to verify the history.

For each structured edit or write, ACT shows how to undo it. It saves the previous file
in `backups/<session-id>/` and records changes in `journal/` under the same state directory.
Undo restores overwritten files and removes newly created files only when their contents
still match what ACT wrote. It keeps skipped changes in the journal so you can retry them.

- `:backups` lists this session's backups, the folder and its total size.
- `:undo` reverses this session's changes, newest first, and shows each file it restores or removes.
- After exiting or rebooting, run `act --undo` as the same user to undo the most recent
  session with file changes. Shell command effects are outside this journal.

Old backup folders are never deleted automatically; delete them by hand when no longer needed.
Restoring an overwritten file requires its backup.

### Troubleshooting a full disk

ACT keeps a cut-off final line and adds an `audit_repaired` record. The next record
continues the hash chain. A failed write is rolled back under the writer lock.

- **ACT-SPACE** — Free space or raise your quota and retry. ACT refuses an edit if it
  cannot save the backup. With logging available, use `run` to empty or delete an expendable
  file. On a space or quota error only, ACT can log on a separate filesystem at
  `/dev/shm/act-<uid>/audit-<path-hash>.jsonl` (0700 directory, 0600 file). Free space and run ACT
  again **before reboot**. It verifies and merges those records at startup or the next
  append, then removes the temporary log.
- **ACT-AUDIT** — Check space, ownership and permissions on both log paths. If ACT
  reports a changed log, preserve the files and inspect them before restarting.

## Models: planner and worker

On first use without a key, or when you run `:setup`, ACT walks through four steps.
Enter keeps the displayed default. Paste the API key at the masked prompt, confirm the
provider URL, then pick the planner and worker by number or type their IDs. If the live
list is unavailable, type an ID or keep the default. An unlisted ID is accepted with a warning.

- The planner makes the plan. Setup suggests the first ID containing `neon` without
  `orchestrator`, falling back to the current model when it is in the live list (or the
  first live model).
- The worker runs both the steps and delegated tasks. Without a saved worker ACT suggests
  the first `helium` ID, then `hydrogen`, then the planner. When a live list exists, an
  unavailable old model is never offered as the default.

The step model is chosen in order: `--model`, a pick made in this session (`:model`,
`:worker`, `:setup`), the provider's environment model variable (`GENAI_MODEL`,
`ASKSAGE_MODEL`, or `GENAI_BETA_MODEL`), the saved worker, the saved model, and finally the
provider default. `:worker off` returns to the next item in that order. When no roles are
saved and no worker is given (automation), `--plan-model`, `ACT_PLAN_MODEL`,
`--worker-model`, `ACT_WORKER_MODEL`, and race mode behave as in 0.7.1.

When an environment variable or `--model` decides the model, `:model` and `:status` show
where it came from (for example, `Worker model  <id>  (from GENAI_MODEL in your
environment)`). After a pick or setup while that environment variable is set, ACT prints a
yellow reminder that it will be used again at the next start.

When saved roles exist or the session is interactive and the provider reports that a model
is unavailable to your key (HTTP 403 no access to this model, or HTTP 404/400 unknown
model — never a bad key, quota, content, or network error), ACT retries the same turn once
on the saved worker, then on the planner, skipping already-refused models for the session.
Approvals, grading, redaction, and pseudonymization are unchanged. If no model is left, the
error names the model, where its setting came from, and `:model`.

Setup saves the key, URL and models per provider to `~/.config/act/config.json` (0600,
directory 0700). `ACT_CONFIG` overrides the path. Environment variables still override saved
settings. Use `:provider <name>` to switch before setup.

Open `:model` to change either model, toggle race or auto mode, run setup or switch
providers. Enter or q leaves the menu. Picks in `:model`, `:worker`, `:planmodel` and
`:setup` take effect immediately for the next step. `:planmodel <id>` changes the planning
turn. `:worker <id>` and `:workermodel <id>` set the worker model. Model choices are saved
per provider. For a single invocation use `--plan-model`, `--worker-model` or `--model`. A
separate planning model takes precedence over race mode. Use `:planmodel off` to return
planning to the worker model.

The terminal spinner shows elapsed seconds while planning, running commands, waiting for
workers or collecting race answers. Set `ACT_SPINNER=0` to disable it.
Answers and clarifying questions on a terminal format Markdown (headings, bold, inline
code, lists, horizontal rules, fenced code, tables, and meaning-only status colours); set
`ACT_FORMAT=0` to print sanitized text as returned.

When a key is configured, startup queries the provider's live `/models` list
(disable with `ACT_MODEL_DISCOVERY=0`); `:models` refreshes it on demand. With
`--race` (or `ACT_RACE=1`, or `:race on` in a session) the planning turn of each task
is sent to every available model at once — restrict the field with
`ACT_RACE_MODELS=gemini-3.5-flash,gemini-3.1-pro-preview`. ACT waits for every model to
answer, then the model you are on judges the candidates (anonymized as A, B, C…), picks
the best or merges them into one plan, and executes the task itself. If only one model
answers usably, or they all propose the same action, the judge turn is skipped; if the
judge fails, ACT falls back to your model's own candidate. Cost: one request per model
plus a judge turn. A slow model doesn't hold everyone up: once most models have
answered (with at least two usable plans), the rest get `ACT_RACE_GRACE` seconds
(default 30) and are then dropped as "too slow"; `ACT_RACE_GRACE=0` waits for every
model up to `GENAI_TIMEOUT`.

### Two endpoint formats: OpenAI and Anthropic (0.6.19)

A gateway can serve models through two request formats: the OpenAI one
(`.../v1/chat/completions`, the provider URL) and the Anthropic Messages API
(`.../v1/messages`). Some models are served on only one of them: a key may list a model
on both but get HTTP 400 for it on chat/completions because it is only served on
`/v1/messages`. ACT speaks both:

- **auto** (the default): a model ACT has not learned yet is sent exactly as before, to the
  URL you configured (normally the OpenAI one). If that endpoint refuses the model,
  ACT switches to the other endpoint and remembers per model which one answered, for the
  session and in an existing setup file.
- **Every refusal is read.** When HTTP 400 or 422 names an optional field such as
  `temperature`, `tool_choice`, `tools` or `response_format`, ACT drops that field for
  the model. If the endpoint rejects the output field name, ACT tries the other name
  once. If it rejects the number, ACT adjusts the automatic limit as described below.
  A refusal that names no field can trigger a retry on the other endpoint.
- **`:probe`** tests the current model (`:probe <model>`, or `:probe all` for the whole
  list) on both endpoints: a minimal request and ACT's full request, with the server's reason
  for every refusal, then keeps the format that works. After live discovery, setup tests
  the chosen planner. Use `:probe all` for the full list.
- The Anthropic URL defaults to the provider URL with `/chat/completions` replaced by
  `/messages`. The provider's `format` setting can be `auto`, `openai` or `anthropic`.
  `ACT_API_FORMAT=openai|anthropic` forces one for every provider;
  `GENAI_ANTHROPIC_URL`, `GENAI_BETA_ANTHROPIC_URL`, `ASKSAGE_ANTHROPIC_URL` set a
  provider's Anthropic URL.

### Faster turns, fewer empty replies (0.6.22)

- **Temperature: `ACT_TEMPERATURE=auto` (the default).** Gemini 3 and later (a model id
  matching `gemini-3`, `gemini-3.1-...`, `google-gemini-3.5-...`) and the reasoning models
  (`gpt-5*`, `o1`/`o3`/`o4`, e.g. `gpt-5.4-gov`, `gpt-o3-mini-gov`) are sent **no**
  temperature, so they run at their vendor default; every other model still gets `0.2`.
  Google's [Gemini 3 developer guide](https://ai.google.dev/gemini-api/docs/gemini-3) says:
  "For all Gemini 3 models, we strongly recommend keeping the temperature parameter at its
  default value of 1.0 ... below 1.0 may lead to unexpected behavior, such as looping or
  degraded performance" - looping and empty replies are exactly what a low temperature cost
  ACT on Gemini 3. Reasoning models accept only their default and used to cost one refused
  request first. `ACT_TEMPERATURE=0.7` (any number 0-2) forces a value for every model;
  `ACT_TEMPERATURE=default` never sends one. `:status`, `--version` and `:probe` show the
  effective value (`temperature: model default (Gemini 3)`).
- **Streaming: `ACT_STREAM=auto|1|0`.** Interactive sessions stream replies (OpenAI format);
  `--non-interactive` runs do not unless `ACT_STREAM=1`. The screen shows only a progress
  counter on the spinner line (`planning... 12s · 340 chars`), never raw model text: the
  reply is assembled, translated back from placeholders and sanitized as a whole, exactly as
  before. **ESC now cancels a streaming model call at once**: ACT closes the connection (the
  gateway stops generating) and the turn is cancelled like a command; in race mode every
  racer stops. A gateway or TLS-inspecting proxy that cannot stream (a plain JSON answer,
  a stream cut off before `[DONE]`, malformed or error events) costs nothing: ACT uses the
  answer or repeats that request once without streaming, remembers it for the model, and
  says so in one grey line. The Anthropic format is not streamed in this release. A slow
  trickle cannot outlive `GENAI_TIMEOUT`, and `ACT_MAX_API_RESPONSE` caps the total.
- **Structured output: `ACT_JSON_MODE=auto|schema|object|0`.** When tools are off or refused,
  `auto` (the default; `1` still works) asks for the action protocol as a strict JSON schema
  (`response_format: json_schema`, `strict: true`), so the gateway itself returns one valid
  action. Optional fields are nullable in that schema and ACT removes the nulls before its
  normal checks (`false` and `0` keep their meaning). A gateway that rejects the schema gets
  it non-strict, then plain JSON mode (`json_object`), then nothing - learned per model.
  `schema` never falls back to `json_object`; `object` is the 0.6.21 behaviour; `0` is off.
  Tools and `response_format` are never sent together.
- **Command results as tool turns: `ACT_TOOL_RESULTS=auto|tool|user`.** With `tool`, a model
  that answered with a function call gets that call back verbatim (including Gemini's
  `thought_signature`) followed by a `role: "tool"` message carrying the command output;
  ACT's own notes follow as user messages. `user` keeps the previous behaviour (results as
  user messages). `auto` uses tool turns only for models `:probe` confirmed. A model that
  refuses them (e.g. HTTP 400 "invalid thought signature") is switched to user messages for
  the session - its tools stay on. Each model only ever gets its own calls back: race
  candidates, `ACT_PLAN_MODEL` and failover turns reach other models as plain text.
- **Empty or cut-off replies.** If `finish_reason: length` leaves no usable action and
  there is room to raise the limit, ACT retries once with four times the limit (at least
  16384, at most 65536) and keeps the higher value for this session. At the ceiling or
  after another cut-off, ACT says "the model used its whole output limit without answering
  (raise ACT_MAX_TOKENS)". ACT reports content filters and safety blocks separately.
  An empty reply gets one rescue request with the action schema instead of tools, then
  the older recovery steps.
  The result file counts these under `model_retries`.
- **Rate limits.** HTTP 429 and 503 with `Retry-After` (seconds or a date) wait as long as the
  gateway asks, plus 0-20% jitter, within the turn's time budget:
  `(rate limited; waiting 2.2s as the gateway asks)`. A 429 that says the token, quota or
  credit budget is exhausted still ends the run (or fails over with `ACT_FAILOVER=1`).
- **Clearer errors.** A 404 that names the model or says it is retired / deprecated / does
  not exist is about the model, not a missing endpoint: ACT still tries the other format once,
  then leads with the first endpoint's reason and adds "model X is not served - possibly a
  retired alias (GenAI.mil retires aliases 60 days after deprecation); :models lists the
  current ones". A 403 from the other endpoint during the automatic switch is listed after
  the first error ("no permission for the Anthropic endpoint"). A 401 adds "the key is
  invalid, missing or locked - run :setup with a new key".
- **`:probe` checks the new features** for each model it tests, one line each, and says when
  there is nothing to do:
  ```
               stream OK
               structured output OK (strict)
               tool results not supported (HTTP 400: Invalid thought signature) - nothing to do: ACT sends command results as user messages
               temperature: model default
  ```
  The results are saved per provider and model next to the learned formats in an existing
  setup file (`"features": {"<model>": {"stream": true, "schema": "strict",
  "tool_results": false}}`; never the key) and loaded at start-up. `ACT_STREAM`,
  `ACT_JSON_MODE` and `ACT_TOOL_RESULTS` set to anything but `auto` override them.

### Output limits (0.7.8)

- **`ACT_MAX_TOKENS=auto` (the default)** starts every model at 65536 output tokens
  unless ACT has already learned a limit. Thinking counts toward the limit. A larger
  first request leaves room for the answer without spending most of the turn on a
  cut-off reply. Tokens are billed as used.
- If the endpoint refuses the number, ACT tries the stated output maximum or halves
  the limit if the endpoint gives no maximum. Halving stops at 4096. All retries share
  the original timeout.
  If the refusal gives no reason ACT can read, ACT tries 16384 and then 4096 once
  per provider, endpoint and model before its other checks. Key, quota, billing,
  rate limit, permission and model name errors keep their usual handling.
  ACT remembers a reduction for this process only after a reply with content. The space left
  after a long prompt applies to that request alone. `:probe` tests the limit again from scratch.
- A number such as `ACT_MAX_TOKENS=8000` overrides learned limits. If the endpoint
  refuses the number, `ACT-TOKENS` asks you to lower it or use `auto`. `:status`,
  `--version` and `:probe` show the effective limit and its source, for example
  `output limit 65536 (auto)` or `output limit 16384 (learned from endpoint)`.
- **`:probe` judges by content now.** `full OK` means the reply carried a usable action (a
  tool call or a JSON object, parsed as a real turn parses it), not just HTTP 200. A reply that
  did not says what came back:
  ```
    OpenAI     basic OK   full empty (finish_reason=length, reasoning 65536 of 65536 output tokens)
               structured output not supported (the reply was not a JSON object: finish_reason=stop, reply starts: "Sure! Here is") - nothing to do: ...
  ```
  If a higher limit is available, a cut-off reply gets one retry. On success the line says
  `OK (needed a higher output limit: 65536)` and ACT keeps that limit for
  the model (setup file `features`, `"max_tokens"`). A connection reset, timeout or HTTP
  502/503/504 during a probe is retried once before it is reported. With `ACT_DEBUG=1`, every
  probe test that failed after an HTTP 200 prints the first 600 characters of the body.
- `:probe` takes several models, separated by spaces or commas (`:probe gpt-5.6-sol-gov,
  gemini-2.5-pro`); a name the provider's live model list does not contain is still tested and
  marked `(not in the provider's model list)`. Nothing is recorded for a model that neither
  endpoint accepted.
- **After upgrading, run `:probe all` again**: results recorded by 0.6.22 were judged by
  HTTP status only.

For fully offline provisioning, admins
can paste a key into the `EMBEDDED_GENAI_KEY` / `EMBEDDED_ASKSAGE_KEY` constants at
the top of the script (env vars and `:setup` config still override; `chmod 700` the
script if you do this).

## Execution model

Every task follows an explicit plan protocol. An essential clarification (`ask`) may
come first; otherwise the first action is a `plan`: either `requires_host=false` for a
pure knowledge/conversation task, or 1–20 ordered host steps. The first host plan also
declares an immutable task-goal ledger. Every requested outcome must have a goal, and
every remaining goal must be covered by at least one step. A valid replacement plan can
change the approach up to three times while completed goals and their evidence remain
intact. An invalid replacement is validated before commit and cannot erase the active
plan. The original task, goal status, active plan, evidence ids, current directory, and
next legal step are pinned into every model request, so history trimming cannot make the
agent forget unfinished work.

Every `run`/`edit`/`write`/`wait_job` names the next incomplete step's `step_id`; if the
model omits it, the harness safely assigns the only legal next step instead of rejecting
the action. Unknown or out-of-order ids are still rejected. A plan can include its first
`next_action`, avoiding a planning-only model round trip. A `batch` can execute two to
eight independent, proven read-only commands concurrently. Several commands can share
the current read step or advance to consecutive read steps. ACT rejects changes,
approval-gated commands, background work, directory changes and verification in batches.

The harness records evidence (`obs-001`, …) against each step. Mutation intent comes
from the step description, not its verification wording. Observation-led objectives such as
"check Software Center update status" remain reads unless they explicitly direct a follow-up
change. Proven mutations and file edits/writes leave a step in `verifying`. An approved opaque
command, such as an `ssh`-wrapped query, can evidence a declared inspection; it is treated
conservatively for a declared change and cannot verify an existing mutation. A distinct
proven-read-only command whose stdout contains the declared `expect_contains` text completes
a mutated step. Disk comparisons above can also verify cleanup. A related single POSIX filesystem predicate (`test -e`, `test -f`, `test -d`,
`test -s`, `test -L`, or `test -h`) may instead declare `expect_exit_code: 0`, which supports
natural silent archive/file checks. Output-only commands (`echo`, `printf`, literal here-input, and
equivalent format programs) cannot verify a mutation because they manufacture
model-supplied text rather than observe host state. State-word checks are token-aware,
so `active` does not match `inactive` or `not active`. Apart from declined approval or an explained no-op, `finish` requires
evidence for every goal and step and verification for every change. A
task-side classifier independently rejects `requires_host=false` opt-outs for
operational requests.

Long commands may use `background=true`. ACT associates the detached job with its plan
step and the model can issue one `wait_job` action to wait locally for up to 3600 seconds,
optionally running a proven-read-only verification command afterward. This avoids one
model/API call per status poll. The `jobs` action and `:jobs` remain available for quick,
non-blocking status inspection.

The default task budget is 100 model steps (`GENAI_MAX_STEPS` or `--max-steps`).
`GENAI_TIMEOUT` (or `--llm-timeout`) bounds each complete model turn, including all
fallback requests, retries, and backoff; it is not multiplied by those recovery paths.
After four replies without progress, ACT tells the model which step to take. Four more
without progress stop the run with a summary and retry advice. `--loop-limit` sets the
length of each interval. Four failed checks after a change and the whole-task repeat
limit remain separate safeguards. ACT trims history to `ACT_HISTORY_BUDGET`.

## Performance defaults in 0.6.0

- API response JSON mode is enabled by default (`ACT_JSON_MODE=0` disables it). This is
  separate from the CLI `--json` NDJSON event stream. If a gateway rejects
  `response_format`, ACT retries without it and caches that result for the session. Since
  0.6.22 it is a strict JSON schema of the action protocol first (see above).
- The default model is intentionally unchanged (`gemini-3.1-pro-preview`). Select a model
  manually with `--model`, `--pick-model`, or `:model`. Combining `--pick-model` with
  `--non-interactive` exits with code 2 before any prompt.
- Default model-visible command output is 3,000 characters (`ACT_OBS_CHARS`) and retained
  conversation history is 24,000 characters (`ACT_HISTORY_BUDGET`). Both remain
  configurable.
- TLS contexts are reused within the process instead of being rebuilt for every request.
- Plan-plus-first-action, safe parallel reads, and local background waits reduce serial
  model round trips without weakening command classification or approval gates.

## Security contract

- **Default mode** runs recognized read-only command forms without prompting. ACT checks
  each segment, executable path, verb and option against local rules. An unfamiliar option,
  abbreviation or combination asks for review. The rules recognize common forms such as
  `ss -tlnp` and `journalctl -u sshd -n 50`. Remote control options also need review.
- **Auto mode** (`--auto` or `ACT_AUTO=1`) runs ordinary changes and unfamiliar commands
  without asking. This includes package installs, most service restarts, single-file
  deletion and ordinary configuration edits. Enable it only with trusted inputs.
- ACT checks raw text and shell tokens in each segment for high-impact operations.
  Recognized recursive deletes, device writes, sensitive file changes, power operations,
  firewall changes, attempts to stop or disable security services, remote shells,
  Ansible commands and file uploads still ask. These checks cover ACT state and the
  configured audit path. Structured edits to login, service, network and package policy
  files also ask. A read that mentions a danger word as data can still run in auto mode.
- **The prompt says why it asks**, for example `asks because auto mode is off (:auto on)`.
- **Limits** apply in both modes. ACT cannot predict every effect of a command, including
  tool configuration, hooks, aliases, path indirection or code assembled at runtime.
  Auto mode can miss destructive commands and data transfers. Local commands can act on
  other hosts using your credentials. Treat model output and observed data as untrusted.
- **Non-interactive runs** refuse actions that would prompt. A narrow `--allow` pattern
  can pre-approve a plain lower-risk command. It cannot authorize protected operations
  or structured file edits.
- Commands deliberately run with the invoking ACT process's UID, groups, capabilities,
  elevation, filesystem access, and network access. This is a sysadmin execution model,
  not a sandbox. Provider credentials and secret-like environment variables are removed
  from child command environments.
- Structured edits can target any path the invoking user can access. Symlinked parents,
  hard-linked files, special/binary/oversized files, ambiguous encodings, and stale
  content are rejected. Protected system paths still require confirmation. Writes use
  same-directory atomic replacement and private verified backups.
- ACT redacts recognized credentials in model requests, audit events and result files.
  It withholds output from sensitive commands and detected private file operands even
  when a filter transforms the contents. It cannot identify every secret or infer the
  source of arbitrary piped text. Pseudonymization follows redaction for model requests.
- Approval prompts mark control characters visibly. For a shortened file preview ACT
  shows the hidden line count. Press `v` to see the entire diff before deciding.
  The diff stays local and the model receives a hash and length.
- **Cancelling a model call.** ESC or Ctrl-C stops a running *command* at once. A *streaming*
  model call (the default in interactive sessions, OpenAI format) is cancelled at once too:
  ESC closes the connection. A non-streaming request (`ACT_STREAM=0`, `--non-interactive`, a
  gateway that cannot stream, or the Anthropic format) cannot be aborted portably with
  urllib; ESC takes effect when it returns or hits `GENAI_TIMEOUT`, and ACT never leaves a
  background request thread behind.
- Command output past `ACT_MAX_OUTPUT` is discarded, not fatal: the command finishes and the
  model is told the output was truncated. Only a command that keeps flowing far past the cap
  (runaway output) is killed.
- Undo (`:undo`, `act --undo`) uses a per-user `0700` journal; `--undo` refuses a journal or
  backup that another user owns or can write. Edits keep the file's mode, owner, extended
  attributes and SELinux context where the kernel allows; a new file gets `0666 & ~umask`.
- Piped input is rejected unless `--allow-piped-upload` explicitly acknowledges the
  upload. With a task on the command line and no flag, stdin is only peeked at (one second at
  most), so a caller that leaves it as an open pipe cannot hang the run. Repository `ACT.md`
  context is disabled unless `--project-context` (or `ACT_PROJECT_CONTEXT=1`) opts in, and is
  always treated as untrusted data.

### Privacy: pseudonymization (0.6.18, on by default)

Host names, domain names, IP addresses, user names and e-mail addresses are replaced with
stable placeholders (`host-3`, `domain-1.invalid`, `198.18.0.41`, `user-2`) in a copy of every
request to the model, and the model's replies are translated back before ACT parses them.
Classification, `--allow` matching, execution, verification, edits, the display and the result
file only ever see real values; the model only ever sees placeholders. Addresses in the same
/24 keep the same pseudo /24. Masked automatically: IP addresses, names ending in a common
domain suffix (`.mil`, `.gov`, `.com`, `.local`, …), e-mail addresses, this host's names,
`/etc/hosts` names, and local login accounts; add other names with `ACT_PSEUDO_NAMES` or
`--pseudo-name`. Detection is best effort: a short name ACT cannot recognize is sent as
written. `:pseudo show` lists the session's mapping; `ACT_PSEUDONYMIZE=0`, `--no-pseudonymize`
or `:pseudo off` turns it off.

Because commands use host permissions, running ACT as root allows approved commands to
act as root. Process separation, confirmation, secret scrubbing, timeouts, and output
limits reduce risk but do not create an OS security boundary.

## Non-interactive exit codes

- `0`: completed successfully
- `2`: configuration, input, or local policy setup error (including unreadable/binary runbook files)
- `3`: model/API failure
- `4`: cancelled, denied, malformed, loop-stopped, failed runbook step, or otherwise incomplete task
- `5`: (`--runbook --non-interactive`) runbook has doubts that require operator review
- `6`: a runbook needs a terminal for a value, a `YOU` step or a gate

Use `--non-interactive` to deny rather than prompt for actions requiring approval. A
refused action no longer ends the run: the model is told it was not run and finishes with its
diagnosis, and the run exits `4` with the refused actions reported as the proposed fix.

## Automation: `--allow`, `--result-file`, Ansible

**Start here:** [docs/AUTOMATION_GUIDE.md](docs/AUTOMATION_GUIDE.md) — step-by-step from one
command to a scheduled health check to an AAP approval workflow, with a use-case cookbook.

- `--result-file PATH` (or `ACT_RESULT_FILE`) writes one JSON summary of a one-shot run on
  every exit path — status (`completed` / `needs_approval` / `stopped` / `error` /
  `cancelled`), the model's summary, every command with how it was approved, refused actions,
  files changed. Schema `act.result/1`: [docs/RESULT_FILE.md](docs/RESULT_FILE.md).
- `--allow REGEX` (repeatable, or `ACT_ALLOW` one per line) pre-approves specific `run`
  commands. Each pattern must match the whole command; only a plain single command
  qualifies (no chaining, pipes, redirection, substitution, globs, quotes), never a
  catastrophic payload, never a file edit ([Approved commands](#approved-commands)). With
  `--non-interactive` this is an allowlist-only fix mode:
  ```bash
  act --non-interactive --allow 'systemctl restart (nginx|httpd)' \
      --result-file /tmp/r.json "nginx is down; find out why and fix it"
  ```
- [ansible/](ansible/README.md) has an `act_triage` role and playbooks: cheap health checks
  on every host, ACT only where one trips, a fleet report, and an AAP approval workflow
  (triage → approve → apply exactly the proposed commands).

## Environment variables

Every variable is optional; `:setup` writes the per-provider ones to `~/.config/act/config.json`
and an environment variable overrides the stored value. `./act --version` prints the effective
settings.

| Variable | Default | Meaning |
|---|---|---|
| `ACT_PEER_PATH` | `/usr/local/bin/act` | Absolute helper path on the SSH peer |
| `ACT_CONFIG` | `~/.config/act/config.json` | Setup file path |
| `ACT_PROVIDER` | `genai` | Active provider: `genai`, `genai-beta`, `asksage` |
| `GENAI_KEY`, `GENAI_BETA_KEY`, `ASKSAGE_KEY` | - | Bearer tokens (override the setup file) |
| `GENAI_KEYS`, `GENAI_BETA_KEYS`, `ASKSAGE_KEYS` | - | A key pool, comma or newline separated (see Key pools) |
| `ACT_KEY_ROTATION`, `ACT_KEY_COOLDOWN`, `ACT_KEY_USAGE_LOG` | `failover`, `60`, off | Key pool settings (see Key pools) |
| `GENAI_URL`, `GENAI_BETA_URL`, `ASKSAGE_URL` | see Providers | Provider endpoint (https) |
| `GENAI_MODEL`, `GENAI_BETA_MODEL`, `ASKSAGE_MODEL` | `gemini-3.1-pro-preview`, `gemini-2.5-pro`, `gpt-4.1-gov` | Model per provider |
| `GENAI_ANTHROPIC_URL`, `GENAI_BETA_ANTHROPIC_URL`, `ASKSAGE_ANTHROPIC_URL` | URL with `/messages` | Anthropic Messages endpoint |
| `ACT_API_FORMAT` | `auto` | `auto`, `openai` or `anthropic` for every provider |
| `ACT_ALLOW_HTTP` | off | `1` = accept a plain `http://` provider URL to a non-loopback host |
| `GENAI_CA` | - | CA bundle for internal certificate authorities |
| `GENAI_TIMEOUT` | `300` | Seconds for one whole model turn, retries included |
| `ACT_RUNBOOK_TIMEOUT` | `1800` | Seconds per runbook read call (30–3600), or the model timeout if longer |
| `ACT_RUNBOOK_CMD_TIMEOUT` | `1800` | Seconds per runbook command (30–86400). An explicit `--timeout` wins. |
| `GENAI_RETRIES` | `3` | Transient-failure retries per request |
| `GENAI_MAX_STEPS` | `100` | Model steps per task |
| `GENAI_BACKEND` | `api` | `api`, or `ask` to use your `ask` shell function |
| `ACT_MAX_TOKENS` | `auto` | Auto starts at 65536 output tokens and learns a lower limit per model if needed. A number overrides the learned limit. |
| `ACT_TOKEN_PARAM` | auto | Force `max_tokens` or `max_completion_tokens` |
| `ACT_TEMPERATURE` | `auto` | `auto`: none for Gemini 3+ and reasoning models, `0.2` otherwise; a number 0-2 forces it; `default` never sends it |
| `ACT_STREAM` | `auto` | Stream replies: `auto` (interactive sessions), `1`, `0` |
| `ACT_TOOLS` | `1` | Send the action protocol as a native tool schema |
| `ACT_TOOL_RESULTS` | `auto` | Command results as `tool` turns, as `user` messages, or `auto` (`:probe`-confirmed models) |
| `ACT_JSON_MODE` | `auto` | `auto` (strict JSON schema, then `json_object`), `schema`, `object`, `0` (`1` = `auto`) |
| `ACT_PREFILL` | `1` | Seed the reply with `{` to force bare JSON |
| `ACT_PLAN_MODEL` | - | Plan with this model, execute on the active one |
| `ACT_RACE`, `ACT_RACE_MODELS`, `ACT_RACE_GRACE` | off, all, `30` | Race the planning turn (see above) |
| `ACT_FAILOVER` | off | `1` = on token exhaustion switch provider and retry |
| `ACT_MODEL_DISCOVERY` | `1` | Query the live `/models` list at startup |
| `ACT_AUTO` | off | Same as `--auto` (see the security contract) |
| `ACT_ALLOW` | - | Pre-approved command patterns, one regex per line |
| `ACT_RESULT_FILE` | - | Write the `act.result/1` JSON summary here |
| `XDG_STATE_HOME` | `~/.local/state` | Parent of ACT's private `act/` state directory |
| `ACT_AUDIT_LOG` | `$XDG_STATE_HOME/act/audit.jsonl` | Audit path or the exact word `off` |
| `ACT_EXTRA_PROMPT` | - | Extra trusted operator instructions for the model |
| `ACT_PROJECT_CONTEXT` | off | Load `ACT.md` from the current directory (untrusted data) |
| `ACT_PSEUDONYMIZE`, `ACT_PSEUDO_NAMES` | `1`, - | Placeholders for host/user names (see Privacy) |
| `ACT_MAX_OUTPUT` | 2 MiB | Command output kept per command; more is discarded, not fatal |
| `ACT_MAX_API_RESPONSE`, `ACT_MAX_INPUT`, `ACT_MAX_FILE`, `ACT_MAX_PROJECT_PROMPT` | 8 MiB, 2 MiB, 8 MiB, 128 KiB | Size limits for API replies, piped input, edited files, prompt files |
| `ACT_OBS_CHARS`, `ACT_HISTORY_BUDGET` | `3000`, `24000` | Characters of output / history sent to the model |
| `ACT_DEBUG` | off | Dump raw API responses to stderr |
| `ACT_THEME` | - | Colour theme (`--theme`) |
| `ACT_SPINNER` | `1` | Animated progress on terminals, `0` disables it |
| `ACT_FORMAT` | `1` | Format Markdown answers on terminals, `0` disables it |
| `ACT_BANNER_ORG` | - | Organization name above the interactive banner |

Trusted prompt files (`/etc/act_prompt`, `~/.act_prompt`) are read only when they are regular
files owned by root or you and not writable by group/other.

## Approved commands

By default everything except a proven read-only command asks first: `run? [y]es / [n]o / [e]dit
/ [q]uit`. There is no "always allow" answer at that prompt. To make ACT stop asking about a
specific command, name it in a pre-approval pattern.

- **`--allow REGEX`** (repeatable) or **`ACT_ALLOW`** (one regex per line) pre-approves matching
  `run` commands, in interactive and non-interactive runs alike:
  ```bash
  act --allow 'systemctl restart (nginx|httpd)' --allow 'dnf -y install httpd' "fix the web server"

  export ACT_ALLOW='systemctl (restart|reload) (nginx|httpd)
  systemctl daemon-reload
  dnf -y install [a-z0-9._+-]+'
  ```
  To make it permanent, put the `export` in `~/.bashrc` (or the unit's `Environment=`).
- **The pattern must match the whole command** (it is anchored at both ends), so
  `systemctl restart .*` cannot stretch to `systemctl restart nginx; reboot`.
- **Only a plain single command qualifies**: letters, digits and `space _ . / : = @ % + , -`.
  No chaining (`;` `&&` `||`), pipes, redirection, `$(...)`, backticks, globs or quotes, and never
  a file edit or write. A command with any of those still asks, whatever pattern you wrote.
- **What a pattern can approve:** caution and mutating commands (`systemctl restart nginx`,
  `dnf -y install httpd`). **The danger tier is never pre-approvable** (`dnf -y remove httpd`,
  `usermod -aG wheel alice`, `rm -f`, `podman rm` ...), and neither is a catastrophic payload
  (recursive delete, disk and volume destruction, infrastructure teardown, power state): those
  always need a person. Same rule as ACT-Windows `-Allow`.
- **`--auto` is different from `--allow`.** `--auto` runs proven reads and ordinary
  caution/mutating commands without asking and still asks for the danger tier; `--allow` names
  exact commands you accept. Use `--allow` for anything you want to run unattended.
- **`--non-interactive`:** a command that needs approval and matches no pattern is refused (exit
  `4`), the model finishes with a diagnosis, and the refusal is listed in the result file with a
  `pre_approvable` flag. `pre_approvable: true` means a pattern *could* approve it; add the
  command (or a pattern that covers it) to `--allow` for the next run.
- **Ansible:** the site-automation repo maps a host or group variable, `site_act_allow`, to one
  `--allow` per list item when it calls ACT; see its `docs/ADDING_ACT.md`.

ACT refuses catch-all patterns such as `.*` and warns if a pattern matches examples of
protected commands. Patterns are Python regular expressions. An unescaped `.` matches any character, so escape it
(`\.`) when the exact file name matters.

## TLS

`GENAI_INSECURE=1` no longer silently disables verification. It must be paired with
the explicit `--insecure` command-line acknowledgment, and ACT prints the affected API
URL prominently. Prefer `GENAI_CA` with the appropriate CA bundle.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

`tests/test_0622.py` drives streaming, rate limits and tool-result turns against a loopback
mock gateway on 127.0.0.1; every test points `ACT_CONFIG` at a temporary file and the suite
refuses to start if it would read your real setup file.

CI runs the suite on Python 3.6, 3.8, 3.11, and 3.13.
