# Running ACT from Ansible Automation Platform 2.7 — step-by-step runbook

This runbook sets up, click by click, everything needed to run ACT from AAP 2.7:

- **four job templates**: generic triage, podman application health (STIG Manager / nginx /
  MySQL / Keycloak), fapolicyd denial analysis, and "apply approved fixes";
- **a workflow** with an **approval step**: check → a person approves → fix → verify;
- **schedules**;
- **Microsoft Teams** reporting: a summary card after every run, and an approval request with
  a button that opens AAP.

> **About the menu labels.** AAP 2.5, 2.6 and 2.7 share the same unified web interface. The
> labels below come from the AAP 2.5 documentation (the 2.7 pages were not retrievable when this
> was written), so an occasional label may be worded slightly differently in your 2.7 console.
> The objects and the order of the steps are the same.

---

## Contents

- [Part A — Prepare (once)](#part-a--prepare-once)
- [Part B — Credential types and credentials](#part-b--credential-types-and-credentials)
- [Part C — Project and inventory](#part-c--project-and-inventory)
- [Part D — Job templates](#part-d--job-templates)
- [Part E — Workflow with an approval step](#part-e--workflow-with-an-approval-step)
- [Part F — Schedules](#part-f--schedules)
- [Part G — Microsoft Teams](#part-g--microsoft-teams)
- [Part H — Verify and operate](#part-h--verify-and-operate)
- [Appendix — Copy-paste blocks](#appendix--copy-paste-blocks)

---

## Part A — Prepare (once)

### A1. What you are building

| AAP object | Type | Playbook | Purpose |
|---|---|---|---|
| ACT - Podman app health | Job template | `ansible/playbooks/podman_app_health.yml` | Check containers; ACT diagnoses (and optionally restarts) |
| ACT - fapolicyd denial analysis | Job template | `ansible/playbooks/fapolicyd_denials.yml` | Explain what fapolicyd blocked and the minimal safe allow |
| ACT - Triage (generic) | Job template | `ansible/playbooks/act_triage.yml` | Failed units, disk, journal errors |
| ACT - Apply approved fixes | Job template | `ansible/playbooks/act_apply_approved.yml` | Applies exactly the fixes a person approved |
| ACT - Podman health + approve + fix | Workflow | (the templates above) | Check → approval → apply |

### A2. Prepare the managed hosts

1. **Python 3.6 or newer** on every host. RHEL 9 and RHEL 8: the default `python3` is fine (RHEL 8's is 3.6). A
   newer one next to it (`dnf install -y python3.11`) is found first by the role, but is not needed.
2. **Network**: each host must reach the model endpoint over HTTPS (GenAI.mil or AskSage). Test
   from one host: `curl -sI https://api.genai.mil` (or your AskSage URL) must connect.
3. **Privilege**: the SSH user of your Machine credential needs `sudo` (the playbooks use
   `become: true` — reading the journal, `ausearch`, and restarts need root).
4. **Rootless podman only**: if the containers run under a service account instead of root, that
   account needs lingering: `loginctl enable-linger <account>`. (Rootless mode is supported by
   the playbook but has not yet been tested in a real deployment.)

### A3. Put the content where AAP can read it

AAP pulls playbooks from Git. Use the ACT-Linux repository (or an internal mirror of it). If the
repository is private, you need a **Source Control** credential (a personal access token or a
deploy key) — created in B3.

Pin the project to a **release tag** (for example `v0.6.17`) rather than `main`, so a change in
the repository never changes production automation without you deciding to move the tag.

### A4. Make AAP's links point to the right address

Notifications and Teams buttons contain links back to AAP. Set the address people use:

1. From the navigation panel, select **Settings → System**.
2. Click **Edit**.
3. In **Base URL of the service**, enter the address your users open (for example
   `https://aap.example.mil`).
4. Click **Save**.

### A5. Execution environment

The roles only use `ansible.builtin` modules, so the minimal execution environment
(`ee-minimal`) is enough; `ee-supported` works too. No extra collections are needed.

---

## Part B — Credential types and credentials

### B1. Credential type "ACT model key"

1. From the navigation panel, select **Automation Execution → Infrastructure → Credential Types**.
2. Click **Create credential type**.
3. **Name**: `ACT model key`. **Description**: `GenAI / AskSage API key for ACT`.
4. **Input configuration**:
   ```yaml
   fields:
     - id: genai_key
       type: string
       label: GenAI API key
       secret: true
     - id: asksage_key
       type: string
       label: AskSage API key
       secret: true
   ```
5. **Injector configuration**:
   ```yaml
   env:
     GENAI_KEY: "{{ genai_key }}"
     ASKSAGE_API_KEY: "{{ asksage_key }}"
   ```
6. Click **Create credential type**.

The key exists only inside the job's execution environment. The role hands it to ACT on each
host on the task's stdin with `no_log` (from 0.6.21), so it never shows in job output, in `ps` or
in the host's sudo log.

### B2. Credential type "Teams webhook"

1. **Automation Execution → Infrastructure → Credential Types → Create credential type**.
2. **Name**: `Teams webhook`.
3. **Input configuration**:
   ```yaml
   fields:
     - id: webhook_url
       type: string
       label: Teams Workflows webhook URL
       secret: true
   required: [webhook_url]
   ```
4. **Injector configuration**:
   ```yaml
   env:
     TEAMS_WEBHOOK_URL: "{{ webhook_url }}"
   ```
5. Click **Create credential type**.

The webhook URL contains a secret signature: anyone with it can post to the channel. That is
why it is a secret credential field and not a variable.

### B3. Credentials

From the navigation panel, select **Automation Execution → Infrastructure → Credentials**, then
**Create credential** for each:

| Name | Credential type | Fields |
|---|---|---|
| ACT model key | ACT model key | paste the GenAI and/or AskSage key |
| Teams - ops channel | Teams webhook | paste the URL from G1 (create it after G1 if you have not yet) |
| Linux ssh (sudo) | Machine | **Username**; **SSH Private Key**; **Privilege Escalation Method** `sudo`; **Privilege Escalation Username** `root` (and password if your sudo needs one) |
| ACT-Linux git | Source Control | only if the repository is private: username + token, or an SSH private key |

Select the **Organization** that will own the templates for each, and click **Create credential**.

---

## Part C — Project and inventory

### C1. Project

1. **Automation Execution → Projects → Create project**.
2. Fill in:
   - **Name**: `ACT-Linux`
   - **Organization**: yours
   - **Execution environment**: `ee-minimal` (or `ee-supported`)
   - **Source control type**: `Git`
   - **Source control URL**: the ACT-Linux repository URL
   - **Source control branch/tag/commit**: the release tag, e.g. `v0.6.17`
   - **Source control credential**: `ACT-Linux git` (private repositories only)
   - Options: tick **Clean**; leave **Update revision on launch** off when you pin a tag
3. Click **Create project**. The first sync starts; wait for the status to show **Successful**.

To move to a new ACT release later: edit the project, change the tag, save, and sync.

### C2. Inventory

1. **Automation Execution → Infrastructure → Inventories → Create inventory → Create inventory**.
2. **Name**: `Linux servers`; **Organization**: yours. Click **Create inventory**.
3. On the **Hosts** tab, **Create host** for each server.
4. On the **Groups** tab, create groups, for example:
   - `stigman_hosts` — the hosts that run the STIG Manager containers
   - `app_servers` — hosts to check for fapolicyd denials
5. Per-host settings go in the host's **Variables**, for example a rootless container owner:
   ```yaml
   podman_user: stigman
   ```

---

## Part D — Job templates

Every template is created the same way:

1. From the navigation panel, select **Automation Execution → Templates**.
2. From the **Create template** list, select **Create job template**.
3. Fill in the fields listed for that template, then click **Create job template**.

Fields that are the same for all four:

| Field | Value |
|---|---|
| Job type | Run |
| Inventory | `Linux servers` |
| Project | `ACT-Linux` |
| Execution environment | `ee-minimal` |
| Credentials | `Linux ssh (sudo)`, `ACT model key`, `Teams - ops channel` |
| Limit | leave empty, **tick Prompt on launch** (workflows and schedules can then pass a host group) |
| Timeout | `3600` |
| Enable concurrent jobs | **off** (two runs on the same hosts must not overlap) |

### D1. "ACT - Podman app health"

- **Playbook**: `ansible/playbooks/podman_app_health.yml`
- **Variables**: with no `podman_apps`, the job checks every container podman runs on each host
  (found by itself; see below). To check one application in depth - its probe URLs, its database
  answering, the order its containers depend on each other - list its containers (edit the names,
  units and URLs to match your deployment):
  ```yaml
  target: stigman_hosts
  act_report_teams_aap_url: https://aap.example.mil
  podman_apps:
    - name: mysql
      container: mysql
      unit: ""                 # e.g. mysql.service (quadlet) or container-mysql.service
      probe_cmd: "podman exec mysql mysqladmin ping -h 127.0.0.1"   # MariaDB images: mariadb-admin
      depends_on: []
    - name: keycloak
      container: keycloak
      unit: ""
      probe_url: "http://127.0.0.1:8080/realms/master"
      depends_on: []
    - name: stigman
      container: stigman
      unit: ""
      probe_url: "http://127.0.0.1:54000/api/op/configuration"
      depends_on: [mysql, keycloak]
    - name: nginx
      container: nginx
      unit: ""
      probe_url: "https://127.0.0.1/"
      depends_on: [stigman, keycloak]
  ```
- **Survey** (see D5): one question, *Multiple Choice (single select)*, variable
  `podman_allow_restart`, choices `false` and `true`, default `false`.

The probe URLs are examples: use each application's real health or login URL.

Which containers, with `podman_apps` empty (the default): every running container, and the stopped
ones that should run - a systemd unit or quadlet runs them, their restart policy is `always` /
`unless-stopped` (or `on-failure` and they failed) - or that crashed in the last 30 minutes. A
one-off container that finished is left out, and so are names matching `podman_discover_exclude`
(regular expressions). Found containers are diagnosed only: `podman_allow_restart` applies to the
containers listed in `podman_apps`.

What it checks: each container exists and is running, its healthcheck, its restart count, the
number of error-looking lines in its last 30 minutes of logs, and each probe URL/command. ACT
runs only on hosts where something failed. It is told the dependency order (nginx → stigman →
MySQL, Keycloak), so it fixes the database before blaming STIG Manager. With
`podman_allow_restart: true` it may restart exactly these containers (or their systemd units),
one at a time, dependencies first, and must verify each restart with `podman inspect`. It never
restarts for configuration, credential, certificate or disk problems — it reports those.

### D2. "ACT - fapolicyd denial analysis"

- **Playbook**: `ansible/playbooks/fapolicyd_denials.yml`
- **Variables**:
  ```yaml
  target: app_servers
  act_report_teams_aap_url: https://aap.example.mil
  ```
- **Survey**: *Multiple Choice (single select)*, variable `fapolicyd_since`, choices `recent`,
  `today`, `yesterday`, `this-week`, default `today`.

What it does: skips hosts without fapolicyd; reports if auditd is not running (denials are
read from the audit log, so they need auditd and deny rules that audit — `deny_audit`, as in the
RHEL default rules); runs `ausearch --input-logs -m FANOTIFY` for denials in the
chosen window; if there are any, collects the evidence — the fapolicyd settings, the numbered
rule list (`fapolicyd-cli --list`), the rule and trust files, the denials, and for each denied
file its checksum, owning package, trust status and SELinux label — and ACT explains, per
blocked access, *what* was blocked, *which rule* blocked it, whether it looks *legitimate*, and
the *minimal fix* (prefer a trust entry for that exact file; a narrow rule otherwise). ACT runs
**no** commands in this job, and nothing is ever applied: trust entries and rules are
security-control changes that need your security approval (e.g. the ISSO).

### D3. "ACT - Triage (generic)"

- **Playbook**: `ansible/playbooks/act_triage.yml`
- **Variables**:
  ```yaml
  act_triage_journal_error_threshold: 100
  act_report_teams_aap_url: https://aap.example.mil
  ```
- **Survey** (optional): *Textarea*, variable `act_triage_allow_lines`, "Fix commands ACT may run
  unattended, one regular expression per line"; not required; default empty.

### D4. "ACT - Apply approved fixes"

- **Playbook**: `ansible/playbooks/act_apply_approved.yml`
- **Variables**: `act_report_teams_aap_url: https://aap.example.mil`
- No survey. This template only makes sense inside a workflow (Part E): it reads the previous
  job's results (`act_triage`) and applies exactly the approvable proposed commands.

### D5. Adding a survey question

1. Open the template (**Automation Execution → Templates** → the template name).
2. Select the **Survey** tab and click **Create survey question**.
3. Fill in **Question**, **Answer variable name** (exactly as listed above), **Answer type**,
   **Required**, the choices (one per line) for multiple-choice questions, and **Default answer**.
4. Click **Create question**.
5. Switch the survey **on** with the toggle at the top of the **Survey** tab.

### D6. Test each template

1. **Automation Execution → Templates**, click the rocket (**Launch template**) next to the
   template.
2. Answer the survey (keep the defaults), and give a **Limit** of one test host.
3. Watch the output. Look for:
   - the `... | summary` task: what the checks found (or "all containers healthy");
   - the `ACT | outcome` task per host: `status`, `summary`, `proposed_fixes`, `manual_fixes`;
   - the `Teams | post the summary card` task, and the card in your channel.

`ASYNC FAILED` on the ACT run task is expected when ACT exits 4 (`needs_approval`); the real
outcome comes from ACT's result file.

---

## Part E — Workflow with an approval step

### E1. Create the workflow template

1. **Automation Execution → Templates**; from **Create template**, select **Create workflow job template**.
2. **Name**: `ACT - Podman health + approve + fix`. **Organization**: yours.
   **Inventory**: `Linux servers`. **Limit**: tick **Prompt on launch**.
   **Variables**:
   ```yaml
   act_triage_fail_on: []   # one host in error must not stop the approval for the others
   ```
   (Errors still show in the Teams card and the job output.)
3. Leave **Enable concurrent jobs** off.
4. Click **Create workflow job template**. The **workflow visualizer** opens.

### E2. Build the graph in the visualizer

1. Click **Add step**. **Node type**: *Job template* → select **ACT - Podman app health**. Click
   **Finish**. (The first node always runs.)
2. Hover over that node and choose **Add step and link**. **Node type**: *Approval*.
   - **Name**: `Apply ACT's proposed restarts?`
   - **Description**: `Read the triage job output first (ACT | outcome per host).`
   - **Timeout**: e.g. 4 hours (unanswered requests are then denied automatically)
   - Run condition: **Run on success**. Click **Finish**.
3. Hover over the approval node, **Add step and link**. **Node type**: *Job template* → **ACT -
   Apply approved fixes**; run condition **Run on success**. Click **Finish**.
4. Click **Save**. (**Close** without **Save** discards the whole graph.)

```
[ACT - Podman app health] --(on success)--> [Approval] --(approved)--> [ACT - Apply approved fixes]
```

How the pieces connect: the podman job publishes each host's result with `set_stats`
(`act_triage: {host: {status, summary, proposed_commands, manual_fixes}}`). AAP passes it to
the later nodes. The apply job turns each approved command into an exact-match allow pattern,
and ACT re-checks the problem, runs it, and verifies. `manual_fixes` are never applied.

The same pattern works for **ACT - Triage (generic)** → approval → **ACT - Apply approved
fixes**. Do **not** put the fapolicyd template in front of an apply step: its proposals are
security-policy changes and must go through your change process.

### E3. When to run this workflow

**Launch it on demand — do not schedule it.** An approval node follows every successful check
run, so a scheduled workflow would raise an approval request every hour even when every host
is healthy, and unanswered requests would pile up (concurrent runs are off). Instead:

- schedule the **ACT - Podman app health** job template (Part F) — it reports to Teams;
- when a Teams card shows **needs approval**, launch this workflow (limit it to those hosts), read
  the outcome, and approve.

### E4. Who can approve

A person can approve if they can execute the workflow, are an organization administrator, or
have the **Approve** permission on this workflow template. Give your approvers (as a team) the
approve role on the workflow template's access tab, rather than execute rights on everything.

### E5. Test the workflow

1. Launch the workflow with **Limit** = one test host.
2. When it pauses, the approval request appears in AAP (the workflow job shows the approval
   node as pending; with Part G, Teams also gets an "Approval needed" card with a button).
3. Open the **ACT - Podman app health** job, read each host's `ACT | outcome`, then **Approve** or
   **Deny** the approval node.
4. After approval, open **ACT - Apply approved fixes**: each host shows `status: completed` and the
   restart in the commands table with `approval: pre_approved`.

> **Limits in workflows**: a workflow's limit is passed to a job template only when that job
> template has **Prompt on launch** ticked for **Limit** — that is why D asks for it on every
> template.

---

## Part F — Schedules

### F1. Hourly podman health

Schedule the **job template**, not the approval workflow (see E3).

1. Open **ACT - Podman app health** and select the **Schedules** tab.
2. Click **Create schedule**.
3. **Schedule name**: `Hourly`. **Start date/time**: today, a few minutes ahead.
   **Time zone**: yours. Click **Next**.
4. **Define rules**: **Frequency** Hourly, **Interval** 1, **Minutes of the hour** 5. Click
   **Save rule**, then **Next**.
5. **Exceptions**: none. Click **Next**, review, and save the schedule.

### F2. Daily fapolicyd report

On **ACT - fapolicyd denial analysis**: a schedule with **Frequency** Daily at 06:00, and
answer the survey on the schedule's prompt with `fapolicyd_since: yesterday`.

Notes: AAP stores schedules in UTC; a daily time can shift by an hour when daylight saving time
changes. Healthy hosts cost nothing — ACT (and the model) is only called where a check tripped.
If you want the hourly run to restart failed containers without waiting for a person, answer
`podman_allow_restart: true` on the schedule's survey prompt — only once you trust the
diagnoses.

---

## Part G — Microsoft Teams

Microsoft retired the old Teams "Incoming Webhook" (Office 365) connectors in 2026. Posting to
a channel now uses a **Teams Workflows** webhook, which accepts an Adaptive Card.

> **Government tenants**: GCC High and DoD tenants may not offer the Workflows webhook trigger,
> or may use different (government) endpoints. Ask your Microsoft 365 administrator before you
> build on it. The AAP execution nodes also need outbound HTTPS to the webhook address.

### G1. Create the webhook in Teams

1. In Teams, open the channel (e.g. *Ops - Automation*), click **•••** → **Workflows**.
2. Choose the template **Post to a channel when a webhook request is received**.
3. Name it (e.g. `AAP ACT reports`), confirm the team and channel, and click **Add workflow**.
4. Copy the URL it shows. It looks like a Power Automate / Logic Apps address with `sig=` in it.
   Paste it into the **Teams - ops channel** credential (B3).

### G2. The summary card after every run (built into the playbooks)

Every playbook ends with the `act_report_teams` role. When the **Teams - ops channel**
credential is attached to the template, it posts **one card per run** — only when something
needs attention (set `act_report_teams_when: always` to post every run):

- title (the job template name) and time;
- counts: healthy, fixed, needs approval, stopped/error, unreachable;
- per host (up to 12): status, the checks that tripped, ACT's summary (shortened), proposed
  approvable commands, and fixes to apply by hand;
- an **Open job in AAP** button (when `act_report_teams_aap_url` is set).

Nothing else to configure. Without the credential, the role prints "TEAMS_WEBHOOK_URL is not
set" and carries on. The card is posted **before** any host is marked failed, so you still get
it when every host errors (for example when the model endpoint is down); hosts whose status is
in `act_triage_fail_on` (default: `error`) are failed afterwards, so AAP's failure
notifications fire too.

### G3. Approval requests and failures (AAP notifier)

1. From the navigation panel, select **Automation Execution → Administration → Notifiers**.
2. Click **Create notifier**. **Name**: `Teams - approvals`. **Organization**: yours.
   **Type**: *Webhook*.
3. **Target URL**: the Teams webhook URL. **HTTP Method**: *POST*. Leave **Username** / **Basic
   auth password** empty, **HTTP Headers** empty, SSL verification on.
4. Turn on **Customize messages**. Paste the JSON bodies from the appendix into:
   **Workflow pending message body**, **Workflow approved body**, **Workflow denied message
   body**, **Workflow timed out message body**, and **Error message body**.
5. Save the notifier.
6. Open the workflow **ACT - Podman health + approve + fix** → **Notifications** tab, and turn
   on for `Teams - approvals`: **Approval** and **Failure** (Start/Success are not needed — the
   playbook posts its own summary).
7. Also turn on **Failure** for `Teams - approvals` on the **scheduled job templates** (ACT -
   Podman app health, ACT - fapolicyd denial analysis), so a failed scheduled run is reported.

Approvers get a card "Approval needed: Apply ACT's proposed restarts?" with a **Review and
approve in AAP** button that opens the pending approval.

### G4. If Workflows is not available

- **Email** instead: create a notifier of type *Email* to a distribution list, or to the
  channel's email address if your tenant allows channel email.
- The playbook summary can still be read in AAP job output, and the fleet report file is
  written on the execution environment (add a task that mails it if you need a copy).

---

## Part H — Verify and operate

### H1. First-week checklist

- [ ] Each job template launched once by hand against one test host (D6).
- [ ] The workflow approved once and denied once (E4).
- [ ] A Teams summary card and an approval card arrived (G2, G3).
- [ ] Thresholds tuned so healthy hosts do not trip checks (log error threshold, journal
      threshold): every tripped check is a model call.
- [ ] `podman_allow_restart` stays `false` until the diagnoses have been right for a while.

### H2. Where to look

| Question | Where |
|---|---|
| What did the checks find? | job output, task `... | summary` |
| What did ACT conclude? | job output, task `ACT | outcome` (and the Teams card) |
| What did ACT run? | ACT's result file: `commands` (the fleet report shows it as a table) |
| What is waiting for approval? | the workflow job's approval node; the Teams approval card |
| What changed on a host? | `changed` in the outcome; `pre_approved` commands in the report |

### H3. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `status: error`, "No API key is configured" | ACT model key credential not attached | attach it; for AskSage also set `act_triage_env: {ACT_PROVIDER: asksage}` |
| Role fails "ACT needs Python 3.6+" | no Python 3 on the host | `dnf install -y python3` |
| `status: error`, network/TLS error | host cannot reach the model endpoint | open egress; set `GENAI_CA` in `act_triage_env` for an internal CA |
| Podman checks see no containers | containers are rootless | set `podman_user` (host variable) to the owning account |
| A restart you expected was not done | `podman_allow_restart` false, or the container has a unit (then `systemctl restart UNIT` is allowed instead) | set the survey answer; fill `unit` for systemd-managed containers |
| Teams: nothing posted | no problems this run, or the credential is missing | `act_report_teams_when: always` to test; attach the Teams credential |
| Teams task fails | webhook URL wrong/expired, or no egress | recreate the workflow in Teams; allow HTTPS from the execution nodes |
| Buttons open the wrong address | Base URL not set | A4 |
| fapolicyd: "no denials" while something is clearly blocked | auditd not running (the job reports it), or the deny rules do not audit | start auditd; the deny rules must be `deny_audit` (as in the RHEL defaults), not `deny` / `deny_syslog` |
| Workflow never reaches the approval | a host ended in `error` and failed the check job | set `act_triage_fail_on: []` in the workflow's variables (E1) |

---

## Appendix — Copy-paste blocks

### Notifier bodies (Type: Webhook, Customize messages)

**Workflow pending message body**

```json
{"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": null, "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "msteams": {"width": "Full"}, "body": [{"type": "TextBlock", "size": "Medium", "weight": "Bolder", "wrap": true, "text": "Approval needed: {{ approval_node_name }}"}, {"type": "TextBlock", "wrap": true, "text": "{{ job_friendly_name }} #{{ job.id }}: read the triage output, then decide."}], "actions": [{"type": "Action.OpenUrl", "title": "Review and approve in AAP", "url": "{{ workflow_url }}"}]}}]}
```

**Workflow approved body** / **Workflow denied message body** / **Workflow timed out message body**
(the same body works for all three — it prints the outcome):

```json
{"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": null, "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": [{"type": "TextBlock", "weight": "Bolder", "wrap": true, "text": "{{ approval_node_name }}: {{ approval_status }}"}, {"type": "TextBlock", "wrap": true, "text": "{{ job_friendly_name }} #{{ job.id }}"}], "actions": [{"type": "Action.OpenUrl", "title": "Open in AAP", "url": "{{ workflow_url }}"}]}}]}
```

**Error message body**

```json
{"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": null, "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard", "version": "1.4", "body": [{"type": "TextBlock", "weight": "Bolder", "color": "Attention", "wrap": true, "text": "FAILED: {{ job_friendly_name }} #{{ job.id }}"}, {"type": "TextBlock", "wrap": true, "text": "Status: {{ job.status }}"}], "actions": [{"type": "Action.OpenUrl", "title": "Open the job", "url": "{{ url }}"}]}}]}
```

These bodies are valid JSON and render as Adaptive Cards once AAP fills in the `{{ }}` values;
the AAP rendering itself has not been tested against a live AAP 2.7. Copy them from this file
(not from a PDF, where line breaks can end up inside a string).

### Rootless podman host variables

```yaml
podman_user: stigman        # the account that owns the containers (loginctl enable-linger stigman)
```

With `podman_user` set, the playbook runs the checks and ACT as that account, installs ACT under
its home directory, sets `XDG_RUNTIME_DIR`, and allows `systemctl --user restart UNIT` for
containers that have units.

### Everything the playbooks accept

See `ansible/README.md` (role variables) and the header comments of each playbook.
