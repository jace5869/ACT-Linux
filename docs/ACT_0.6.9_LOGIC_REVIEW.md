# ACT 0.6.9 — logic review

Covers `act` (ACT-Linux) and `act.ps1` (ACT-Windows) as one system. Written after two
field-reported failures — a run that spent a full 90-second turn on `unknown action ''`,
and a plan that verified a step, tried to verify it again, and died mid-plan.

Both were symptoms of one root cause. Section 1 names it; sections 2 and 3 list what was
fixed and what is still open. The structural fix — F8, letting the endpoint enforce the
action protocol via native tool-calling instead of parsing actions out of prose — shipped
in this release and is described in section 2.

---

## 1. Root cause: the harness spends its scarcest resource rejecting work it could repair

A model turn is the most expensive thing this harness has. It costs up to `GENAI_TIMEOUT`
seconds (90 on Linux, 120 on Windows) of wall clock, real tokens, and one strike against
the unproductive ceiling. Local repair costs microseconds.

Both reported bugs are the same trade made backwards: the harness held everything it
needed to proceed and spent a turn asking the model to try again instead.

- `{"thought": "...", "steps": [...]}` — the plan was right there. The `action` key was
  missing, so it was rejected as `unknown action ''`.
- A verification read that ran clean and proved the change, but declared its proof in the
  wrong field. Rejected, and — worse — charged to the same 4-strike counter as a
  verification that genuinely *failed*, so two formatting slips plus two real failures
  killed a step whose change had actually applied.

**The codebase already knows this.** `TaskPlan.declare` is full of the correct instinct,
with comments that say so outright:

> *"Models frequently emit `"true"`/`"false"` as strings; rejecting that shape failed
> identically on every retry. Coerce the unambiguous forms."*
> *"Models often declare goals but omit steps, then fail `1 to 20 steps` identically on
> every retry… Synthesize one step per goal."*
> *"Plain-string steps are a common model shape; normalize instead of rejecting the whole
> plan."*

So the principle is understood — it is just applied as a **habit rather than a rule**. It
was applied thoroughly inside plan declaration and not at all in the action dispatcher or
the verification path, because those were written at different times in a different frame
of mind. Nothing in the code states the rule, so each new validation site re-decides it
from scratch, and roughly half of them decide wrong.

**The rule, stated:** when a reply is defective, ask *"does the harness already hold what
it needs?"* If yes, repair locally, log that you did, and continue. Spend a turn only when
the answer is genuinely unknowable without the model. And when a rejection *is* correct,
charge it to a counter that means one specific thing — never to a shared budget that
conflates unrelated failure kinds.

---

## 2. Fixed in 0.6.9

| # | Finding | Where |
|---|---|---|
| 1 | A missing/empty `action` key was rejected outright, even with a complete payload attached | `act:normalize_step` · `act.ps1:Resolve-ModelAction` |
| 2 | Malformed proof *declarations* and *failed* proofs shared one 4-strike budget | `act:run_turn` · `act.ps1:Invoke-ActTask` |
| 3 | The race crowned the first **parseable JSON**, not the first **usable action** | `act:race_llm` · `act.ps1:Invoke-RaceChat` |
| 4 | The Windows self-test silently swallowed misspelled assertions | `act.ps1:Invoke-SelfTest` |
| 5 | **F8** — actions were parsed out of prose instead of enforced by the endpoint | `act:_one_llm_call` · `act.ps1:Invoke-GenAIChat` |

**Finding 5 (F8)** is the root of the class rather than an instance of it, and it now
ships. Both providers are OpenAI-compatible `/v1/chat/completions` endpoints supporting
`tools` + `tool_choice`; neither implementation used them (`grep -c tool_calls` was 0 in
both). The action protocol now goes out as a function schema, so **`action` cannot be
missing** — it is the function name, enforced by the API before a token reaches us, and
required fields cannot be absent. A returned tool call is rendered back into exactly the
action JSON the text path produced, so every downstream check is untouched, and the whole
`extract_json` / prefill / `bad_json` / alias-mapping / shape-inference apparatus is
demoted to a fallback for endpoints without tool support. Support is probed per endpoint
with the same 400/422 detection already used for JSON mode, and the ladder degrades
tools → JSON mode → plain.

Two consequences worth knowing: tools replace `response_format` rather than joining it
(several gateways reject the pair), and because `tool_choice` is `required`, a model cannot
answer in prose while tools are active — the plan-complete prose-answer path now applies to
the fallback only.

**Finding 3** deserves emphasis: it was worse than a wasted turn. The race hands the whole
task to its winner (`set_provider(PROVIDER, winner)` / `$script:GenAiModel = …`), so a fast
model returning `{"error": "overloaded"}` beat a slower model returning a correct action —
and the session then executed every remaining step on the model *least* able to follow the
protocol, chosen precisely because it was fastest at failing. Both races now require the
reply to resolve to a known action.

**Finding 4** is the meta-bug. `Assert-False` did not exist; calls to it raised
`CommandNotFound`, which is statement-terminating — the run continued, those assertions
never counted, and the suite still printed `ALL TESTS PASSED`. Five assertions were
silently absent. The suite now fails on an unknown `Assert-*` command. The prefix scope is
deliberate: the suite legitimately provokes `CommandNotFound` in the paths it exercises
(constrained-language runs, missing-binary probes), but an unknown `Assert-*` can only mean
a broken test.

Note what finding 4 implies about findings 1–3: **the test suites were never going to catch
this class**, because both suites assert that valid input produces valid output. Nothing
asserted what happens to *plausible-but-imperfect* model output, which is the only kind of
output a weak backend produces. Every fix above ships with a test that fails against 0.6.8.

---

## 3. Open findings

### F5 — `batch` with one command is rejected instead of degraded to `run` *(low risk, easy)*

`act:2928` · `act.ps1:3755`. `"batch requires from 2 to 8 command objects"`. A one-command
batch is unambiguous: it is a `run`. Costs a turn today. Same for a `run` whose `command`
arrived as a one-element list.

### F6 — `wait_job` timeout out of range is rejected instead of clamped *(low risk, easy)*

`act:2942`. The field already defaults to 300 when absent, so the harness clearly has a
sane value to fall back on — but an explicitly out-of-range value is rejected rather than
clamped into `[1, 3600]`. Note `job_id` is correctly *not* in this category: a bad job id is
genuinely unknowable and must go back to the model.

### F7 — no total wall-clock budget for a task *(medium)*

`GENAI_TIMEOUT` bounds one turn. `ACT_MAX_STEPS` bounds turn *count*. Nothing bounds the
product: 100 steps × 90s is a ~2.5-hour worst case with no ceiling and no warning. The
reported "it uses up all 90s" symptom is exactly the input to this multiplication. An
`ACT_TASK_TIMEOUT` that stops with `stop_with_results()` — reporting what was accomplished
rather than dying — would bound it without losing work.

### F9 — parity drift between the two implementations is itself a defect source *(medium)*

Windows had **no action alias mapping at all** until this release — `{"action":"execute"}`
worked on Linux and dead-ended on Windows. Linux has `_BENIGN_NONZERO_TOOLS` (grep/diff
exit 1 is a valid observation, not a failure) with no Windows analogue; whether Windows
needs one depends on PowerShell exit-code semantics, but that should be a decision on the
record, not an accident of which file someone was editing.

Two hand-maintained implementations of one wire protocol will keep drifting. Suggested:
a shared `protocol-conformance.json` of `{reply, expected_action, expected_error}` vectors,
loaded by both suites. Protocol behavior then cannot diverge without a red test on one
side, and new recovery rules land in both by construction.

### F10 — `unproductive` still conflates unrelated failure kinds *(low)*

Same shape as finding 2, one level up. As a runaway backstop the single counter is
defensible, but its stop message — `"N consecutive attempts produced no usable progress"` —
does not say *which* kind dominated. "The model cannot format JSON" and "the host work
keeps failing" need opposite responses from the operator (switch models vs. investigate the
host). Recording the dominant kind in the stop line would cost a dict and one f-string.

---

## 4. Two habits worth adopting

1. **Every new validation site answers one question in a comment: repair or reject, and
   why.** The plan declarer already does this well. Make it the reviewable standard so the
   decision is explicit rather than inherited from whichever file is open.

2. **Test the imperfect input, not the perfect input.** Both suites were thorough about
   valid actions and nearly silent about plausible-but-imperfect ones — which is the only
   kind a weak backend emits, and therefore the only kind these bugs live in. The
   conformance-vector file in F9 is the natural home for that.
