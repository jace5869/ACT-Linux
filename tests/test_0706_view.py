"""0.7.6 runbook view (left-out lines) and hidden-value/redaction guard tests.

Python 3.6+ compatible. All tests run offline with scripted stand-in models.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import tempfile
import time
import unittest
from unittest import mock

ACT = str(Path(__file__).resolve().parents[1] / "act")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

ACT_RUNBOOK_SECRET_LINE = (
    "ACT-RUNBOOK-HIDDEN: the runbook holds a private key or token - "
    "take it out of the file and read it again."
)
ACT_SECRET_LINE = (
    "ACT-HIDDEN: this command needs a value ACT hid from the model - "
    "run it yourself, or make the step a YOU step."
)


def _strip_ansi(text):
    return ANSI_RE.sub("", text)


class _FakeTTY(io.StringIO):
    def isatty(self):
        return True


class Act0706ViewBase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.state = self.home / "state" / "act"
        self.cfg = self.home / "config.json"
        env = dict(
            HOME=tmp.name,
            XDG_STATE_HOME=str(self.state.parent),
            ACT_CONFIG=str(self.cfg),
            GENAI_KEY="placeholder-key-9999",
            ACT_MODEL_DISCOVERY="0",
            ACT_AUDIT_LOG="off",
            PATH=os.environ.get("PATH", ""),
        )
        patch = mock.patch.dict(os.environ, env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def load(self):
        g = runpy.run_path(ACT, run_name="act_0706_view")["main"].__globals__
        g.update(
            _operator_line=lambda prompt: g["read_tty"](prompt, eof=None),
            AUTO=False,
            NONINTERACTIVE=False,
            AUTOHEAL=False,
            TOOLS_MODE=False,
            PREFILL=False,
            STREAM_SETTING="off",
            NDJSON_MODE=False,
            QUIET=False,
            AUDIT_PATH="",
            RESULT_PATH="",
            _USE_COLOR=False,
        )
        return g

    def _runbook_with_left_out(self, n_left_out):
        lines = ["# comment {0} about deployment".format(i) for i in range(1, n_left_out + 1)]
        step_line = n_left_out + 1
        lines.append("1. Check service status")
        text = "\n".join(lines)
        parsed_obj = {
            "steps": [{"kind": "CHECK", "title": "Check service status", "lines": [step_line]}],
            "left_out": [
                {"line": i, "reason": "comment line {0}".format(i)}
                for i in range(1, n_left_out + 1)
            ],
            "doubts": [],
        }
        return text, parsed_obj

    def _run_flow_script(self, g, parse_obj, tty_answers, step_scripts=None):
        """Stub model, runner, reviewer, and tty for run_runbook_flow."""
        replies = [json.dumps(parse_obj)]
        for script in (step_scripts or []):
            replies.extend(json.dumps(item) for item in script)
        reply_iter = iter(replies)
        ans_iter = iter(tty_answers)
        prompts = []
        model_calls = []

        def fake_complete_cancellable(msgs, canceller=None, fn=None):
            model_calls.append(msgs)
            return next(reply_iter)

        def fake_read(prompt, eof="", raw=False):
            prompts.append(_strip_ansi(prompt))
            val = next(ans_iter)
            if isinstance(val, BaseException):
                raise val
            return eof if val is None else val

        g["complete_cancellable"] = fake_complete_cancellable
        g["complete"] = mock.Mock(side_effect=AssertionError("complete should not be called"))
        g["run_command"] = mock.Mock(return_value=g["CommandResult"](0, stdout="active\n"))
        g["review_command"] = mock.Mock(side_effect=lambda cmd, risk, reasons, diff="": ("run", cmd))
        g["read_tty"] = fake_read
        return prompts, model_calls


class LeftOutLinesTests(Act0706ViewBase):
    def test_prompt_plain_and_color_fit_100_columns(self):
        g = self.load()
        for color in (False, True):
            g["_USE_COLOR"] = color
            for look in (False, True):
                with self.subTest(color=color, look=look):
                    prompt = g["_runbook_left_out_prompt"](12, allow_look=look)
                    self.assertEqual(color, bool(ANSI_RE.search(prompt)))
                    expected = ("12 lines are not steps (comments, headings).  "
                                "Leave them out and show the steps?\n[y] yes, show the steps   ")
                    if look:
                        expected += "[l] look at them first   "
                    self.assertEqual(expected + "[n] cancel   > ", _strip_ansi(prompt))
                    for line in _strip_ansi(prompt).splitlines():
                        self.assertLessEqual(g["_disp_width"](line), 100)

    def test_wording_one_and_many_and_y_and_enter(self):
        for count, expected_lead, answer in (
            (1, "1 line is not a step (comments, headings).  Leave it out and show the steps?", "y"),
            (9, "9 lines are not steps (comments, headings).  Leave them out and show the steps?", ""),
        ):
            with self.subTest(count=count, answer=repr(answer)):
                g = self.load()
                text, parsed_obj = self._runbook_with_left_out(count)
                prompts, _ = self._run_flow_script(g, parsed_obj, [answer, "n"])
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = g["run_runbook_flow"](text, "rb.txt")
                self.assertEqual(0, rc)
                self.assertGreaterEqual(len(prompts), 2)
                self.assertIn(expected_lead, prompts[0])
                self.assertIn("[y] yes, show the steps   [l] look at them first   [n] cancel", prompts[0])
                self.assertIn("Start?", prompts[1])
                rendered = _strip_ansi(out.getvalue())
                if count == 1:
                    self.assertIn("1 line left out (not a step). The saved report lists it.", rendered)
                else:
                    self.assertIn("9 lines left out (not steps). The saved report lists them.", rendered)
                self.assertNotIn("Left out (line", rendered)
                self.assertNotIn("Please look at these first", rendered)

    def test_look_first_wraps_and_reasks_without_l(self):
        g = self.load()
        long_comment = "# " + ("very-long-comment-word " * 12).strip()
        text = long_comment + "\n# second heading\n1. Check uptime"
        parsed_obj = {
            "steps": [{"kind": "CHECK", "title": "Check uptime", "lines": [3]}],
            "left_out": [
                {"line": 1, "reason": "long introductory comment"},
                {"line": 2, "reason": "section heading"},
            ],
            "doubts": [],
        }
        prompts, _ = self._run_flow_script(g, parsed_obj, ["l", "y", "n"])
        out = io.StringIO()
        with mock.patch.dict(g, {"_answer_width": lambda width=None: 60}), \
                contextlib.redirect_stdout(out):
            rc = g["run_runbook_flow"](text, "rb.txt")
        self.assertEqual(0, rc)
        self.assertEqual(3, len(prompts))
        self.assertIn("[l] look at them first", prompts[0])
        self.assertNotIn("[l]", prompts[1])
        self.assertIn("2 lines are not steps (comments, headings).  Leave them out and show the steps?",
                      prompts[1])
        self.assertIn("[y] yes, show the steps   [n] cancel", prompts[1])
        self.assertIn("Start?", prompts[2])
        shown = _strip_ansi(out.getvalue())
        self.assertIn("line 1:", shown)
        self.assertIn("long introductory comment", shown)
        self.assertIn("line 2:", shown)
        self.assertIn("section heading", shown)
        # Wrapped to width 60 (left-out display lines should not exceed 60 columns).
        for ln in shown.splitlines():
            if "very-long-comment-word" in ln or ln.strip().startswith("line 2:"):
                self.assertLessEqual(g["_disp_width"](ln), 60, ln)

    def test_cancel_via_n_esc_eof_and_ctrl_c(self):
        cases = (
            ("n", 0),
            ("\x1b", 0),
            (None, 0),
            (EOFError(), 0),
            (KeyboardInterrupt(), 130),
        )
        for answer, expected_rc in cases:
            with self.subTest(answer=repr(answer)):
                g = self.load()
                text, parsed_obj = self._runbook_with_left_out(3)
                prompts, _ = self._run_flow_script(g, parsed_obj, [answer])
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = g["run_runbook_flow"](text, "rb.txt")
                self.assertEqual(expected_rc, rc)
                self.assertEqual(1, len(prompts))
                shown = _strip_ansi(out.getvalue())
                self.assertIn("(runbook cancelled)", shown)
                self.assertNotIn("I read 1 step in this runbook", shown)
                self.assertFalse(g["run_command"].called)
                self.assertFalse((self.state / "runbooks" / "state.json").exists())

    def test_not_shown_with_zero_left_out_noninteractive_or_resume(self):
        # Zero left-out lines: goes straight to overview + Start?.
        g = self.load()
        parsed_zero = {
            "steps": [{"kind": "CHECK", "title": "Check uptime", "lines": [1]}],
            "left_out": [],
            "doubts": [],
        }
        prompts, _ = self._run_flow_script(g, parsed_zero, ["n"])
        with contextlib.redirect_stdout(io.StringIO()):
            rc = g["run_runbook_flow"]("1. Check uptime", "rb.txt")
        self.assertEqual(0, rc)
        self.assertEqual(1, len(prompts))
        self.assertIn("Start?", prompts[0])

        # Non-interactive: no left-out question, count line shown in overview on doubts/run.
        g2 = self.load()
        g2["NONINTERACTIVE"] = True
        text2, parsed2 = self._runbook_with_left_out(2)
        parsed2["doubts"] = ["Check target host"]
        prompts2, _ = self._run_flow_script(g2, parsed2, [])
        out2 = io.StringIO()
        with contextlib.redirect_stdout(out2):
            rc2 = g2["run_runbook_flow"](text2, "rb.txt")
        self.assertEqual(5, rc2)
        self.assertEqual([], prompts2)
        shown2 = _strip_ansi(out2.getvalue())
        self.assertIn("2 lines left out (not steps). The saved report lists them.", shown2)
        self.assertNotIn("Left out (line", shown2)

        # Resume: no left-out question, overview shows count line only.
        g3 = self.load()
        text3, parsed3_raw = self._runbook_with_left_out(2)
        parsed3, err = g3["validate_runbook_parse"](parsed3_raw, text3.splitlines())
        self.assertEqual("", err)
        state3 = g3["new_runbook_state"]("rb.txt", text3, parsed3, cwd=str(self.home))
        g3["read_tty"] = mock.Mock(side_effect=lambda prompt, eof="", raw=False: (
            self.assertIn("Resume?", prompt) or "n"))
        out3 = io.StringIO()
        with contextlib.redirect_stdout(out3):
            rc3 = g3["execute_runbook"](state3, resuming=True)
        self.assertEqual(4, rc3)
        shown3 = _strip_ansi(out3.getvalue())
        self.assertIn("2 lines left out (not steps). The saved report lists them.", shown3)
        self.assertNotIn("Left out (line", shown3)

    def test_overview_grey_count_line_and_report_lists_left_out(self):
        g = self.load()
        g["_USE_COLOR"] = True
        os.environ.pop("NO_COLOR", None)
        text, parsed_raw = self._runbook_with_left_out(3)
        parsed, err = g["validate_runbook_parse"](parsed_raw, text.splitlines())
        self.assertEqual("", err)
        state = g["new_runbook_state"]("sample.txt", text, parsed, cwd=str(self.home))
        overview = g["render_runbook_overview"](state, width=100)
        expected_grey = g["grey"]("3 lines left out (not steps). The saved report lists them.")
        self.assertIn(expected_grey, overview.splitlines())
        self.assertNotIn("Left out (line", _strip_ansi(overview))
        self.assertNotIn("Please look at these first", _strip_ansi(overview))

        _, report_path, rerr = g["save_runbook_report"](state, overview)
        self.assertEqual("", rerr)
        report = Path(report_path).read_text(encoding="utf-8")
        self.assertIn("Left out (not steps)", report)
        for i in range(1, 4):
            self.assertIn("line {0}: # comment {0} about deployment (comment line {0})".format(i), report)


    def test_long_book_overview_editor_and_resume_at_300(self):
        g = self.load()
        self.assertIn("- Maximum 300 steps. One code block or one instruction is one step; "
                      "never merge two sections into one step.", g["_RUNBOOK_PARSE_PROMPT"])
        lines = ["## Checks"] + ["Check {0}".format(i) for i in range(1, 301)]
        obj = {"left_out": [1], "steps": [
            {"kind": "CHECK", "title": lines[i], "lines": [i + 1]} for i in range(1, 301)]}
        parsed, err = g["validate_runbook_parse"](obj, lines)
        self.assertEqual("", err)
        state = g["new_runbook_state"]("long.md", "\n".join(lines), parsed, cwd=str(self.home))
        overview = g["render_runbook_overview"](state, width=48)
        self.assertIn("Command timeout: 1800s", overview)
        self.assertIn("## Checks", overview)
        self.assertIn("300  CHECK    Check 300", overview)
        self.assertLessEqual(max(map(len, overview.splitlines())), 48)
        g["read_tty"] = mock.Mock(side_effect=["a", "c", "300", "Final check", ""])
        with contextlib.redirect_stdout(io.StringIO()) as out:
            g["edit_runbook_steps"](state)
        self.assertIn("maximum of 300 steps reached", out.getvalue())
        self.assertEqual("Final check", state["steps"][-1]["title"])
        for step in state["steps"][:-1]:
            step["status"] = "OK"
        state["position"] = 299
        self.assertEqual("", g["save_runbook_state"](state)[1])
        saved, err = g["load_runbook_state"]()
        self.assertEqual("", err)
        g["read_tty"] = mock.Mock(return_value="y")

        def finish(session, task, runbook_step, **kw):
            self.assertEqual(300, runbook_step["step_num"])
            self.assertEqual(123, kw["timeout"])
            runbook_step.update(outcome="done", successful_observations=1, evidence_count=1, verified=True)
            return 0

        g["run_turn"] = finish
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(0, g["execute_runbook"](saved, resuming=True, timeout=123))
        self.assertIn("Command timeout: 123s", out.getvalue())
        self.assertIn("300 done", out.getvalue())


class HiddenValueAndSecretGuardTests(Act0706ViewBase):
    def test_credential_rule_is_the_0705_rule(self):
        g = self.load()
        # Results from 0.7.5 (6639efd). 0.7.6 does not change the credential rule: a line that
        # starts with a label such as "Pass:" is still read as a credential label.
        for text, expected in (
                ('Pass: hunter2', '[REDACTED CREDENTIAL]'),
                ('pass: hunter2 two', '[REDACTED CREDENTIAL] two'),
                ('PASS=x y z', '[REDACTED CREDENTIAL] y z'),
                ('Password: a b c', '[REDACTED CREDENTIAL] b c'),
                ('**Pass:** hunter2 a b', '**[REDACTED CREDENTIAL] hunter2 a b'),
                ('Pass:hunter2 a b', '[REDACTED CREDENTIAL] a b'),
                ('Pass: "correct horse battery staple"', '[REDACTED CREDENTIAL]'),
                ('Pass: hunter2 # prod db', '[REDACTED CREDENTIAL] # prod db'),
                ('**Token:** password:\nhunter2', '**[REDACTED CREDENTIAL] [REDACTED CREDENTIAL]'),
                ('password_: \nhunter2', '[REDACTED CREDENTIAL]'),
                ('db_pass_="secret1\nsecret2"', '[REDACTED CREDENTIAL]'),
                ('--password x', '[REDACTED CREDENTIAL]'),
                ('curl --user a:b', '[REDACTED CREDENTIAL]'),
                ('passphrase: a b c d', '[REDACTED CREDENTIAL] b c d'),
                ('- Pass: ok', '- [REDACTED CREDENTIAL]'),
                ('Pass: ok', '[REDACTED CREDENTIAL]'),
                ('**Pass:** text shows ok', '**[REDACTED CREDENTIAL] text shows ok'),
                ('* **Pass:** exit code 0.', '* **[REDACTED CREDENTIAL] exit code 0.'),
                ('Pass: all good password=hunter2', '[REDACTED CREDENTIAL] good [REDACTED CREDENTIAL]'),
                ('password=x', '[REDACTED CREDENTIAL]'),
                ("PASS='x'", '[REDACTED CREDENTIAL]'),
                ('token: "abc"', '[REDACTED CREDENTIAL]')
        ):
            with self.subTest(text=text):
                self.assertEqual((expected, True), g["model_safe_text"](text))
                self.assertTrue(g["_has_secret_content"](text))
        for text in ("password" + "_" * 20000, "pass" * 250 + "_" * 1000 + "!"):
            start = time.monotonic()
            g["model_safe_text"](text)
            self.assertLess(time.monotonic() - start, 1.0)

    def test_pass_line_gets_no_hidden_value_warning(self):
        g = self.load()
        flag = g["_rb_step_hides_value"]
        for text in ("**Pass:** the service is active", "- Pass: ok", "Pass: exit code 0",
                     "1. __Pass__: no output", "systemctl is-active app\n**Pass:** active",
                     "Repeat for every image. **Pass:** the hashes match the record",
                     "Pass: the prompt comes\r\nnext line", "*Pass:* ok", "`Pass:` ok", "*Pass:* ok\r\n",
                     "Is it up? __Pass__: yes", "run it\n  Pass:\tok\nnext"):
            with self.subTest(text=text):
                self.assertFalse(flag(text))
                # The model still gets the 0.7.5 text: the warning is all that changes.
                self.assertTrue(g["model_safe_text"](text)[1])
        for text in ("password: hunter2", "mysql --password=hunter2", "pass: hunter2", "PASS=hunter2",
                     "Passphrase: a b", "**Pass:** ok\nmysql --password=hunter2", "Pass phrase: x\ntoken=abc",
                     "curl --user a:b https://host.example.mil", "mysql --password=hunter2 **Pass:** ok",
                     "Compass: x password=hunter2", "see bypass: token=abc",
                     # "Pass:" inside a value or with an open Markdown mark is not a result line.
                     "https://alice:s3cret!_Pass:8443@host.example", "https://admin:*Pass:hunter2@host.example.mil",
                     "db._Pass: hunter2", "_Pass: hunter2", "mysql --password=_Pass:hunter2",
                     "grep '*Pass:' /etc/app.conf && mysql --password=hunter2",
                     "grep *Pass: x && mysql --password=hunter2", "x **Pass: password=hunter2",
                     # Mid-line it counts only in bold after a sentence end; a blank or the line end must follow.
                     "grep 'prefix _Pass:_suffix' file && mysql --password=hunter2\r\n", "Pass:hunter2",
                     "curl -u _Pass_:hunter2 https://host.example.mil", "*Pass:*hunter2", "**Pass:**x password=hunter2",
                     'grep -q " **Pass:**" /var/log/app.log || curl -u admin:hunter2 https://host.example.mil',
                     "If output lacks `Pass:`, run mysql --password=hunter2",
                     "grep *Pass*: /etc/app.conf && mysql --password=hunter2",
                     "Wait for `Pass:` in output, then run mysql --password=hunter2",
                     "echo __Pass:__x; mysql --password=hunter2", "Check it. `Pass:` ok; mysql --password=hunter2",
                     "do x; **Pass:** y --password=hunter2", "Check it.  **Pass:** x --password=hunter2",
                     # Only the label is skipped: a password later on the same line still counts.
                     "grep -Fq 'Ready? **Pass:** yes' report.md || mysql --password=hunter2",
                     "Check it. **Pass:** ok; mysql --password=hunter2", "Pass: ok; mysql --password=hunter2",
                     "**Pass:** token=abc123456", "- Pass: password: hunter2", "token=\nPass: abc",
                     "password:\n**Pass:** hunter2", "password: **Pass:** hunter2"):
            with self.subTest(text=text):
                self.assertTrue(flag(text))
        for text in ("*" * 20000 + "Pass" + "*" * 20000 + "\n" + "x" + "*_`" * 20000 + " Pas",
                     " **Pass:** ok" * 16000 + "\r\n", " *Pass:" * 16000 + "\r" + "x", " _" * 30000 + "Pass",
                     ". **Pass" * 30000, "\n*Pass" * 30000, " \t" * 60000 + "x"):
            start = time.monotonic()
            flag(text)
            self.assertLess(time.monotonic() - start, 1.0)

    def test_hidden_action_fields_stop_before_auto(self):
        delegate = dict(action="delegate", mode="normal", context="", why="update")
        for action in (dict(action="run", cmd="[REDACTED]"),
                       dict(action="wait_job", job_id=1, verify_command="[REDACTED]"),
                       dict(action="edit", path="[REDACTED].txt", find="old", replace="new"),
                       dict(action="edit", path="app.conf", find="[REDACTED]", replace="new"),
                       dict(action="edit", path="app.conf", find="old", replace="[REDACTED CREDENTIAL]"),
                       dict(action="write", path="[REDACTED].txt", content="hello"),
                       dict(action="write", path="app.conf", content="password = [REDACTED CREDENTIAL]"),
                       dict(delegate, task="write [REDACTED CREDENTIAL] to app.conf"),
                       dict(delegate, task="update app.conf", context="use [REDACTED CREDENTIAL]"),
                       dict(delegate, mode="read", tasks=["check", "read [REDACTED]"]),
                       dict(delegate, task="write [REDACTED CREDENTIAL] to app.conf",
                            context="use [REDACTED CREDENTIAL]")):
            with self.subTest(action=action):
                g = self.load()
                blocked = mock.Mock(side_effect=AssertionError("unexpected action"))
                g.update(AUTO=True, apply_file_edit=blocked, delegate_tasks=blocked,
                         run_command=blocked, wait_for_job=blocked)
                plan = {"action": "plan", "requires_host": True,
                        "goals": [{"id": "g1", "description": "change config"}],
                        "steps": [{"id": "s1", "description": "edit app.conf", "verification": "read",
                                   "goal_ids": ["g1"]}], "next_action": dict(action, step_id="s1")}
                g["complete_cancellable"] = mock.Mock(side_effect=[json.dumps(plan)])
                task = "update app.conf password=hunter2" if action.get("context") else "edit app.conf"
                with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(4, g["run_turn"](g["Session"](), task))
                self.assertIn(ACT_SECRET_LINE, _strip_ansi(out.getvalue()))
                blocked.assert_not_called()

    def test_worker_report_marker_cannot_be_written_by_parent(self):
        g = self.load()
        read = dict(action="delegate", mode="read", task="read app.conf", context="", why="inspect")
        worker = g["DelegateWorker"](1, read["task"], "model", read, None, None, str(self.home),
                                     0, g["TaskCanceller"]())
        worker.summary = "password=hunter2"
        self.assertIn("[REDACTED CREDENTIAL]", worker.report_text())
        plan = dict(action="plan", requires_host=True, goals=[dict(id="g", description="update")],
                    steps=[dict(id="s", description="update app.conf", verification="read", goal_ids=["g"])])
        write = dict(action="write", path="app.conf", content="[REDACTED CREDENTIAL]")
        g.update(AUTO=True, delegate_tasks=mock.Mock(return_value=[worker]),
                 apply_file_edit=mock.Mock(side_effect=AssertionError("unexpected edit")),
                 complete_cancellable=mock.Mock(side_effect=[json.dumps(a) for a in (plan, read, write)]))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(4, g["run_turn"](g["Session"](), "update app.conf"))
        self.assertIn(ACT_SECRET_LINE, out.getvalue())
        g["delegate_tasks"].assert_called_once()
        g["apply_file_edit"].assert_not_called()

    def test_autoheal_marker_is_refused(self):
        g = self.load()
        g.update(autoheal_probes=lambda *args: ["read [REDACTED]"], run_command=mock.Mock())
        with contextlib.redirect_stdout(io.StringIO()) as out:
            g["run_autoheal"]("read", 1, "password=hunter2", 10, str(self.home))
        self.assertIn(ACT_SECRET_LINE, out.getvalue())
        g["run_command"].assert_not_called()

    def test_only_selected_batch_command_is_checked(self):
        g = self.load()
        step = g["normalize_step"]({"action": "batch", "commands": [
            {"command": "uptime", "cmd": "[REDACTED]"}, {"command": "date", "shell": "[REDACTED]"}]})
        self.assertEqual("", step["schema_error"])
        self.assertFalse(g["_uses_hidden_value"](step))
        step["commands"][1]["command"] = "[REDACTED]"
        self.assertTrue(g["_uses_hidden_value"](step))

    def test_literal_marker_after_a_clean_task(self):
        g = self.load()
        cmd = "grep -cF '[REDACTED]' /var/log/app.log"
        g.update(complete_cancellable=mock.Mock(side_effect=[json.dumps(dict(action="run", command=cmd))]),
                 run_command=mock.Mock(side_effect=AssertionError("unexpected command")))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(4, g["run_turn"](g["Session"](), "Count literal [REDACTED] markers"))
        self.assertIn(ACT_SECRET_LINE, out.getvalue())
        g["run_command"].assert_not_called()
        clean = g["normalize_step"](dict(action="run", command="uptime", cmd="[REDACTED]"))
        self.assertFalse(g["_uses_hidden_value"](clean))

    def test_whole_runbook_pem_key_stops_without_model_call(self):
        g = self.load()
        pem = (
            "-----BEGIN " + "PRIVATE KEY-----\n"
            "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAtestplaceholder\n"
            "-----END " + "PRIVATE KEY-----\n"
        )
        g["complete_cancellable"] = mock.Mock(side_effect=AssertionError("model must not be called"))
        g["complete"] = mock.Mock(side_effect=AssertionError("model must not be called"))
        err = io.StringIO()
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = g["run_runbook_flow"](pem, "key.txt")
        self.assertEqual(2, rc)
        self.assertIn(ACT_RUNBOOK_SECRET_LINE, err.getvalue())
        self.assertNotIn("REDACTED", err.getvalue())
        self.assertFalse(g["complete_cancellable"].called)
        self.assertFalse(g["complete"].called)

    def test_hidden_value_steps_marked_shown_and_never_sent_to_model(self):
        g = self.load()
        secret = "S3cretValue1"
        text = "\n".join([
            "1. Check disk space",
            "2. Run mysql -u app -p{0} db < fix.sql".format(secret),
            "3. Set password = {0} in app config".format(secret),
        ])
        parse_obj = {
            "steps": [
                {"kind": "CHECK", "title": "Check disk space", "lines": [1]},
                {"kind": "CHANGE", "title": "Apply SQL fix", "lines": [2]},
                {"kind": "CHANGE", "title": "Update app config password", "lines": [3]},
            ],
            "left_out": [],
            "doubts": [],
        }
        step1_script = [
            {"action": "plan", "requires_host": True,
             "goals": [{"id": "g1", "description": "check disk"}],
             "steps": [{"id": "s1", "description": "df", "verification": "out", "goal_ids": ["g1"]}]},
            {"action": "run", "step_id": "s1", "command": "df -h", "risk": "safe"},
            {"action": "finish", "outcome": "done", "result": "plenty of space", "message": "ok"},
        ]
        step2_script = [
            {"action": "finish", "outcome": "failed", "result": "needs manual password", "message": "stop"},
        ]
        _, model_calls = self._run_flow_script(
            g, parse_obj, ["y", "q"], step_scripts=[step1_script, step2_script])
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = g["run_runbook_flow"](text, "secret-rb.txt")
        self.assertEqual(4, rc)
        shown = _strip_ansi(out.getvalue())
        self.assertIn("Apply SQL fix (hidden value)", shown)
        self.assertIn("Update app config password (hidden value)", shown)
        self.assertNotIn("Check disk space (hidden value)", shown)
        self.assertIn("Please look at these first", shown)
        self.assertIn(
            "Step 2 has a password or key that ACT hides from the model. "
            "ACT cannot type it for you: make it a YOU step ([e]) or do it by hand.",
            " ".join(shown.split()),
        )
        self.assertIn(
            "Step 3 has a password or key that ACT hides from the model. "
            "ACT cannot type it for you: make it a YOU step ([e]) or do it by hand.",
            " ".join(shown.split()),
        )
        # Yellow redaction notice stays.
        self.assertIn("redacted before upload", err.getvalue())
        # Model never receives the real value at parse or at step execution.
        self.assertGreaterEqual(len(model_calls), 2)
        for call_msgs in model_calls:
            self.assertNotIn(secret, json.dumps(call_msgs))
        # Saved state marks steps 2 and 3 and never holds the real value.
        state_path = self.state / "runbooks" / "state.json"
        raw_state = state_path.read_text(encoding="utf-8")
        self.assertNotIn(secret, raw_state)
        saved = json.loads(raw_state)
        self.assertFalse(saved["steps"][0]["hidden_value"])
        self.assertTrue(saved["steps"][1]["hidden_value"])
        self.assertTrue(saved["steps"][2]["hidden_value"])

    def test_old_state_without_hidden_value_loads_as_false(self):
        g = self.load()
        parsed_obj = {
            "steps": [{"kind": "CHECK", "title": "Check uptime", "lines": [1]}],
            "left_out": [],
            "doubts": [],
        }
        parsed, err = g["validate_runbook_parse"](parsed_obj, ["1. Check uptime"])
        self.assertEqual("", err)
        state = g["new_runbook_state"]("old.txt", "1. Check uptime", parsed, cwd=str(self.home))
        del state["steps"][0]["hidden_value"]
        saved_path, serr = g["save_runbook_state"](state)
        self.assertEqual("", serr)
        self.assertNotIn("hidden_value", Path(saved_path).read_text(encoding="utf-8"))
        loaded, lerr = g["load_runbook_state"]()
        self.assertEqual("", lerr)
        self.assertIs(loaded["steps"][0]["hidden_value"], False)

    def test_redacted_command_blocked_in_runbook_and_retry_normal_runs(self):
        for auto in (False, True):
            with self.subTest(auto=auto):
                g = self.load()
                g["AUTO"] = auto
                state = g["new_runbook_state"](
                    "rb.txt",
                    "1. Run fix\n2. Check uptime",
                    {
                        "steps": [
                            {"kind": "CHANGE", "title": "Run fix", "lines": [1],
                             "source_text": "password = hidden", "status": "NOT DONE",
                             "what_happened": "", "attempts": 0, "hidden_value": True},
                            {"kind": "CHECK", "title": "Check uptime", "lines": [2],
                             "source_text": "uptime", "status": "NOT DONE",
                             "what_happened": "", "attempts": 0, "hidden_value": False},
                        ],
                        "left_out": [],
                        "doubts": [],
                    },
                    cwd=str(self.home),
                )
                scripts = [
                    {"action": "plan", "requires_host": True,
                     "goals": [{"id": "g1", "description": "run fix"}],
                     "steps": [{"id": "s1", "description": "fix", "verification": "ok", "goal_ids": ["g1"]}]},
                    {"action": "run", "step_id": "s1",
                     "command": "app --password [REDACTED CREDENTIAL]", "risk": "mutating"},
                    # After [s] skip, step 2 runs a normal command cleanly.
                    {"action": "plan", "requires_host": True,
                     "goals": [{"id": "g2", "description": "check"}],
                     "steps": [{"id": "s2", "description": "uptime", "verification": "out", "goal_ids": ["g2"]}]},
                    {"action": "run", "step_id": "s2", "command": "uptime", "risk": "safe"},
                    {"action": "finish", "outcome": "done", "result": "up 1 day", "message": "ok"},
                ]
                reply_iter = iter(json.dumps(x) for x in scripts)
                g["complete_cancellable"] = lambda msgs, canceller=None, fn=None: next(reply_iter)
                g["run_command"] = mock.Mock(return_value=g["CommandResult"](0, stdout="up 1 day\n"))
                g["review_command"] = mock.Mock(side_effect=AssertionError("must not ask approval"))
                g["read_tty"] = mock.Mock(side_effect=["s"])
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    rc = g["execute_runbook"](state, max_steps=10)
                self.assertEqual(0, rc)
                shown = _strip_ansi(out.getvalue())
                self.assertIn(ACT_SECRET_LINE, " ".join(shown.split()))
                self.assertIn("FAILED", shown)
                self.assertIn("[r] try step 1 again", shown)
                self.assertIn("[s] skip it and go on", shown)
                self.assertFalse(g["review_command"].called)
                # Only the normal command in step 2 executed; never the redacted command.
                ran_cmds = [call[0][0] for call in g["run_command"].call_args_list]
                self.assertEqual(["uptime"], ran_cmds)

    def test_redacted_command_blocked_outside_runbook_and_next_turn_runs(self):
        for auto in (False, True):
            with self.subTest(auto=auto):
                g = self.load()
                g["AUTO"] = auto
                session = g["Session"]()
                bad_scripts = [
                    {"action": "plan", "requires_host": True,
                     "goals": [{"id": "g1", "description": "fix"}],
                     "steps": [{"id": "s1", "description": "run", "verification": "ok", "goal_ids": ["g1"]}]},
                    {"action": "run", "step_id": "s1",
                     "command": "curl -u admin:[REDACTED] https://corp.example.mil", "risk": "safe"},
                ]
                reply_iter = iter(json.dumps(x) for x in bad_scripts)
                g["complete_cancellable"] = lambda msgs, canceller=None, fn=None: next(reply_iter)
                g["run_command"] = mock.Mock(return_value=g["CommandResult"](0, stdout="ok\n"))
                g["review_command"] = mock.Mock(side_effect=AssertionError("must not ask approval"))
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    rc = g["run_turn"](session, "check endpoint password=placeholder", max_steps=6)
                self.assertEqual(4, rc)
                shown = _strip_ansi(out.getvalue())
                self.assertIn(ACT_SECRET_LINE, shown)
                self.assertFalse(g["run_command"].called)
                self.assertFalse(g["review_command"].called)

                # A normal command right after still runs.
                ok_scripts = [
                    {"action": "plan", "requires_host": True,
                     "goals": [{"id": "g2", "description": "check"}],
                     "steps": [{"id": "s2", "description": "uptime", "verification": "out", "goal_ids": ["g2"]}]},
                    {"action": "run", "step_id": "s2", "command": "uptime", "risk": "safe"},
                    {"action": "finish", "outcome": "done", "result": "up", "message": "up"},
                ]
                ok_iter = iter(json.dumps(x) for x in ok_scripts)
                g["complete_cancellable"] = lambda msgs, canceller=None, fn=None: next(ok_iter)
                with contextlib.redirect_stdout(io.StringIO()):
                    rc2 = g["run_turn"](session, "check uptime", max_steps=6)
                self.assertEqual(0, rc2)
                self.assertEqual(["uptime"], [call[0][0] for call in g["run_command"].call_args_list])


if __name__ == "__main__":
    unittest.main()
