"""Runbook model calls, with a fake clock and an in-memory provider."""
import contextlib
import io
import json
import os
import sys
import unittest
from unittest import mock

from test_0700 import ActTest


TEXT = "Check the service."
BOOK = json.dumps({"steps": [{"kind": "CHECK", "title": "Check", "lines": [1]}]})
CUT = BOOK[:-2]  # One whole step, but the array and the outer object are incomplete.
WORKER = "gemini-2.5-flash"
PLANNER = "gemini-2.5-pro"
TIME = ("ACT-RUNBOOK-TIME: the model did not finish reading the runbook in 1800s "
        "- set ACT_RUNBOOK_TIMEOUT higher or split the runbook.")
ROOM = ("ACT-RUNBOOK-ROOM: the model ran out of answer room reading the runbook "
        "- split the runbook into smaller files.")


class RunbookReadTests(ActTest):
    def load(self):
        os.environ.update(GENAI_MODEL=WORKER, ACT_PLAN_MODEL=PLANNER, ACT_STREAM="0")
        g = super().load()
        g.update(api_urlopen=self.request, TOOLS_MODE=False, run_command=mock.Mock(
            side_effect=AssertionError("unexpected command")))
        return g

    def setUp(self):
        super().setUp()
        self.now = 0
        self.requests = []
        self.answers = []
        for name, effect in (("monotonic", lambda: self.now), ("sleep", self.advance)):
            patch = mock.patch.object(self.g["time"], name, side_effect=effect)
            patch.start()
            self.addCleanup(patch.stop)

    def advance(self, seconds):
        self.now += seconds

    def request(self, req, timeout):
        data = json.loads(req.data.decode("utf-8"))
        self.requests.append((data["model"], data["max_tokens"], timeout))
        seconds, text = self.answers.pop(0)
        self.advance(min(seconds, timeout))
        if seconds > timeout:
            raise TimeoutError("deadline")
        if isinstance(text, BaseException):
            raise text
        finish = "length" if text in ("", CUT) else "stop"
        choice = {"message": {"content": text}, "finish_reason": finish}
        return io.BytesIO(json.dumps({"choices": [choice]}).encode("utf-8"))

    def check_next_turn(self, limit=65536):
        self.answers = [(0, '{"action":"finish","summary":"ok"}')]
        self.g["complete"]([{"role": "user", "content": "Hello"}])
        self.assertEqual((WORKER, limit, 300), self.requests[-1])
        self.assertEqual({}, self.g["_MAX_TOKENS_BOOST"])

    def test_cut_off_after_88_seconds(self):
        self.assertEqual(300, self.g["LLM_TIMEOUT"])
        self.answers = [(88, ""), (5, BOOK)]
        parsed, err = self.g["parse_runbook"](TEXT)
        self.assertEqual("", err)
        self.assertEqual("Check", parsed["steps"][0]["title"])
        self.assertEqual([(PLANNER, 65536, 1800), (PLANNER, 65536, 1712)], self.requests)
        self.check_next_turn()

    def test_auto_and_fixed(self):
        for setting, first, normal in (("auto", 65536, 65536), ("20000", 20000, 20000)):
            with self.subTest(setting=setting):
                os.environ["ACT_MAX_TOKENS"] = setting
                self.g = self.load()
                self.answers = [(1, BOOK)]
                self.assertEqual("", self.g["parse_runbook"](TEXT)[1])
                self.assertEqual((PLANNER, first, 1800), self.requests[-1])
                self.check_next_turn(normal)

    def test_no_separate_planner(self):
        for planner in ("", WORKER):
            self.g["PLAN_MODEL"] = planner
            self.answers = [(1, BOOK)]
            self.assertEqual("", self.g["parse_runbook"](TEXT)[1])
            self.assertEqual((WORKER, 65536, 1800), self.requests[-1])
            self.check_next_turn()

    def test_retry_raises_smaller_limit_only_for_read(self):
        self.g["PLAN_MODEL"] = "small-model"
        self.g["_PROVIDER_STATE"]["genai"]["features"] = {"small-model": {"max_tokens": 4096}}
        self.answers = [(1, CUT), (1, BOOK)]
        self.assertEqual("", self.g["parse_runbook"](TEXT)[1])
        self.assertEqual([("small-model", 16384, 1800), ("small-model", 65536, 1799)],
                         self.requests)
        self.check_next_turn()

    def test_exception_restores_limits_and_model(self):
        self.answers = [(1, RuntimeError("offline"))]
        with self.assertRaisesRegex(RuntimeError, "offline"):
            self.g["parse_runbook"](TEXT)
        self.assertEqual([(PLANNER, 65536, 1800)], self.requests)
        self.check_next_turn()

    def test_escape_restores_limits_and_model(self):
        cancel = self.g["TaskCanceller"]()
        cancel.enabled = True

        def escape(req, timeout):
            response = self.request(req, timeout)
            cancel.cancelled.set()
            return response

        self.answers = [(1, BOOK)]
        self.g["api_urlopen"] = escape
        try:
            self.assertEqual((None, "cancelled"), self.g["parse_runbook"](TEXT, cancel))
        finally:
            self.g["api_urlopen"] = self.request
        self.assertEqual([(PLANNER, 65536, 1800)], self.requests)
        self.check_next_turn()

    def test_new_budget_per_parse_and_one_spinner(self):
        self.g["LLM_TIMEOUT"] = 1900
        self.answers = [(1880, "invalid"), (1880, BOOK)]
        spinner = mock.MagicMock()
        self.g["Spinner"] = spinner
        self.assertEqual("", self.g["parse_runbook"](TEXT)[1])
        self.assertEqual([(PLANNER, 65536, 1900)] * 2, self.requests)
        spinner.assert_called_once_with("reading runbook (can take a few minutes, ESC cancels)")

    def test_setting(self):
        self.assertEqual(1800, self.g["RUNBOOK_TIMEOUT"])
        for value in ("30", "3600"):
            os.environ["ACT_RUNBOOK_TIMEOUT"] = value
            g = self.load()
            self.assertEqual([], g["_CONFIG_ERRORS"])
            self.answers = [(0, BOOK)]
            self.assertEqual("", g["parse_runbook"](TEXT)[1])
            self.assertEqual(max(int(value), 300), self.requests[-1][2])
        for value in ("29", "3601", "abc"):
            os.environ["ACT_RUNBOOK_TIMEOUT"] = value
            reason = "an integer" if value == "abc" else "between 30 and 3600"
            err = io.StringIO()
            with mock.patch.object(sys, "argv", ["act", "--version"]), contextlib.redirect_stderr(err):
                self.assertEqual(2, self.load()["main"]())
            self.assertIn("act: configuration error: ACT_RUNBOOK_TIMEOUT must be " + reason,
                          err.getvalue())

    def test_command_timeout_setting(self):
        self.assertEqual(1800, self.g["RUNBOOK_CMD_TIMEOUT"])
        for value in ("30", "86400", "29", "86401", "abc"):
            os.environ["ACT_RUNBOOK_CMD_TIMEOUT"] = value
            g = self.load()
            if value in ("30", "86400"):
                self.assertEqual(int(value), g["RUNBOOK_CMD_TIMEOUT"])
                self.assertEqual([], g["_CONFIG_ERRORS"])
            else:
                self.assertIn("ACT_RUNBOOK_CMD_TIMEOUT", g["_CONFIG_ERRORS"][0])

    def test_command_timeouts_in_cli_paste_file_resume_and_outside(self):
        path = self.home / "book.md"
        path.write_text(TEXT)
        for setting, flags, expected, normal in (
                (1800, [], 1800, 120), (900, [], 900, 120),
                (900, ["--timeout", "120"], 120, 120), (900, ["--timeout", "7"], 7, 7)):
            with self.subTest(setting=setting, flags=flags):
                os.environ["ACT_RUNBOOK_CMD_TIMEOUT"] = str(setting)
                for cli in (True, False):
                    g = self.load()
                    args = ["act"] + flags + (["--runbook", str(path)] if cli else [])
                    g.update(run_runbook_flow=mock.Mock(return_value=0), execute_runbook=mock.Mock(),
                             run_turn=mock.Mock(), load_runbook_state=lambda: ({}, ""),
                             _read_paste_block=lambda: TEXT, read_task=mock.Mock(side_effect=[
                                 ":runbook", ":runbook " + str(path), ":runbook resume", "check", ":exit"]))
                    with mock.patch.object(sys, "argv", args), mock.patch.object(sys.stdin, "isatty", return_value=True):
                        self.assertEqual(0, g["main"]())
                    calls = g["run_runbook_flow"].call_args_list
                    self.assertEqual([expected] * (1 if cli else 2), [c[1]["timeout"] for c in calls])
                    if not cli:
                        self.assertEqual(expected, g["execute_runbook"].call_args[1]["timeout"])
                        self.assertEqual(normal, g["run_turn"].call_args[1]["timeout"])

    def check_failure(self, expected, answers, flags=None, text=TEXT):
        g = self.load()
        self.answers = answers
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), \
                mock.patch.object(sys.stdin, "isatty", return_value=False):
            if flags is None:
                rc = g["run_runbook_flow"](text, "book.md")
            else:
                path = self.home / "book.md"
                path.write_text(text, encoding="utf-8")
                with mock.patch.object(sys, "argv", ["act", "--runbook", str(path)] + flags):
                    rc = g["main"]()
        self.assertEqual(3, rc)
        self.assertEqual(expected + "\n", err.getvalue())
        if flags and "--json" in flags:
            event = json.loads(out.getvalue())
            self.assertEqual(("error", expected), (event["event"], event["message"]))
        else:
            self.assertEqual("", out.getvalue())
        self.assertEqual(WORKER, g["MODEL"])
        self.assertEqual({}, g["_MAX_TOKENS_BOOST"])

    def test_time_and_room(self):
        for flags in (None, [], ["--non-interactive"], ["--non-interactive", "--json"]):
            with self.subTest(flags=flags):
                self.check_failure(TIME, [(88, ""), (1713, BOOK)], flags)
                self.check_failure(ROOM, [(1, ""), (1, CUT)], flags)

    def test_redacted_read_failure_is_one_line(self):
        self.check_failure(ROOM, [(1, CUT), (1, CUT)], ["--non-interactive"],
                           text="Check API_KEY=SUPER_SECRET_TOKEN_XYZ123")

    def test_existing_boost_survives_read(self):
        boost = {(self.g["PROVIDER"], PLANNER): 32000}
        self.g["_MAX_TOKENS_BOOST"].update(boost)
        self.answers = [(1, ""), (1, BOOK)]
        self.assertEqual("", self.g["parse_runbook"](TEXT)[1])
        self.assertEqual([(PLANNER, 65536, 1800), (PLANNER, 65536, 1799)], self.requests)
        self.assertEqual(boost, self.g["_MAX_TOKENS_BOOST"])

    def test_longer_cli_timeout_and_no_retry_noise(self):
        self.check_failure(TIME.replace("1800s", "1900s"), [(1, TimeoutError()), (1900, BOOK)],
                           ["--llm-timeout", "1900", "--non-interactive"])


if __name__ == "__main__":
    unittest.main()
