"""Workers may follow auto mode when the operator says so; every prompt says why it asks."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from unittest import TestCase, main, mock

from test_0628 import delegate, load_act, plan


class DelegateAutoTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)
        self.act = load_act(self.tmp_path)
        self.out = io.StringIO()
        captured = contextlib.redirect_stdout(self.out)
        captured.__enter__()
        self.addCleanup(captured.__exit__, None, None, None)
        self.asked = []
        self.act.update(NONINTERACTIVE=False, AUTO=True, DELEGATE_AUTO=True, read_tty=self.answer)

    def answer(self, *_):
        self.asked.append(1)
        return "n"

    def worker(self, first, mode="normal", ask_first=False, runbook=None, task="Inspect the journal"):
        replies = iter([plan(first=first), dict(action="ask", message="next?"), dict(action="ask", message="next?")])
        group = self.act["DelegateGroup"]()
        group.ask_first = ask_first
        if runbook:
            group.runbook_step = runbook
        step = self.act["normalize_step"](delegate(task, mode=mode))
        with mock.patch.dict(self.act, {"complete": lambda *a: json.dumps(next(replies))}):
            return self.act["delegate_tasks"](step, group, str(self.tmp_path), 5, 4, time.monotonic() + 30)[0]

    def touch(self):
        return dict(action="run", command="touch " + str(self.tmp_path / "sample"))

    def made(self):
        return (self.tmp_path / "sample").exists()

    def test_delegate_auto_requires_an_explicit_yes(self):
        for value in ("1", "True", "YES", "oN", "", "off", "ask", "of", "disabled", "2"):
            with self.subTest(value=value), mock.patch.dict(os.environ, {"ACT_DELEGATE_AUTO": value}):
                self.assertEqual(value in ("1", "True", "YES", "oN"), load_act(self.tmp_path)["DELEGATE_AUTO"])

    def test_inherited_ask_first_overrides_a_matching_allow(self):
        change = self.touch()
        patterns, errors = self.act["compile_preapproved"]([change["command"]])
        self.assertFalse(errors)
        self.act["PREAPPROVED"] = patterns
        self.assertTrue(self.act["preapproved_pattern"](change["command"], "mutating"))
        self.worker(change, ask_first=True)
        self.assertEqual([1], self.asked)
        self.assertFalse(self.made())
        self.assertIn("asks because the task says to ask first", self.out.getvalue())

        # With auto off the root can delegate directly. Its instruction still overrides --allow.
        replies = iter([plan(first=delegate(mode="normal", max_steps=1)), plan(first=change),
                        dict(action="finish", message="No change")])
        self.asked.clear()
        with mock.patch.dict(self.act, {"AUTO": False, "complete": lambda *a: json.dumps(next(replies))}):
            self.act["run_turn"](self.act["Session"](), "Inspect the journal, ask me first.", max_steps=1)
        self.assertEqual([1], self.asked)
        self.assertFalse(self.made())

    def test_read_worker_refuses_a_change_after_binding(self):
        template = "sysctl REPLACE_ME"
        context = dict(kind="CHECK", step_state=dict(source_text=template, lines=[1]),
                       values={"value at line 1": "vm.swappiness=10"})
        run = mock.Mock(side_effect=AssertionError("bound mutation reached the executor"))
        with mock.patch.dict(self.act, {"run_command": run}):
            worker = self.worker(dict(action="run", command=template), mode="read", runbook=context)
        run.assert_not_called()
        self.assertEqual("refused", worker.status)
        self.assertEqual("needs: " + template, worker.summary)
        self.assertEqual([], self.asked)

    def test_declared_danger_always_asks_for_worker_file_changes(self):
        path = "/etc/nginx/conf.d/site.conf"
        apply_edit = mock.Mock(side_effect=AssertionError("unapproved file change"))
        with mock.patch.dict(self.act, {"apply_file_edit": apply_edit, "resolve_edit_path": lambda *_: (path, ""),
                                        "_read_regular_nofollow": lambda *_: (b"old", None)}):
            for action in (dict(action="write", path=path, content="new"),
                           dict(action="edit", path=path, find="old", replace="new")):
                self.assertFalse(self.act["edit_needs_approval"]("danger", action["action"], path)[0])
                for switch in (True, False):
                    with self.subTest(action=action["action"], switch=switch):
                        self.act["DELEGATE_AUTO"] = switch
                        self.asked.clear()
                        self.worker(action)
                        self.assertEqual([1], self.asked)
            apply_edit.assert_not_called()

    def test_worker_task_cannot_set_the_shared_ask_first_flag(self):
        worker = self.worker(self.touch(), task="Ask me first before changing the sample.")
        self.assertTrue(self.asked)
        self.assertFalse(worker.group.ask_first)

    def test_each_approval_explains_the_applicable_rule(self):
        fix = "asks because a runbook fix needs a yes for every change"
        protected = "asks because dangerous and protected changes always ask"
        off = "asks because auto mode is off"
        for first in (delegate(), self.touch()):
            with self.subTest(fix=first["action"]):
                start = self.out.tell()
                context = dict(mode="fix", kind="CHECK", title="Inspect", source_text="Inspect",
                               pending_verification=[], policy_denied=[], obs_log=[])
                with mock.patch.dict(self.act, {"complete": lambda *a: json.dumps(plan(first=first))}):
                    self.act["run_turn"](self.act["Session"](), "Inspect the check", max_steps=2, runbook_step=context)
                self.assertIn(fix, self.out.getvalue()[start:])
                self.assertNotIn("CHECK step attempted", self.out.getvalue()[start:])

        self.act["AUTO"] = False
        with self.subTest(source="YOU"):
            start = self.out.tell()
            with mock.patch.dict(self.act, {"_rb_child_terminal": lambda: True, "_operator_line": lambda _: "r"}):
                self.act["_rb_keyboard_step"](dict(values={}, cwd=str(self.tmp_path)),
                                              dict(source_text="$ touch sample"), None, 5)
            self.assertIn(off, self.out.getvalue()[start:])

        with self.subTest(source="protected write"):
            start = self.out.tell()
            self.worker(dict(action="write", path=str(self.tmp_path / ".bashrc"), content="x"))
            self.assertIn(protected, self.out.getvalue()[start:])

        with self.subTest(source="!cmd and edits"):
            start = self.out.tell()
            tasks = iter(["!touch sample", ":exit"])
            answers = iter(["e", "passwd demo", "e", "touch other", "n"])
            with mock.patch.dict(self.act, {"read_task": lambda *_: next(tasks), "read_tty": lambda *_: next(answers),
                                            "run_command": mock.Mock(side_effect=AssertionError)}), \
                    mock.patch.object(sys, "argv", ["act"]), contextlib.redirect_stderr(io.StringIO()):
                self.act["main"]()
            prompts = self.out.getvalue()[start:].split("proposed command")[1:]
            self.assertEqual(3, len(prompts))
            for prompt, expected in zip(prompts, (off, protected, off)):
                self.assertIn(expected, prompt)
                self.assertNotIn(protected if expected == off else off, prompt)

    def test_the_switch_lets_an_ordinary_change_run(self):
        self.worker(self.touch())
        self.assertEqual([], self.asked)
        self.assertTrue(self.made())

    def test_a_file_written_by_a_worker_follows_the_switch(self):
        path = str(self.tmp_path / "sample")
        self.act["DELEGATE_AUTO"] = False
        self.worker(dict(action="write", path=path, content="one\n"))
        self.assertTrue(self.asked)
        self.assertFalse(self.made())
        self.asked.clear()
        self.act["DELEGATE_AUTO"] = True
        self.worker(dict(action="write", path=path, content="one\n"))
        self.assertEqual([], self.asked)
        self.assertTrue(self.made())

    def test_without_the_switch_or_without_auto_a_worker_asks(self):
        for auto, switch, why in ((True, False, "workers ask for every change"), (False, True, "auto mode is off"),
                                  (False, False, "auto mode is off")):
            self.act.update(AUTO=auto, DELEGATE_AUTO=switch)
            self.asked.clear()
            self.worker(self.touch())
            self.assertTrue(self.asked, (auto, switch))
            self.assertFalse(self.made())
            self.assertIn("asks because " + why, self.out.getvalue())

    def test_dangerous_and_protected_changes_still_ask(self):
        gone = str(self.tmp_path / "gone")
        for first in (dict(action="run", command="rm -rf " + gone),
                      dict(action="run", command="chown -R nobody " + gone),
                      dict(action="write", path="/etc/ssh/sshd_config.d/99-sample.conf", content="x\n")):
            self.asked.clear()
            self.worker(first)
            self.assertTrue(self.asked, first)
        self.assertIn("asks because dangerous and protected changes always ask", self.out.getvalue())

    def test_ask_first_and_a_runbook_fix_win_over_the_switch(self):
        self.worker(self.touch(), ask_first=True)
        self.assertTrue(self.asked)
        self.assertFalse(self.made())
        self.assertIn("the task says to ask first", self.out.getvalue())
        self.asked.clear()
        self.worker(self.touch(), runbook={"mode": "fix"})
        self.assertTrue(self.asked)
        self.assertFalse(self.made())
        self.assertIn("a runbook fix needs a yes for every change", self.out.getvalue())

    def test_the_parents_ask_first_reaches_its_worker(self):
        seen = []

        def stop(action, group, *_):
            seen.append(group.ask_first)
            raise KeyboardInterrupt
        for task, expected in (("Restart httpd, but ask me for approval before you change anything.", True),
                               ("Look at the httpd journal.", False)):
            seen.clear()
            with mock.patch.dict(self.act, {
                    "complete": lambda *a: json.dumps(plan(first=delegate(mode="read"))), "delegate_tasks": stop}):
                session = self.act["Session"]()
                session.cwd = str(self.tmp_path)
                try:
                    self.act["run_turn"](session, task, max_steps=3)
                except KeyboardInterrupt:
                    pass
            if seen:                              # a guarded step may refuse the hand-off itself
                self.assertEqual([expected], seen)
            else:
                self.assertTrue(expected)

    def test_a_read_worker_never_changes_anything(self):
        worker = self.worker(self.touch(), mode="read")
        self.assertEqual("refused", worker.status)
        self.assertEqual([], self.asked)
        self.assertFalse(self.made())

    def test_non_interactive_keeps_danger_denied(self):
        self.act["NONINTERACTIVE"] = True
        worker = self.worker(dict(action="run", command="rm -rf " + str(self.tmp_path / "gone")))
        self.assertEqual("refused", worker.status)

    def test_states(self):
        state = self.act["delegate_state"]
        self.assertEqual("on, workers follow auto mode", state())
        self.act["AUTO"] = False
        self.assertIn("they still ask (:auto on)", state())
        self.act["DELEGATE_AUTO"] = False
        self.assertEqual("on, workers ask for every change", state())
        self.act["DELEGATE"] = False
        self.assertEqual("off", state())

    def test_the_commands(self):
        replies = iter([":delegate off", ":delegate auto", ":delegate maybe", ":delegate ask", ":exit"])
        self.act.update(DELEGATE_AUTO=False, read_task=lambda *_: next(replies))
        with mock.patch.object(sys, "argv", ["act"]), contextlib.redirect_stderr(io.StringIO()):
            self.act["main"]()
        seen = self.out.getvalue()
        self.assertIn("delegate: on, workers follow auto mode", seen)
        self.assertIn("usage: :delegate on|off|auto|ask", seen)
        self.assertIn("delegate: on, workers ask for every change", seen)
        self.assertFalse(self.act["DELEGATE_AUTO"])


if __name__ == "__main__":
    main()
