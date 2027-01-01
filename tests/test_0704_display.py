"""Runbook display regressions. Model replies and command results are scripted."""
import contextlib
import io
import os
import unittest
from unittest import mock

import test_0704 as base


class DisplayTests(base.Act0704Base):
    def setUp(self):
        super().setUp()
        self.g = self.load()
        self.g["_USE_COLOR"] = False
        self.state = self.book()

    def book(self, kind="CHECK"):
        step = dict(kind=kind, title="Check demo", lines=[1], source_text="Check demo",
                    status="NOT DONE", attempts=0, what_happened="")
        return self.g["new_runbook_state"]("demo.txt", step["title"], dict(steps=[step]))

    def execute(self, state, actions, answers, outputs):
        self._run_step_script(self.g, [actions], answers, run_outputs=outputs)
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(4, self.g["execute_runbook"](state))
        return base._strip_ansi(out.getvalue())

    def test_g_remove_observation_groups_and_lead_ins(self):
        result = self.g["_rb_result"]
        self.assertEqual("Done.", result("Done (evidence obs-001) (obs-002, obs-003) ."))
        self.assertEqual("Full (100% use); no space.", result("Full (100% use) per obs-001; no space."))
        self.assertEqual("Sizes are (du -xh).", result("Sizes are from obs-001 (du -xh)."))
        self.assertEqual("Done, verified.", result("Done [see obs-001], verified by obs-002."))
        for word in "evidence see per from in via by of".split():
            self.assertEqual("Verified.", result("Verified " + word + " obs-001."))
        self.assertIn("must not mention observation ids", self.g["_build_runbook_step_task"](self.state, 0))

    def test_h_wrap_only_at_spaces_then_hard_split_oversize_tokens(self):
        wrap = self.g["_rb_wrap_text"]
        path = "/root/.local/state/act/backups/2026-1/backup-x.bin"
        self.assertEqual(["Saved backup", path], wrap("Saved backup " + path, len(path)))
        self.assertEqual(["Saved", path[:20], path[20:40], path[40:]], wrap("Saved " + path, 20))

    def test_i_short_headline_keeps_reason_and_table_detail(self):
        reason = "Demo failed. " + "More detail " * 12 + "here."
        out = self.execute(self.state, [base.GateTests.plan("check"), base.GateTests.run_action("hostname"),
                           base.GateTests.finish(reason, "failed")], ["q"], ["demo"])
        self.assertIn("   FAILED  Demo failed.\n   Reason  Demo failed.", out)
        self.assertIn("FAILED " + reason, " ".join(out.split()))
        loaded, err = self.g["load_runbook_state"]()
        self.assertFalse(err)
        self.assertEqual(reason, loaded["steps"][0]["what_happened"])
        long_reason = "database " * 14 + "failed."
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.g["_print_runbook_failure"](1, 1, long_reason, [], {}, width=200, reason=long_reason)
        self.assertEqual("   FAILED  " + ("database " * 12).strip() + "…", out.getvalue().splitlines()[0])
        out = io.StringIO()                                 # one short sentence is not printed twice
        with contextlib.redirect_stdout(out):
            self.g["_print_runbook_failure"](1, 1, "x", [], {}, width=100, reason="The reload failed.")
        self.assertEqual(1, out.getvalue().count("The reload failed."))
        self.assertNotIn("Reason", out.getvalue())

    def test_j_keep_complete_sentences_before_cutting(self):
        result = self.g["_rb_result"]
        self.assertEqual("Used 2.5 GB. OK!", result("Used 2.5 GB. OK! More detail here.", 22))
        self.assertEqual("OK?", result("OK? More here.", 3))
        self.assertEqual("Only part…", result("Only part fits here. Next.", 11))
        task = self.g["_build_runbook_step_task"](self.state, 0)
        self.assertIn('one short sentence (about 120 characters)', task)
        self.assertIn("what was found or changed", task)

    def test_k_fix_report_continuations_align_under_text(self):
        os.environ["COLUMNS"] = "40"
        report = "The service configuration has a new certificate after restart."
        check = [base.GateTests.plan("check"), base.GateTests.run_action("hostname")]
        fix = [base.GateTests.plan("restart demo"),
               base.GateTests.run_action("systemctl restart demo", risk="mutating"),
               base.GateTests.run_action("systemctl is-active demo", expect_contains="active")]
        for outcome in ("done", "failed"):
            actions = check + [base.GateTests.finish("offline", "failed")] + fix + [
                base.GateTests.finish(report, outcome)]
            out = self.execute(self.book(), actions, ["f", "q"], ["demo", "", "active"])
            prefix = "   Fix " + outcome + ": "
            lines = out[out.index(prefix):].splitlines()
            body = []
            for line in lines:
                self.assertTrue(line.startswith(" " * len(prefix) if body else prefix))
                self.assertLessEqual(len(line), 40)
                body.append(line[len(prefix):])
                if line.endswith("restart."):
                    break
            self.assertEqual(report, " ".join(body))

    def test_l_failed_operator_change_has_its_own_section(self):
        cmd = "systemctl restart demo"
        actions = [base.GateTests.plan("restart demo"), base.GateTests.run_action(cmd, risk="mutating"),
                   base.GateTests.finish("Restart failed.", "failed")]
        for auto in (False, True):
            self.g["AUTO"] = auto
            state = self.book("CHANGE")
            out = self.execute(state, actions, ["q"], [(2, "offline")])
            block = out.split("I stopped here.")[-1].split("[r]")[0]
            self.assertEqual(not auto, "Ran and failed:\n     - " + cmd in block)
            self.assertEqual(auto, "Nothing else was changed." in block)
            self.assertEqual([], state["changes"])
            self.assertEqual("FAILED", state["steps"][0]["status"])

    def test_l_all_stop_entries_are_bounded_on_word_boundaries(self):
        entry = "word " * 32 + "extra"
        state = dict(changes=[entry], approved_commands=[entry], failed_commands=[entry])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.g["_print_runbook_failure"](1, 1, "failed", [], state, width=200)
        entries = [line[7:] for line in out.getvalue().splitlines() if line.startswith("     - ")]
        self.assertEqual([("word " * 32).strip() + "…"] * 3, entries)

    def test_l_approved_background_change_reported_when_it_exits_nonzero(self):
        job = dict(id=1, pid=42, cmd="systemctl restart demo", step_id="s")
        status = dict(cancelled=False, state="exited", exit_code=2, timed_out=False, duration=1, output="")
        self.g.update(launch_background=mock.Mock(return_value=(job, "")), _find_job=lambda _: job,
                      wait_for_job=mock.Mock(return_value=(status, "")))
        actions = [base.GateTests.plan("restart demo"),
                   base.GateTests.run_action(job["cmd"], risk="mutating", background=True),
                   dict(action="wait_job", job_id=1, step_id="s"),
                   base.GateTests.finish("Restart failed.", "failed")]
        out = self.execute(self.book("CHANGE"), actions, ["q"], [])
        self.assertIn("Ran and failed:\n     - " + job["cmd"], out)

    def test_V_confirm_shows_last_three_checks_and_redacts_before_cutting(self):
        state = self.book("CHANGE")
        secret = "z" * 64
        summary = "already active " + "word " * 29 + "DEMO_TOKEN=" + secret + " end " * 15
        command = "ls " + "part " * 22 + "DEMO_TOKEN=" + secret + " more " * 15
        reads = [base.GateTests.run_action(c) for c in ("pwd", command, "uname -r")]
        actions = [base.GateTests.plan("Start demo")] + reads + [
            base.GateTests.run_action("hostname", expect_contains="node01"),
            base.GateTests.finish("No changes needed: " + summary)]
        self._run_step_script(self.g, [actions], ["?", "y"], run_outputs=["/", "", "release", "node01"])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            self.assertEqual(0, self.g["execute_runbook"](state))
        shown = " ".join(base._strip_ansi(out.getvalue()).split())
        block = shown.split("Nothing was changed: ")[-1]
        self.assertIn("Checked with:", block)
        safe = lambda s, n: self.g["_rb_cut"](self.g["_rb_safe_note"](s), n)
        self.assertTrue(block.startswith(safe(summary, 200) + " Checked with: - " + safe(command, 160)
                                         + " - uname -r - hostname Count this step as done? [y] yes [n] no, stop here"))
        self.assertIn("type y or n", block)
        self.assertNotIn(secret[:10], block)
        self.assertRegex(state["steps"][0]["what_happened"], r"\(you confirmed at \d\d:\d\d\)$")

    def test_X_failed_command_and_saved_history_hide_secrets(self):
        secret = "z" * 64
        cmd = "systemctl set-environment DEMO_TOKEN=" + secret
        state = self.book("CHANGE")
        actions = [base.GateTests.plan("restart demo"), base.GateTests.run_action(cmd, risk="mutating"),
                   base.GateTests.finish("Failed.", "failed")]
        out = self.execute(state, actions, ["q"], [(2, "failed")])
        block = out.split("I stopped here.")[-1]
        self.assertIn("Ran and failed:", block)
        self.assertNotIn(secret, block)
        self.assertEqual([self.g["_rb_safe_note"](cmd)], state["failed_commands"])
        for path in (self.home / "state" / "act" / "runbooks").iterdir():
            self.assertNotIn(secret, path.read_text())

    def test_X_all_stop_lists_sanitize_before_cutting(self):
        entry = "word " * 22 + "DEMO_TOKEN=" + "z" * 64
        state = dict(self.state, changes=[entry], approved_commands=[entry], failed_commands=[entry])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.g["_print_runbook_failure"](1, 1, "failed", [], state, width=200)
        self.assertEqual(3, out.getvalue().count(self.g["_rb_safe_note"](entry)))
        self.assertNotIn("zzzz", out.getvalue())

    def test_m_legend_follows_auto(self):
        for auto, middle in ((False, "CHANGE asks for your yes."),
                             (True, "CHANGE runs by itself in auto mode, risky commands still ask.")):
            self.g["AUTO"] = auto
            overview = self.g["render_runbook_overview"](self.state, width=60)
            self.assertIn("CHECK only looks. " + middle + " YOU is done by hand.", " ".join(overview.split()))

    def test_n_troubleshooting_rules_only_in_fix_mode(self):
        task = self.g["_build_runbook_step_task"]
        fix = task(self.state, 0, fix_info={"summary": "offline"})
        for rule in ("Find the cause first with read-only commands", "do not repeat the failed command unchanged",
                     "unless something was fixed first", 'no safe fix, finish with outcome "failed"',
                     "what the operator has to do"):
            self.assertIn(rule, fix)
            self.assertNotIn(rule, task(self.state, 0))


if __name__ == "__main__":
    unittest.main()
