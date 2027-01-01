"""Offline ACT 0.7.8 flows. All model replies, approvals, commands and terminal children are scripted."""
import contextlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import tempfile
import unittest
from unittest import mock

ACT = str(Path(__file__).resolve().parents[1] / "act")
NAMES = ["Before you start", "Users and permissions", "STIG settings", "Storage and folders",
         "Namespaces", "Install the app", "App settings", "Start and check", "Roll back"]


def fixture(names=NAMES):
    lines = ["# The app"]
    steps = []
    left = [1]
    for i, name in enumerate(names):
        lines.append("## " + name)
        left.append(len(lines))
        if i == 1:
            lines.append("### Account checks")
            left.append(len(lines))
        for kind, text in [("CHECK", "id REPLACE_ME_APP_USER"), ("CHANGE", "Install the app"),
                           ("YOU", "Confirm the app")]:
            lines.append(text)
            steps.append(dict(kind=kind, lines=[len(lines)], title="Check the app" if kind == "CHECK" else text))
    return "\n".join(lines), dict(steps=steps, left_out=left)


class Blocks(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        env = mock.patch.dict(os.environ, dict(HOME=tmp.name, XDG_STATE_HOME=tmp.name,
                              ACT_CONFIG=str(self.home / "config"), GENAI_KEY="placeholder-key-9999",
                              ACT_MODEL_DISCOVERY="0", ACT_AUDIT_LOG="off", PATH=os.environ["PATH"]), clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.out = io.StringIO()
        out = contextlib.redirect_stdout(self.out)
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)
        self.g = g = runpy.run_path(ACT, run_name="blocks_test")["main"].__globals__
        self.answers, self.prompts, self.events, self.requests, self.replies = [], [], [], [], []

        def read(prompt, eof=None, **kw):
            self.prompts.append(prompt)
            self.assertTrue(self.answers, prompt)
            return self.answers.pop(0)

        def reply(messages, *args, **kw):
            self.requests.append(json.dumps(messages))
            self.assertTrue(self.replies, self.shown())
            return json.dumps(self.replies.pop(0))

        self.child = mock.Mock(return_value=0)
        g.update(AUTO=False, NONINTERACTIVE=False, NDJSON_MODE=False, AUDIT_PATH="", _USE_COLOR=False,
                 PREFILL=False, AUTOHEAL=False, TOOLS_MODE=False, STREAM_SETTING="off",
                 read_tty=read, _operator_line=read, _rb_child_terminal=lambda: True,
                 complete_cancellable=reply, complete=mock.Mock(side_effect=AssertionError),
                 subprocess=mock.Mock(call=self.child), emit_event=lambda *a, **k: self.events.append([a, k]),
                 run_command=mock.Mock(return_value=g["CommandResult"](0, stdout="active\n")),
                 review_command=mock.Mock(side_effect=lambda cmd, *a: ("run", cmd)))
        self.saved = self.home / "act" / "runbooks" / "state.json"

    def shown(self):
        return self.out.getvalue()

    def report(self):
        return next(self.saved.parent.glob("*.txt")).read_text()

    def state(self, text, obj=None, name="steps.md"):
        if obj is None:
            obj = dict(steps=[], left_out=[])
            for i, line in enumerate(text.splitlines(), 1):
                if line.startswith(("#", "STOP", "Pass:", "Expected:", "Success:", "do not", "**")):
                    obj["left_out"].append(i)
                else:
                    obj["steps"].append(dict(kind="YOU" if line.startswith("Confirm") else "CHECK",
                                             title="Review the app", lines=[i]))
        parsed, err = self.g["validate_runbook_parse"](obj, text.splitlines())
        self.assertFalse(err)
        return self.g["new_runbook_state"](name, text, parsed)

    def check(self, cmd="id svc_app"):
        self.replies.extend([
            dict(action="plan", requires_host=True, goals=[dict(id="g", description="Inspect account")],
                 steps=[dict(id="s", description="Check the account", verification="account listed", goal_ids=["g"])]),
            dict(action="run", step_id="s", command=cmd, risk="safe"),
            dict(action="finish", outcome="done", result="account listed", message="done")])

    def execute(self, state, *answers, **kw):
        self.answers.extend(answers)
        return self.g["execute_runbook"](state, **kw)

    def resume(self, *answers):
        state, err = self.g["load_runbook_state"]()
        self.assertFalse(err)
        return self.execute(state, *answers, resuming=True)

    def test_headings_counts_view_and_one_read(self):
        text, obj = fixture()
        s = self.state(text, obj)
        self.assertEqual(NAMES, [b["name"] for b in s["blocks"]])
        self.assertTrue(s["blocks"][-1]["recovery"])
        self.replies.append(obj)
        self.answers.extend(["y", "v", "2", "n"])
        self.assertEqual(0, self.g["run_runbook_flow"](text, "steps.md"))
        self.assertEqual(1, len(self.requests))
        self.assertIn("I read 27 steps in 9 blocks", self.shown())
        self.assertIn("Steps   You  Check  Change   State", self.shown())
        self.assertRegex(self.shown(), r"Users and permissions\s+3\s+1\s+1\s+1\s+open")
        self.assertIn("only on failure", self.shown())
        self.assertIn("Account checks", self.shown())
        self.assertIn("1 value is still REPLACE_ME", self.shown())
        self.assertIn("I read 3 steps", self.shown())

    def test_highest_level_and_fences(self):
        s = self.state("# One\n## Part A\nConfirm A\n## Part B\nConfirm B\n# Two\nConfirm C")
        self.assertEqual(["One", "Two"], [b["name"] for b in s["blocks"]])
        self.assertEqual(2, s["blocks"][0]["end"])
        h, _, _ = self.g["_rb_source_index"]("# One\n```sh\n# comment\n```\n# Two")
        self.assertEqual([1, 5], [row[0] for row in h])
        for name in ("Roll back", "Rollback", "Back out", "Recovery", "Restore"):
            self.assertTrue(self.state("# A\nConfirm A\n# " + name + "\nConfirm B")["blocks"][1]["recovery"])
        s = self.state(*fixture())
        for width in (40, 48, 80):
            rendered = self.g["render_runbook_blocks"](s, width=width, initial=True)
            self.assertLessEqual(max(map(len, rendered.splitlines())), width)

    def test_edit_before_start_and_gate_cannot_be_deleted(self):
        text = "# One\nSTOP: check with owner\nConfirm A\n# Two\nConfirm B"
        obj = dict(steps=[dict(kind="YOU", title="First", lines=[3]),
                          dict(kind="YOU", title="Second", lines=[5])], left_out=[1, 2, 4])
        self.replies.append(obj)
        self.answers.extend(["y", "e", "d", "1", "e", "c", "2", "Last step", "", "y", "d", "y", "d"])
        self.assertEqual(0, self.g["run_runbook_flow"](text, "steps.md"))
        self.assertIn("Last step", self.shown())
        self.assertIn("check with owner", self.report())
        self.assertEqual(1, len(self.requests))

    def test_flat_start_old_state_and_changed_file(self):
        text = "Confirm the app"
        self.replies.append(dict(steps=[dict(kind="YOU", title=text, lines=[1])]))
        self.answers.extend(["y", "q"])
        self.assertEqual(4, self.g["run_runbook_flow"](text, "steps.md"))
        self.assertIn("Start?", self.prompts[0])
        self.assertNotIn("Block 1", self.shown())
        old = json.loads(self.saved.read_text())
        old["version"] = 1
        del old["blocks"], old["values"]
        self.saved.write_text(json.dumps(old))
        self.assertEqual(0, self.resume("y", "d"))
        path = self.home / "steps.md"
        path.write_text(text)
        self.assertEqual(4, self.execute(self.state(text, name=str(path)), "q"))
        path.write_text("Confirm changes")
        self.assertEqual(4, self.resume())
        self.assertRegex(self.shown().splitlines()[-1], "ACT-RB-24.*again")

    def test_pick_all_answers_and_two_digits(self):
        for ans, target in (("1", 1), ("o", 3), ("q", 0)):
            s = self.state(*fixture())
            self.answers.append(ans)
            self.assertEqual(target, self.g["_rb_pick"](s, "3"))
            self.assertIn("ACT-RB-21 Block 3 needs blocks 1 and 2 first.", self.shown())
            if ans == "o":
                self.assertEqual(4, self.g["_rb_stop"](s))
                self.assertIn("done by hand", self.report())
        s = self.state(*fixture(NAMES[:8] + ["Extra", "Last"]))
        self.answers.append("o")
        self.assertEqual(10, self.g["_rb_pick"](s, "10"))

    def test_middle_and_between_resume(self):
        s = self.state("# One\nConfirm A\nConfirm B\n# Two\nConfirm C\n# Roll back\nConfirm D")
        self.assertEqual(4, self.execute(s, "d", "q"))
        self.assertIn("Step 1.2 of 2", self.shown())
        self.assertEqual(4, self.resume("b", "y", "d", "q"))
        self.assertIn("stopped at step 2", self.shown())
        self.assertIn("Block 1 finished: 0 done, 2 by you", self.shown())
        self.assertIn("Saved: steps-", self.shown())
        self.assertIn("Go on later:  :runbook resume", self.shown())
        self.assertEqual(0, self.resume("y", "d"))
        self.assertIn("1 of 3 blocks done", self.shown())
        self.assertEqual(1, self.shown().count("Step 1.1"))
        self.assertNotIn("Block 3 of 3", self.shown())
        self.assertFalse(self.g["load_runbook_state"](for_list=True)[1])

    def test_recovery_only_on_failure(self):
        s = self.state("# One\nid svc_app\n# Restore\nConfirm recovery")
        self.assertIsNone(self.g["_rb_pick"](s, "2"))
        self.replies.append(dict(action="finish", outcome="failed", message="failed"))
        self.assertEqual(4, self.execute(s, "q", "2", "d"))
        self.assertIn("Block 2 of 2", self.shown())
        self.assertEqual("FAILED", s["steps"][0]["status"])

    def test_values_stay_local_across_blocks_and_resume(self):
        marker = "id REPLACE_ME_APP_USER"
        s = self.state("# One\n" + marker + "\n# Two\n" + marker)
        answer = "svc_app_local_987"
        self.g["run_command"].return_value = self.g["CommandResult"](0, stdout=answer)
        self.check(marker)
        self.check(marker)
        self.assertEqual(4, self.execute(s, "-bad", "", "bad\nline", answer, "q"))
        self.assertIn(answer, self.saved.read_text())
        self.assertEqual(0o600, self.saved.stat().st_mode & 0o777)
        self.assertEqual(0, self.resume("y"))
        self.assertEqual(["id " + answer] * 2, [c[0][0] for c in self.g["run_command"].call_args_list])
        self.assertNotIn(answer, json.dumps([self.requests, self.events, self.report()]))
        self.assertIn("APP_USER", self.report())
        self.assertIn("Kept for the next blocks: 1 value", self.shown())
        self.assertEqual(4, sum("APP_USER" in p for p in self.prompts))

    def test_binding_quotes_and_name_precedence(self):
        value = "a b'c\"$;\\d"
        bind = self.g["_rb_bind"]
        for marker in ("REPLACE_ME_APP", "${APP:?}", "<REPLACE_ME_APP>"):
            for quote in ("", "'", '"'):
                cmd = "id " + quote + marker + quote
                result = bind(cmd, 3, {"APP": value})
                if quote == '"':
                    self.assertEqual(r"""id "a b'c\"\$;\\d""" + '"', result)
                else:
                    self.assertEqual(["id", value], shlex.split(result))
        self.assertEqual("APP=" + shlex.quote(value), bind("APP=REPLACE_ME", 4, {"APP": value}))
        self.assertEqual("id svc_app", bind("id <REPLACE_ME>", 1, {"value at line 1": "svc_app"}))
        markers = " ".join("REPLACE_ME_N" + str(i) for i in range(5))
        values = {"N" + str(i): "app " + str(i) for i in range(5)}
        self.assertEqual(["id"] + ["app " + str(i) for i in range(5)],
                         shlex.split(bind("id " + markers, 1, values)))
        for value in ("-bad", "\n", "a\0b", "a\tb", "", "REPLACE_ME"):
            self.assertIsNone(bind("id REPLACE_ME_APP", 1, {"APP": value}))

    def test_secret_markers_and_unresolved(self):
        for name in ("PASSWORD", "PASSPHRASE", "TOKEN", "SECRET", "API_KEY", "PWD", "PASS", "BINDPW", "CRED"):
            s = self.state("APP_" + name + "=REPLACE_ME")
            self.assertEqual(0, self.execute(s, "d"))
            self.assertEqual({}, json.loads(self.saved.read_text())["values"])
            self.assertNotIn("[r]", self.prompts[-1])
        self.assertFalse(self.requests)
        # Every name ACT asks a value for can be saved; the rest is keyboard work.
        for name in ("APP_PWD", "LDAP_BINDPW", "DB_PASS", "SVC_CRED", "AUTH", "APP_USER", "APP_DIR", "SESSION_ID"):
            s = self.state("echo REPLACE_ME_" + name)
            asked = bool(s["steps"][0]["slots"])
            self.assertEqual(name in ("APP_USER", "APP_DIR", "SESSION_ID"), asked, name)
            self.assertEqual(not asked, s["steps"][0].get("manual_only", False), name)
            s["values"] = {name: "plain-value"} if asked else {}
            self.assertEqual("", self.g["save_runbook_state"](s)[1], name)
            self.assertEqual(asked, self.g["_rb_valid_state"](dict(s, values={name: "plain-value"})), name)
        self.check("id REPLACE_ME_OTHER")
        self.assertEqual(4, self.execute(self.state("id svc_app"), "q"))
        self.assertIn("ACT-RB-22", self.shown())
        self.g["run_command"].assert_not_called()

    def test_question_with_a_filled_value_goes_on(self):
        marker = "id REPLACE_ME_APP_USER"
        self.check(marker)
        self.replies.insert(1, dict(action="ask", message="Which account list should I read?"))
        self.assertEqual(0, self.execute(self.state(marker), "svc_app_local_987", "the local one"))
        self.assertNotIn("ACT-RB-22", self.shown())
        self.assertEqual(["id svc_app_local_987"], [c[0][0] for c in self.g["run_command"].call_args_list])
        self.assertNotIn("svc_app_local_987", json.dumps([self.requests, self.events]))

    def test_edited_marker_and_batch_are_refused(self):
        self.g.update(needs_confirm=lambda *a: True,
                      review_command=lambda *a: ("run", "id REPLACE_ME_APP_USER"))
        self.check()
        self.assertEqual(4, self.execute(self.state("id svc_app"), "q"))
        self.replies.clear()
        self.check()
        self.replies[1] = dict(action="batch", commands=[
            dict(step_id="s", command="id svc_app", risk="safe"),
            dict(step_id="s", command="id REPLACE_ME_APP_USER", risk="safe")])
        self.assertEqual(4, self.execute(self.state("id svc_app"), "q"))
        self.g["run_command"].assert_not_called()
        self.assertIn("ACT-RB-22", self.shown())

    def test_keyboard_child_guard_and_manual(self):
        for cmd in ("passwd svc_app", "su svc_app", "visudo", "vi /data", "kinit",
                    "read APP_USER", "podman run -it the-app", "psql -W", "mysql -p",
                    "curl -b REPLACE_ME_COOKIE the-app", "login REPLACE_ME_CREDENTIAL"):
            self.assertEqual("YOU", self.state(cmd)["steps"][0]["kind"], cmd)
        # sudo asks only an account other than root, and never with -n.
        with mock.patch.object(self.g["os"], "geteuid", return_value=1000):
            self.assertEqual("YOU", self.state("sudo id")["steps"][0]["kind"])
            self.assertEqual("YOU", self.state("X=1 /usr/bin/sudo install -d /data/app")["steps"][0]["kind"])
            self.assertEqual("CHECK", self.state("sudo -n id")["steps"][0]["kind"])
            self.assertEqual("YOU", self.state("sudo head -n 5 /data/app.conf")["steps"][0]["kind"])
            self.assertEqual("YOU", self.state("sudo -n su -")["steps"][0]["kind"])
            self.assertEqual("YOU", self.state("ssh -t the-host sudo -n id")["steps"][0]["kind"])
            self.assertEqual("YOU", self.state("sudo -n APP=1 passwd svc_app")["steps"][0]["kind"])
            self.assertEqual("YOU", self.state("ssh the-host sudo id svc_app")["steps"][0]["kind"])
            self.assertEqual("CHECK", self.state("timeout 30 sudo -n id")["steps"][0]["kind"])
        with mock.patch.object(self.g["os"], "geteuid", return_value=0):
            for cmd in ("sudo id", "sudo -u svc_app id", "sudo -E -H -- install -d /data/app",
                        "sudo --user=svc_app ls /data/app", "/usr/bin/sudo bash -c 'id svc_app'",
                        "sudo head -n 5 /data/app.conf", "rpm -q sudo", "dnf -y install sudo", "command -v sudo",
                        "ls -l /usr/bin/sudo", "getent group sudo", "sudo grep -n sudo /data/app.conf",
                        "timeout 30 sudo id", "env APP=1 sudo -u svc_app id", "ssh the-host sudo id svc_app"):
                self.assertEqual("CHECK", self.state(cmd)["steps"][0]["kind"], cmd)
            # sudo that opens a shell or an editor itself, or hides the command behind an option ACT does not read.
            for cmd in ("sudo passwd svc_app", "sudo vi /data/app.conf", "sudo -n su -", "sudo -u svc_app psql -W",
                        "sudo -i", "sudo -s", "sudo --login", "sudo -u svc_app -i", "sudo bash", "sudo -- sh",
                        "sudo", "sudo -e /data/app.conf", "sudo --edit /data/app.conf",
                        "sudo -D /data/app passwd svc_app", "sudo --chdir /data/app vi f", "sudo -nu svc_app id",
                        "sudo sudo -i", "sudo -u", "timeout 30 sudo vi /data/app.conf", "sudo env sudo -i",
                        "ssh -t the-host sudo id", "kubectl exec -i -t the-app -- sudo id",
                        "sudo sudo sudo sudo sudo id", "sudo APP=1 vi /data/app.conf", "sudo APP=1 passwd svc_app",
                        "sudo LANG=C psql -W", "sudo -u svc_app APP=1 vi /data/app.conf", "sudo -E APP=1 su -",
                        "sudo APP=1 ssh -t the-host id", "APP=1 sudo APP=2 vi /data/app.conf"):
                self.assertEqual("YOU", self.state(cmd)["steps"][0]["kind"], cmd)
        self.assertEqual(0, self.execute(self.state("passwd svc_app"), "r"))
        self.assertIn("[r] run it here, you type", self.prompts[-1])
        self.assertRegex(self.shown(), r"BY YOU\s+done at \d\d:\d\d")
        self.child.assert_called_once()
        args, kw = self.child.call_args
        self.assertEqual("passwd svc_app", args[0][-1])
        self.assertFalse(set(kw).intersection(("stdin", "stdout", "stderr", "capture_output")))
        self.assertFalse(self.requests)
        self.assertIn("keyboard exit 0", self.report())
        classify = self.g["classify"]
        self.assertEqual(0, self.execute(self.state("visudo\nkinit", dict(steps=[
            dict(kind="YOU", title="Two commands", lines=[1, 2])])), "d"))
        self.assertNotIn("[r]", self.prompts[-1])
        self.g["classify"] = lambda cmd: ("danger", "refused")
        self.assertEqual(0, self.execute(self.state("kinit"), "d"))
        self.assertNotIn("[r]", self.prompts[-1])
        self.g["classify"] = classify
        self.g["_rb_child_terminal"] = lambda: False
        self.assertEqual(0, self.execute(self.state("kinit"), "d"))
        self.assertNotIn("[r]", self.prompts[-1])
        self.child.assert_called_once()

    def test_child_requires_approval_and_audit(self):
        self.g["review_command"].side_effect = lambda *a: ("skip", None)
        self.assertEqual(4, self.execute(self.state("passwd svc_app"), "r"))
        self.g["review_command"].side_effect = lambda cmd, *a: ("run", cmd)
        self.g["_audit_change"] = mock.Mock(return_value=False)
        self.assertEqual(4, self.execute(self.state("passwd svc_app"), "r"))
        self.g["_audit_change"].assert_called_once()
        self.child.assert_not_called()
        self.assertFalse(self.requests)

    def test_no_terminal_cannot_approve_with_piped_input(self):
        self.g.update(_operator_line=lambda prompt: None, _rb_child_terminal=lambda: False,
                      AUTO=True, PREAPPROVED=[(".*", re.compile(".*"))])
        for text in ("STOP: check with owner\nid svc_app", "kinit", "id REPLACE_ME_APP"):
            self.assertEqual(6, self.execute(self.state(text)))
        self.assertFalse(self.prompts)
        self.assertFalse(self.requests)
        self.child.assert_not_called()

    def test_pass_yes_no_and_no_replay(self):
        for label in ("Pass:", "Expected:", "Success:", "**Pass:**"):
            self.check()
            s = self.state("id svc_app\n" + label + " account listed")
            self.assertEqual(4, self.execute(s, "n"))
            self.assertLess(self.shown().index("OK"), self.shown().index("Pass rule"))
            self.assertIn("[n] no", self.report())
            before = len(self.requests)
            self.assertEqual(0, self.resume("y", "y"))
            self.assertEqual(before, len(self.requests))
            self.assertRegex(self.report(), r"account listed  \[y\] yes at .*\d\d:\d\d")

    def test_stop_three_answers_and_unattended(self):
        for answer, expected in (("d", 0), ("q", 4), ("c", 0)):
            if answer == "c":
                self.check()
            s = self.state("STOP: Ask the owner\nid svc_app")
            self.assertEqual(expected, self.execute(s, answer))
            self.assertIn("[" + answer + "]", self.report())
        self.assertEqual(1, self.g["run_command"].call_count)
        self.g.update(AUTO=True, PREAPPROVED=[(".*", re.compile(".*"))])
        for flag in ("NDJSON_MODE", "NONINTERACTIVE"):
            self.g[flag] = True
            for text in ("do not continue unless approved\nid svc_app", "visudo", "id REPLACE_ME_APP"):
                self.assertEqual(6, self.execute(self.state(text)))
            self.check()
            self.assertEqual(6, self.execute(self.state("id svc_app\nPass: account listed")))
            self.g[flag] = False
        self.assertEqual(8, self.shown().count("ACT-RB-23"))
        self.child.assert_not_called()


if __name__ == "__main__":
    unittest.main()
