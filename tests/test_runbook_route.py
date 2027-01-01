"""Task routing and private-file notices, with no live model or commands."""
import contextlib
import io
import json
import shlex
import sys
import unittest
from unittest import mock

from test_0700 import ActTest


TEXT = "Check the app."


class RunbookRouteTests(ActTest):
    def setUp(self):
        super().setUp()
        self.path = self.file("steps.md")
        forbidden = mock.Mock(side_effect=AssertionError("unexpected model call"))
        self.g.update(complete=forbidden, complete_cancellable=forbidden, api_urlopen=forbidden,
                      run_command=mock.Mock(side_effect=AssertionError("unexpected command")))

    def file(self, name, mode=0o600):
        path = self.home / name
        path.write_text(TEXT)
        path.chmod(mode)
        return str(path)

    def test_task_table(self):
        p = self.path
        spaced = self.file("the app.md")
        upper = self.file("steps.MD")
        txt, text, rst, pdf = [self.file("steps." + ext) for ext in ("txt", "text", "rst", "pdf")]
        (self.home / "folder.md").mkdir()
        cases = [
            ("carry out " + p, p),
            ("run the runbook " + p, p),
            ("follow the steps in " + p, p),
            ("execute " + p, p),
            ("work through " + p, p),
            ("do " + p, p),
            ("runbook " + p, p),
            ("perform the procedure in " + p, p),
            ("Please carry out ~/steps.md.", p),
            ("  PLEASE  DO   " + upper + "  ", upper),
            ("execute '~/steps.md'", p),
            ('please run the runbook "~/the app.md".', spaced),
            ("work through " + shlex.quote(spaced), spaced),
            ("do " + txt + ".", txt),
            ("runbook " + text, text),
            ("follow the steps in " + rst, rst),
            ("execute " + pdf, pdf),
            ("carry out " + p + " " + txt, None),
            ("execute " + p + " and " + txt, None),
            ("do 'steps.md' 'steps.txt'", None),
            ("do " + p + " and tell me", None),
            ("please carry out " + p + " now.", None),
            ("carry out " + p + "?", None),
            ("Can you execute " + p + "?", None),
            ("execute " + self.file("steps.sh"), None),
            ("do " + self.file("steps.py"), None),
            ("do " + self.file("steps"), None),
            ("do " + self.file("steps.md.bak"), None),
            ("do ~/missing.md", None),
            ("do ~/folder.md", None),
            ("do " + spaced, None),
            ('runbook "' + p, None),
            ("read " + p, None),
            ("carry out the app using " + p, None),
            ("explain how to execute " + p, None),
            (p, None),
            ("runbook", None),
            ("", None),
        ]
        for task, expected in cases:
            with self.subTest(task=task):
                self.assertEqual(expected, self.g["_runbook_task_path"](task))
        self.g["complete"].assert_not_called()

    def route(self, task, cli, answer=None, stdin=True, stdout=True, flags=()):
        g = self.g
        prompt = mock.Mock(side_effect=[answer] if answer is not None else AssertionError("prompt"))
        flow, plain = mock.Mock(return_value=5), mock.Mock(return_value=0)
        g.update(read_task=mock.Mock(side_effect=[task, ":exit"]), read_tty=prompt,
                 run_turn=plain, agent_loop=plain, run_runbook_flow=flow)
        argv = ["act"] + list(flags) + ([task] if cli else [])
        out = io.StringIO()
        with mock.patch.object(sys, "argv", argv), contextlib.redirect_stdout(out), \
                mock.patch.object(sys, "stdin", io.StringIO()) as inp:
            inp.isatty = lambda: stdin
            out.isatty = lambda: stdout
            rc = g["main"]()
        self.assertEqual(5 if cli and flow.called else 0, rc)
        self.assertEqual(int(answer is not None), prompt.call_count)
        if prompt.called:
            self.assertIn("reads like a runbook. [r] read it as a runbook  [t] plain task",
                          prompt.call_args[0][0])
        if task.startswith(":runbook ") or answer in ("r", ""):
            plain.assert_not_called()
            flow.assert_called_once()
            self.assertEqual((TEXT, self.path), flow.call_args[0])
            self.assertEqual(g["RUNBOOK_CMD_TIMEOUT"], flow.call_args[1]["timeout"])
        else:
            flow.assert_not_called()
            plain.assert_called_once()
            self.assertEqual(task, plain.call_args[0][-1])
        return out.getvalue()

    def test_terminal_choice(self):
        for cli in (True, False):
            for answer in ("r", "", "t", "x", "read"):
                with self.subTest(cli=cli, answer=answer):
                    shown = self.route("carry out " + self.path, cli, answer)
                    self.assertNotIn("ACT-RUNBOOK-FILE", shown)
            self.route("carry out " + self.path + " and tell me", cli)

    def test_nonterminal(self):
        self.path = self.file("the app.md")
        q = shlex.quote(self.path)
        hint = ("ACT-RUNBOOK-FILE: {0} looks like a runbook - to carry it out step by step use: "
                "act --runbook {0}".format(q))
        for cli, stdin, stdout, flags in ((True, False, True, []), (True, True, False, []),
                                          (False, True, False, []), (True, True, True, ["--non-interactive"])):
            with self.subTest(cli=cli, stdin=stdin, stdout=stdout):
                shown = self.route("do " + q, cli, stdin=stdin, stdout=stdout, flags=flags)
                self.assertEqual([hint], [s for s in shown.splitlines() if "ACT-RUNBOOK-FILE" in s])

    def test_shell_quoted_argument(self):
        self.path = self.file("the app.md")
        self.route(self.path, True, "r", flags=["carry", "out"])

    def test_hint_paths_show_controls_as_data(self):
        self.path = self.file("the\x1b[31m app.md")
        q = shlex.quote(self.path)
        private, _ = self.turn("cat " + q)
        notice = self.route("do " + q, True, stdout=False)
        for shown, code in ((notice, "ACT-RUNBOOK-FILE"), (private, "ACT-PRIVATE-FILE")):
            line, = [s for s in shown.splitlines() if code in s]
            self.assertNotIn("\x1b", line)
            self.assertEqual(2, line.count("<U+001B>"))

    def turn(self, command, output=TEXT):
        g = self.g
        replies = iter([
            {"action": "plan", "requires_host": True, "steps": [
                {"id": "s", "description": "read the file", "verification": "show the text"}]},
            {"action": "run", "step_id": "s", "command": command, "risk": "safe"},
            {"action": "finish", "message": "done"},
        ])
        requests = []

        def complete(messages, *args, **kwargs):
            requests.append(json.dumps(messages, sort_keys=True))
            return json.dumps(next(replies))

        g.update(complete_cancellable=complete, AUTO=True, NONINTERACTIVE=True,
                 run_command=mock.Mock(return_value=g["CommandResult"](0, stdout=output)))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            g["run_turn"](g["Session"](), "inspect the file", max_steps=3)
        g["run_command"].assert_called_once()
        self.assertEqual(3, len(requests))
        return out.getvalue(), requests

    def test_private_notice_only_changes_display(self):
        self.path = self.file("the app.md")
        q = shlex.quote(self.path)
        cmd = "cat " + q
        shown, requests = self.turn(cmd)
        hint = ("ACT-PRIVATE-FILE: {0} is not readable by everyone, so ACT does not send it "
                "to the model. To carry it out: :runbook {0}".format(q))
        self.assertIn("redacted from the model (you saw it above).\n" + hint + "\n", shown)
        self.assertNotIn(TEXT, requests[-1])
        self.assertIn("REDACTED", requests[-1])
        with mock.patch.dict(self.g, _private_read_path=lambda *args: None):
            without, original = self.turn(cmd)
        self.assertNotIn("ACT-PRIVATE-FILE", without)
        self.assertEqual(original, requests)
        self.route(":runbook " + q, False)

    def test_no_private_notice(self):
        for cmd, output in [
                ("cat " + self.file("public.md", 0o644), TEXT),
                ("cat /etc/shadow", TEXT),
                ("cat " + self.file("steps.pem"), TEXT),
                ("cat " + self.file("steps"), TEXT),
                ("cat " + self.file("steps.pdf"), TEXT),
                ("cat " + self.file(".env.md"), TEXT),
                ("cat " + self.file("app_TOKEN_data.md"), TEXT),
                ("cat " + self.file("password=example.md"), TEXT),
                ("cat " + self.path, "password=example"),
                ("cat " + self.path, "placeholder-key"),
                ("cat " + self.path + " | head " + self.file("other.md"), TEXT),
                ("cat " + self.path + " " + self.file("other.txt"), TEXT)]:
            with self.subTest(command=cmd, output=output):
                shown, _ = self.turn(cmd, output)
                self.assertNotIn("ACT-PRIVATE-FILE", shown)

    def test_group_readable_wording_and_pasted_blocks(self):
        shown, _ = self.turn("cat " + self.file("group.md", 0o640))
        self.assertIn("is not readable by everyone", shown)
        self.assertNotIn("owner", shown.split("ACT-PRIVATE-FILE", 1)[1])
        route = self.g["_runbook_task_path"]
        self.assertEqual(self.path, route("do " + self.path))
        for task in ("do\n" + self.path, "carry out " + self.path + "\nthen reboot", "do\r" + self.path,
                     "do\u2028" + self.path, "do\x85" + self.path):
            with self.subTest(task=task):
                self.assertIsNone(route(task))

    def test_plain_readers(self):
        check = self.g["_private_read_path"]
        for reader in ("cat", "head -n 3", "tail -5", "less", "more", "nl -ba", "sed -n '1,5p'",
                       "sed -n -e '2p'"):
            with self.subTest(reader=reader):
                self.assertEqual(self.path, check(reader + " steps.md", TEXT, str(self.home)))
        for cmd in ("cat < steps.md", "cat steps.md | more", "sed -n 'w other' steps.md",
                    "echo steps.md", "cat other.md;cat steps.md"):
            self.assertIsNone(check(cmd, TEXT, str(self.home)))


if __name__ == "__main__":
    unittest.main()
