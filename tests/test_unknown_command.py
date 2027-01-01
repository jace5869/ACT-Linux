"""Interactive colon commands, with no live model or shell."""
import io
from pathlib import Path
import re
import sys
import unittest
from unittest import mock

from test_0700 import ACT, ActTest


class CommandTests(ActTest):
    def setUp(self):
        super().setUp()
        forbidden = mock.Mock(side_effect=AssertionError("unexpected model or shell call"))
        self.g.update(complete=forbidden, complete_cancellable=forbidden, api_urlopen=forbidden,
                      run_command=forbidden, run_turn=forbidden, exit_animation=mock.Mock())

    def message(self, word):
        return "ACT-CMD: :{0} is not a command in ACT {1}. :help lists the commands.".format(
            word, self.g["ACT_VERSION"])

    def test_unknown_and_close_words_reprompt(self):
        self.g["print_session_status"] = mock.Mock()
        self.repl([":xyzzy private argument", ":runbok steps.md", ":stauts", ":Δelta", ":status", ":exit"])
        self.assertEqual(self.out.getvalue().splitlines(), [
            self.message("xyzzy"), self.message("runbok"), "Did you mean :runbook?",
            self.message("stauts"), "Did you mean :status?", self.message("Δelta")])
        self.g["print_session_status"].assert_called_once()
        self.g["run_turn"].assert_not_called()

    def test_known_word_with_unaccepted_argument_shows_help_line(self):
        help_text = io.StringIO()
        self.g["print_repl_help"](help_text)
        usage, = [line for line in help_text.getvalue().splitlines() if line.strip().startswith(":status ")]
        self.repl([":status extra", ":info extra", ":exit"])
        self.assertEqual(self.out.getvalue().splitlines(),
                         [self.message("status"), usage, self.message("info"), usage])

    def test_display_sanitizes_and_limits_word(self):
        self.g["read_task"] = mock.Mock(side_effect=[
            ":" + "x" * 80, ":xyz\x1b[31mz\x07y\x1b[0m\u202e extra", ":exit"])
        self.repl([])
        self.assertEqual(self.out.getvalue().splitlines(), [self.message("x" * 40), self.message("xyzzy")])

    def test_help_covers_every_command_in_source(self):
        source = Path(ACT).read_text(encoding="utf-8")
        reader = source[source.index("def read_task("):source.index("def worker_approval_line(")]
        loop = source[source.index('task = read_task(', source.index("def main(")):source.index("    exit_animation(session)")]
        words = set(re.findall(r"""["']:([a-zA-Z][\w-]*) ?["']""", reader + loop))
        self.assertEqual(words, set(self.g["_REPL_COMMANDS"]))

    def test_command_table(self):
        g = self.g
        g.update(invoke_setup=mock.Mock(), model_menu=mock.Mock(), _preview_themes=mock.Mock(),
                 _read_paste_block=mock.Mock(return_value=""), print_keys=mock.Mock(),
                 perform_undo=mock.Mock(return_value=(0, [])), print_backups=mock.Mock(),
                 poll_jobs=mock.Mock(return_value=""), refresh_provider_models=mock.Mock(return_value=[]))
        lines = []
        for word in sorted(g["_REPL_COMMANDS"]):
            if word in ("quit", "exit"):
                continue
            lines.append(":" + word)
            if word in ("theme", "themes"):
                lines.append("")
        self.repl(lines + ["?", ":exit"])
        self.repl([":quit"])
        self.assertNotIn("ACT-CMD", self.out.getvalue())
        self.assertEqual(4, g["_read_paste_block"].call_count)
        self.assertEqual(2, g["invoke_setup"].call_count)
        self.assertEqual(2, g["model_menu"].call_count)
        self.assertEqual(2, g["perform_undo"].call_count)

    def test_normalization_table(self):
        normalize = self.g["_repl_command_line"]
        for space in ("\u00a0", "\u202f", "\u2007", "\u2009", "\u3000", "\t", "  ", "\t \u00a0"):
            with self.subTest(space=repr(space)):
                self.assertEqual(":runbook the  file.md", normalize(":runbook" + space + "the  file.md"))
        for invisible in ("\u200b", "\u200c", "\u200d", "\ufeff"):
            with self.subTest(invisible=repr(invisible)):
                self.assertEqual(":runbook the\u202ffile.md",
                                 normalize(":" + invisible + "runbook the\u202ffile.md" + invisible))
        for line, want in (("\u200e:runbook steps.md", ":runbook steps.md"),
                           (":\u2060runbok steps.md", ":runbok steps.md"),
                           ("\u202a:run\u200fbook\u00a0\u2060steps.md\u202c", ":runbook steps.md"),
                           (":runbook 'a\tb.md'", ":runbook 'a\tb.md'"),
                           (":runbook ' steps.md '", ":runbook ' steps.md '")):
            with self.subTest(line=repr(line)):
                self.assertEqual(want, normalize(line))

    def test_argument_stays_as_typed(self):
        tab, plain = self.home / "a\tb.md", self.home / "a b.md"
        tab.write_text("Tab file.")
        plain.write_text("Space file.")
        bare = self.home / "steps.md"
        bare.write_text("Bare.")
        flow = self.g["run_runbook_flow"] = mock.Mock()
        self.repl([":runbook '" + str(tab) + "'", ":runbook " + str(bare) + "  ",
                   "\u200e:runbook " + str(bare), ":\u2060runbok " + str(bare), ":exit"])
        self.assertEqual([("Tab file.", str(tab)), ("Bare.", str(bare)), ("Bare.", str(bare))],
                         [call[0] for call in flow.call_args_list])
        self.assertEqual([self.message("runbok"), "Did you mean :runbook?"], self.out.getvalue().splitlines())

    def test_auto_changes_only_on_a_known_value(self):
        for start in (False, True):
            for arg, want in (("o\u200bff", start), ("of", start), ("onn", start), ("off", False), ("on", True),
                              ("", not start), ("  OFF ", False)):
                with self.subTest(start=start, arg=arg):
                    self.g["AUTO"] = start
                    self.out.seek(0)
                    self.out.truncate()
                    self.repl([":auto\u00a0" + arg if arg else ":auto", ":exit"])
                    self.assertEqual(want, self.g["AUTO"])
                    self.assertEqual(arg.strip().lower() not in ("", "on", "off"), "nothing changed" in self.out.getvalue())

    def test_any_line_break_is_a_paste(self):
        normalize = self.g["_repl_command_line"]
        for brk in ("\n", "\r", "\u2028", "\u2029", "\x85", "\x0b"):
            with self.subTest(brk=repr(brk)):
                self.assertEqual("", normalize(":typo" + brk + "second"))
                self.assertEqual(":runbook steps.md", normalize(":runbook steps.md" + brk + " "))

    def test_copied_runbook_commands_reach_flow(self):
        path = self.home / "two  spaces.md"
        path.write_text("Check the app.")
        flow = self.g["run_runbook_flow"] = mock.Mock()
        prefixes = (":runbook\u00a0", ":runbook\t", ":runbook  ", ":\u200brunbook ", ":run\ufeffbook\u202f")
        self.repl([prefix + str(path) for prefix in prefixes] + [":exit"])
        self.assertEqual([("Check the app.", str(path))] * len(prefixes),
                         [call[0] for call in flow.call_args_list])

    def test_mark_before_colon_and_blank_paste_lines(self):
        normalize = self.g["_repl_command_line"]
        for line in ("\ufeff:runbook steps.md", "\u200b :runbook steps.md", ":runbook steps.md\n", ":runbook steps.md\n \n\t"):
            with self.subTest(line=repr(line)):
                self.assertEqual(":runbook steps.md", normalize(line))
        self.assertEqual("", normalize("\ufeffplain task"))
        path = self.home / "steps.md"
        path.write_text("Check the app.")
        flow = self.g["run_runbook_flow"] = mock.Mock()
        self.repl(["\ufeff:runbook " + str(path), ":runbook " + str(path) + "\n \n", ":runbook '" + str(path) + "'", ":exit"])
        self.assertEqual([("Check the app.", str(path))] * 3, [call[0] for call in flow.call_args_list])

    def test_one_shot_runbook_command_reaches_flow(self):
        path = self.home / "my steps.md"
        path.write_text("Check the app.")
        loop = self.g["agent_loop"] = mock.Mock(return_value=0)
        flow = self.g["run_runbook_flow"] = mock.Mock(return_value=0)
        for argv in (["act", ":runbook " + str(path)], ["act", ":runbook", str(path)], ["act", ":runbook\u00a0" + str(path)]):
            with self.subTest(argv=argv), mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(sys.stdin, "isatty", return_value=True):
                self.assertEqual(0, self.g["main"]())
        self.assertEqual([("Check the app.", str(path))] * 3, [call[0] for call in flow.call_args_list])
        loop.assert_not_called()

    def test_one_shot_task_with_a_separate_file_name(self):
        import shlex
        self.g["agent_loop"] = mock.Mock(return_value=0)
        offer = self.g["_offer_runbook"] = mock.Mock(return_value=None)
        for name in ("a\tb.md", "it's.md", "my steps.md", "steps.md", "\u00fcbung.md"):
            for dot in ("", "."):
                argv = ["act", "carry", "out", str(self.home / name) + dot]
                with self.subTest(name=name, dot=dot), mock.patch.object(sys, "argv", argv), \
                        mock.patch.object(sys.stdin, "isatty", return_value=True):
                    self.assertEqual(0, self.g["main"]())
                    sent = offer.call_args[0][0]
                    self.assertEqual([str(self.home / name) + dot], shlex.split(sent)[2:])
                    (self.home / name).write_text("# Steps")
                    self.assertEqual(str(self.home / name), self.g["_runbook_task_path"](sent))

    def test_other_colon_lines_and_pastes_remain_tasks(self):
        tasks = ["::x", ": x", ":1", ":", ":?", "::x\u00a0  y", ":typo\nsecond", ":runbook file\nsecond"]
        turn = self.g["run_turn"] = mock.Mock()
        self.g["read_task"] = mock.Mock(side_effect=tasks + [":exit"])
        with mock.patch.object(sys, "argv", ["act"]), mock.patch.object(sys.stdin, "isatty", return_value=True):
            self.assertEqual(0, self.g["main"]())
        self.assertEqual(tasks, [call[0][1] for call in turn.call_args_list])
        self.assertNotIn("ACT-CMD", self.out.getvalue())

    def test_direct_command(self):
        run = self.g["run_command"] = mock.Mock(return_value=self.g["CommandResult"](0, stdout=""))
        self.repl(["!ls", ":exit"])
        run.assert_called_once()
        self.assertEqual(("ls",), run.call_args[0])

    def test_one_shot_task_is_unchanged(self):
        task = ":runbok\u00a0steps.md"
        loop = self.g["agent_loop"] = mock.Mock(return_value=0)
        with mock.patch.object(sys, "argv", ["act", task]), mock.patch.object(sys.stdin, "isatty", return_value=True):
            self.assertEqual(0, self.g["main"]())
        loop.assert_called_once()
        self.assertEqual((task,), loop.call_args[0])


if __name__ == "__main__":
    unittest.main()
