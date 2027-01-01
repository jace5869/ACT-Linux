"""ACT 0.7.0: private persistent state and interactive controls, without a real TTY or provider."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ACT = str(Path(__file__).resolve().parents[1] / "act")
MODELS = ["neon-orchestrator", "Hydrogen-a", "Neon-b", "neon-c", "HELIUM-a", "helium-b"]


class ActTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.state = self.home / "state" / "act"
        self.cfg = self.home / "config.json"
        env = dict(HOME=tmp.name, XDG_STATE_HOME=str(self.state.parent),
                   ACT_CONFIG=str(self.cfg), GENAI_KEY="placeholder-key", ACT_MODEL_DISCOVERY="0",
                   PATH=os.environ.get("PATH", ""), NO_COLOR="1")
        patch = mock.patch.dict(os.environ, env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.out, self.err = io.StringIO(), io.StringIO()
        for redirect in (contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.err)):
            redirect.__enter__()
            self.addCleanup(redirect.__exit__, None, None, None)
        self.g = self.load()

    def load(self):
        g = runpy.run_path(ACT, run_name="act_0700")["main"].__globals__
        g.update(get_provider_models=mock.Mock(return_value=list(MODELS)), probe_models=mock.Mock())
        return g

    def repl(self, lines):
        with mock.patch.object(sys, "argv", ["act"]), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=lines) as prompt:
            self.g["_pending_stdin"] = lambda: False
            self.g["run_turn"] = mock.Mock(side_effect=AssertionError("unexpected task"))
            self.assertEqual(0, self.g["main"]())
        self.assertEqual(len(lines), prompt.call_count)

    def cli(self, *args):
        return subprocess.run([sys.executable, ACT] + list(args), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              universal_newlines=True, timeout=10)


class SessionTests(ActTest):
    def test_blank_and_interrupt_reprompt_until_exit(self):
        self.repl(["", "  ", KeyboardInterrupt, ":help", ":exit"])
        self.assertIn("ACT - Agentic Command Tool 0.9.0", self.err.getvalue())
        for heading in ("Session", "Models", "Safety & undo", "Input", ":exit to quit", ":worker"):
            self.assertIn(heading, self.out.getvalue())

    def test_eof_and_quit(self):
        self.repl([EOFError])
        self.repl([":quit"])

    def test_banner_width_and_terminal_sanitizing(self):
        long = "x" * 150
        os.environ["XDG_STATE_HOME"] = str(self.home / long)
        os.environ["ACT_NO_BANNER"] = "1"
        self.g.update(AUDIT_PATH=self.g["_audit_path"](), PLAN_MODEL=long + "\033[2J",
                      WORKER_MODEL="模" * 80)
        self.g["print_banner"](self.err)
        text = self.err.getvalue()
        self.assertNotIn("\033", text)
        self.assertIn("~/", text)
        self.assertIn("…", text)
        self.assertIn("act --undo", text)
        for line in text.splitlines():
            self.assertLessEqual(len(line) + line.count("模"), 80, line)

    def test_one_shot_notice_only(self):
        self.g["agent_loop"] = mock.Mock(return_value=0)
        with mock.patch.object(sys, "argv", ["act", "task"]), mock.patch.object(
                sys.stdin, "isatty", return_value=True):
            self.assertEqual(0, self.g["main"]())
        self.assertEqual(1, len(self.err.getvalue().splitlines()))
        self.assertIn("Logging every action to", self.err.getvalue())
        for switch in ("--quiet", "--json"):
            proc = self.cli("--undo", switch)
            self.assertEqual(0, proc.returncode, proc.stderr)
            self.assertNotIn("Logging", proc.stderr)

    def test_spinner_phases(self):
        g = self.g
        with g["Spinner"]("planning") as spin:
            self.assertFalse(spin.enabled)
            spin._started = 10
            with mock.patch.object(time, "monotonic", return_value=15):
                self.assertIn("planning… 5s", spin.text())
                spin.waiting(3)
                self.assertIn("waiting on 3 workers", spin.text())
                spin.race(2, 3)
                self.assertIn("race: 2/3 answered", spin.text())
        phase = g["_command_phase"]("echo " + "x" * 60)
        self.assertEqual("running: echo " + "x" * 35, phase)
        self.assertNotIn("placeholder-key", g["_command_phase"]("echo placeholder-key"))

    def test_race_reports_answers(self):
        g = self.g
        g.update(RACE_MODELS_ENV="second,third", _one_llm_call=mock.Mock(
            return_value=('{"action":"finish","message":"done"}', {}, None, "")))
        with g["Spinner"]() as spin:
            g["race_llm"]([], timeout=2)
            self.assertIn("race: 3/3 answered", spin.text())


class AuditTests(ActTest):
    def test_default_and_redaction(self):
        path = self.state / "audit.jsonl"
        self.assertEqual(str(path), self.g["AUDIT_PATH"])
        self.g["_check_audit"]()
        self.assertEqual("", path.read_text())
        self.assertEqual(0o700, stat.S_IMODE(self.state.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
        self.g["emit_event"]("note", detail="placeholder-key")
        self.assertEqual("[REDACTED]", json.loads(path.read_text())["detail"])
        del os.environ["XDG_STATE_HOME"]
        self.assertEqual(str(self.home / ".local/state/act/audit.jsonl"), self.g["_audit_path"]())

    def test_off_is_exact_and_warns(self):
        for value in ("OFF", "off ", "0", ""):
            os.environ["ACT_AUDIT_LOG"] = value
            self.assertTrue(self.g["_audit_path"]())
        os.environ["ACT_AUDIT_LOG"] = "off"
        self.repl([":exit"])
        self.assertIn("Logging is OFF (ACT_AUDIT_LOG=off)", self.err.getvalue())
        self.g["emit_event"]("test")
        self.assertFalse((self.state / "audit.jsonl").exists())

    def test_override_and_startup_failure_before_events(self):
        custom = self.home / "custom.jsonl"
        os.environ["ACT_AUDIT_LOG"] = str(custom)
        self.repl([":exit"])
        self.assertTrue(custom.is_file())
        bad = self.home / "missing" / "log"
        proc = self.cli("--audit-log", str(bad), "--undo")
        self.assertIn(str(bad), proc.stderr)
        self.assertEqual(1, proc.stderr.count("could not write audit log"))
        self.assertNotIn("Logging every action", proc.stderr)

    def test_symlink_and_unsafe_file_refused(self):
        path = self.state / "audit.jsonl"
        self.state.mkdir(mode=0o700, parents=True)
        target = self.home / "other"
        target.write_text("unchanged")
        target.chmod(0o600)
        path.symlink_to(target)
        self.repl([":exit"])
        self.g["emit_event"]("test")
        self.assertEqual("unchanged", target.read_text())
        self.assertEqual(1, self.err.getvalue().count("could not write audit log"))
        path.unlink()
        path.touch(mode=0o666)
        path.chmod(0o666)
        self.assertIn("could not write audit log", self.cli("--undo").stderr)


class BackupTests(ActTest):
    def write(self, target, content="after"):
        ok, note, _ = self.g["apply_file_edit"](
            dict(action="write", path=str(target), content=content), str(self.home))
        self.assertTrue(ok, note)
        return self.state / "journal" / (self.g["_session_id"]() + ".jsonl")

    def test_private_backups_and_new_process_undo(self):
        original, new = self.home / "existing", self.home / "new"
        original.write_text("old")
        for path in (original, new):
            self.write(path, "changed")
        folder = self.state / "backups" / self.g["_session_id"]()
        backup, = list(folder.iterdir())
        self.assertEqual("old", backup.read_text())
        self.assertEqual(0o700, stat.S_IMODE(folder.stat().st_mode))
        self.assertEqual(0o600, stat.S_IMODE(backup.stat().st_mode))
        self.assertEqual(str(self.state / "journal"), self.g["_journal_root"]())
        self.assertEqual(2, self.err.getvalue().count("   undo: :undo"))
        self.repl([":backups", ":quit"])
        self.assertIn(str(backup), self.out.getvalue())
        result = self.cli("--undo")
        self.assertEqual(0, result.returncode, result.stderr)
        for path in (original, new, backup):
            self.assertIn(str(path), result.stdout)
        self.assertEqual("old", original.read_text())
        self.assertFalse(new.exists())

    def test_interactive_undo_names_files_and_keeps_backups_visible(self):
        target = self.home / "edited"
        target.write_text("before")
        for path in (target, self.home / "created"):
            self.write(path)
        backup = self.g["_MUTATION_JOURNAL"][0]["backup"]
        self.repl([":undo", ":backups", ":exit"])
        self.assertIn("restored " + str(target) + " from " + backup, self.out.getvalue())
        self.assertIn("removed created file " + str(self.home / "created"), self.out.getvalue())
        self.assertEqual(2, self.out.getvalue().count(backup))
        self.assertEqual("before", target.read_text())
        self.assertIn("Total size: 6 bytes", self.out.getvalue())
        self.assertIn("Old backup folders are never deleted automatically; "
                      "delete them by hand when no longer needed.", self.out.getvalue())
        self.assertEqual([], self.g["_MUTATION_JOURNAL"])
        target.write_text("after")
        self.assertIn("nothing to undo", self.cli("--undo").stdout)
        self.assertEqual("after", target.read_text())

    def test_change_during_restore_blocks_earlier_matching_write(self):
        target = self.home / "edited"
        self.write(target, "first")
        journal = self.write(target, "second")
        self.g["_copy_xattrs"] = lambda *_: target.write_text("first")
        self.repl([":undo", ":exit"])
        self.assertIn("changed since ACT wrote it", self.out.getvalue())
        self.assertEqual("first", target.read_text())
        self.assertEqual(2, len(journal.read_text().splitlines()))

    def test_changed_files_skipped_and_only_pending_records_kept(self):
        target, new, other = (self.home / name for name in ("edited", "new", "other"))
        target.write_text("before")
        for path in (target, new, other):
            journal = self.write(path)
        for path in (target, new):
            path.write_text("later")
        self.repl([":undo", ":exit"])
        self.assertFalse(other.exists())
        pending = [json.loads(line) for line in journal.read_text().splitlines()]
        self.assertEqual(self.g["_MUTATION_JOURNAL"], pending)
        self.assertEqual([str(target), str(new)], [r["path"] for r in pending])
        result = self.cli("--undo")
        for path in (target, new):
            skipped = "skipped {0}: changed since ACT wrote it".format(path)
            self.assertIn(skipped, self.out.getvalue())
            self.assertIn(skipped, result.stdout)
            self.assertEqual("later", path.read_text())
            path.write_text("after")
        self.assertIn("reverted 2", self.cli("--undo").stdout)
        self.assertEqual("before", target.read_text())
        self.assertFalse(new.exists())
        self.assertEqual("", journal.read_text())

    def test_created_only_undo_from_another_process_consumes_record(self):
        target = self.home / "created"
        self.write(target)
        self.assertIn("removed created file", self.cli("--undo").stdout)
        self.assertFalse(target.exists())
        target.write_text("after")
        self.assertIn("nothing to undo", self.cli("--undo").stdout)
        self.assertEqual("after", target.read_text())

    def test_outside_backup_and_symlinked_session_refused(self):
        target = self.home / "edited"
        target.write_text("before")
        journal = self.write(target)
        rec = json.loads(journal.read_text())
        folder = Path(rec["backup"]).parent
        moved = self.home / "outside"
        folder.rename(moved)
        folder.symlink_to(moved)
        self.assertIn("FAILED", self.cli("--undo").stdout)
        rec["backup"] = str(moved / Path(rec["backup"]).name)
        journal.write_text(json.dumps(rec))
        self.assertIn("refusing backup", self.cli("--undo").stdout)
        self.assertEqual("after", target.read_text())
        self.assertEqual(rec, json.loads(journal.read_text()))

    def test_journal_and_backup_permissions_checked_on_open_handle(self):
        target = self.home / "edited"
        target.write_text("before")
        journal = self.write(target)
        backup = Path(json.loads(journal.read_text())["backup"])
        real_open = os.open

        def change_mode(name, flags, *args, **kwargs):
            fd = real_open(name, flags, *args, **kwargs)
            if name == unsafe.name:
                os.fchmod(fd, 0o620)
            return fd

        for unsafe in (journal, backup):
            with mock.patch.object(os, "open", side_effect=change_mode):
                self.assertEqual(0, self.g["perform_undo"]()[0])
            unsafe.chmod(0o600)
            self.assertEqual("after", target.read_text())
        self.assertEqual(1, self.g["perform_undo"]()[0])

    def test_state_and_session_links_refused(self):
        self.state.parent.mkdir()
        self.state.symlink_to(self.home)
        self.assertIsNone(self.g["_journal_root"]())
        with self.assertRaises(OSError):
            self.g["_backup_root"]()
        self.state.unlink()
        folder = Path(self.g["_backup_root"]())
        folder.rmdir()
        folder.symlink_to(self.home)
        with self.assertRaises(OSError):
            self.g["_backup_root"]()


class ModelTests(ActTest):
    def setup_models(self, *choices, advanced=("",), test_all=""):
        g = self.g
        g["read_secret"] = mock.Mock(return_value="placeholder-key")
        answers = ["", *advanced, *choices]
        if g["get_provider_models"].return_value and not g["get_provider_models"].side_effect:
            answers.append(test_all)
        g["read_tty"] = mock.Mock(side_effect=answers)
        self.assertTrue(g["invoke_setup"](initial=True))
        self.assertEqual(len(answers), g["read_tty"].call_count)
        self.assertNotIn("placeholder-key", self.out.getvalue())
        return g["PLAN_MODEL"] or g["MODEL"], g["WORKER_MODEL"]

    def test_advanced_endpoints_set_and_keep(self):
        url = "https://example.test/messages"
        for answers in (("y", url + "/", "anthropic"), ("n",), ("",), ("y", "bad", "unknown")):
            self.setup_models("", "", advanced=answers)
            self.g = self.load()
            st = self.g["_providers"]()["genai"]
            self.assertEqual((url, "anthropic"), (st["anthropic_url"], st["format"]))
        self.assertIn("not a URL", self.out.getvalue())
        self.assertIn("unknown format", self.out.getvalue())
        derived = self.g["derived_anthropic_url"](st["url"])
        self.setup_models("", "", advanced=("y", derived, "auto"))
        self.assertEqual("", self.load()["_providers"]()["genai"]["anthropic_url"])

    def test_cancel_advanced_endpoints_rolls_back(self):
        st = self.g["_providers"]()["genai"]
        previous = st.copy()
        for stop, error in ((None, EOFError), (KeyboardInterrupt, KeyboardInterrupt)):
            self.g["read_secret"] = mock.Mock(return_value="new-key")
            self.g["read_tty"] = mock.Mock(side_effect=[
                "https://new.test", "y", "https://new.test/messages", stop])
            with self.assertRaises(error):
                self.g["invoke_setup"]()
            self.assertEqual(previous, st)
            self.assertFalse(self.cfg.exists())

    def test_probe_every_model_only_on_opt_in(self):
        for answer in ("", "n", KeyboardInterrupt, "y"):
            self.g = self.load()
            self.g["probe_model_list"] = mock.Mock(return_value=MODELS)
            planner, _ = self.setup_models("", "", test_all=answer)
            calls = [mock.call([planner])]
            if answer == "y":
                calls.append(mock.call(MODELS))
            self.assertEqual(calls, self.g["probe_models"].call_args_list)

    def test_first_run_recommendations_and_reload(self):
        self.assertEqual(("Neon-b", "HELIUM-a"), self.setup_models("", ""))
        self.assertIn("recommended - fast", self.out.getvalue())
        self.assertIn(str(self.cfg), self.out.getvalue())
        self.assertEqual(1, self.g["get_provider_models"].call_count)
        loaded = self.load()
        self.assertEqual("HELIUM-a", loaded["MODEL"])
        self.assertEqual("Neon-b", loaded["PLAN_MODEL"])
        self.assertEqual("HELIUM-a", loaded["WORKER_MODEL"])
        self.assertEqual("Hydrogen-a", loaded["_worker_default"](MODELS[:4], "default"))
        self.assertEqual("other", loaded["_worker_default"](["other"], "default"))
        self.assertEqual("default", loaded["_worker_default"](["other", "default"], "default"))
        self.assertEqual("default", loaded["_worker_default"]([], "default"))

    def test_saved_planner_same_as_model_keeps_race(self):
        self.setup_models("", "3")
        g = self.load()
        g.update(RACE=True, BACKEND="api", race_complete=mock.Mock(
            return_value='{"action":"plan","requires_host":false,"steps":[]}'),
            complete=mock.Mock(return_value='{"action":"finish","message":"four"}'))
        self.assertEqual(0, g["run_turn"](g["Session"](), "what is 2 + 2", max_steps=3, timeout=5))
        g["race_complete"].assert_called_once()

    def test_offline_typed_id_and_fallback(self):
        self.g["get_provider_models"].return_value = []
        self.assertEqual(("typed-id", "typed-id"), self.setup_models("typed-id", ""))
        self.assertIn("Live list unavailable", self.out.getvalue())
        self.assertIn("[typed-id]", self.g["read_tty"].call_args[0][0])

    def test_saved_models_outrank_suggestions(self):
        self.cfg.write_text(json.dumps({"providers": {"genai": {"model": "legacy"}}}))
        self.g = self.load()
        self.assertEqual(("Neon-b", "HELIUM-a"), self.setup_models("", ""))
        self.assertEqual(("Neon-b", "custom"), self.setup_models("3", "custom"))
        self.assertIn("not in this provider", self.out.getvalue())
        self.g = self.load()
        self.assertEqual(("Neon-b", "HELIUM-a"), self.setup_models("", ""))

    def test_existing_config_startup_and_discovery_error(self):
        self.cfg.write_text(json.dumps({"providers": {"genai": {"model": "legacy"}}}))
        self.g = self.load()
        self.g["MODEL_DISCOVERY"] = True
        self.repl([":exit"])
        self.assertIn("Planner legacy", self.err.getvalue())
        self.assertEqual("", self.g["WORKER_MODEL"])
        self.g["get_provider_models"].side_effect = OSError("offline")
        self.assertEqual(("legacy", "legacy"), self.setup_models("", ""))
        self.assertIn("Live list unavailable", self.out.getvalue())

    def test_model_menu_and_shortcuts(self):
        g = self.g
        self.repl([":model", "1", "4", "2", "5", "3", "4", "q", ":exit"])
        self.assertTrue(g["RACE"] and g["AUTO"])
        self.assertEqual(("neon-c", "HELIUM-a"), (g["PLAN_MODEL"], g["WORKER_MODEL"]))
        self.assertNotIn("placeholder-key", self.cfg.read_text())
        self.repl([":planmodel other", ":worker fast", ":workermodel", ":exit"])
        self.assertEqual(("other", "fast"), (g["PLAN_MODEL"], g["WORKER_MODEL"]))
        self.assertIn("worker model: fast", self.out.getvalue())

    def test_model_menu_setup_and_provider(self):
        self.g["invoke_setup"] = mock.Mock()
        self.g["_providers"]()["asksage"]["key"] = "placeholder-key"
        self.repl([":model", "5", "6", "asksage", "", ":exit"])
        self.g["invoke_setup"].assert_called_once_with()
        self.assertEqual("asksage", self.g["PROVIDER"])


if __name__ == "__main__":
    unittest.main()
