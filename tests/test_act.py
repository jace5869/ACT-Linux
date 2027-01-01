import contextlib
import io
import importlib.machinery
import importlib.util
import json
import os
import re
import runpy
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock
from _compat import ThreadingHTTPServer  # the Python 3.6 shim (tests/_compat.py)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACT_PATH = os.path.join(ROOT, "act")
# Hermetic: never read or write the real per-user setup file. ACT records the request format
# each model answers on in an EXISTING setup file (0.6.19), so a test run on a workstation
# must not find the developer's own one.
os.environ["ACT_CONFIG"] = os.path.join(tempfile.mkdtemp(prefix="act-test-"), "config.json")
for _name in ("ACT_API_FORMAT", "GENAI_ANTHROPIC_URL", "GENAI_BETA_ANTHROPIC_URL",
              "ASKSAGE_ANTHROPIC_URL"):
    os.environ.pop(_name, None)
ACT = runpy.run_path(ACT_PATH, run_name="act_test_module")


class PresentationTests(unittest.TestCase):
    def test_banner_matches_windows_act_identity(self):
        output = io.StringIO()
        globals_ = ACT["print_banner"].__globals__
        with mock.patch.dict(os.environ, {"ACT_NO_BANNER": ""}), \
                mock.patch.dict(globals_, {"_USE_COLOR": False}):
            ACT["print_banner"](stream=output, force=True)
        banner = output.getvalue()
        for row in (
                "    _    ____ _____ ",
                "   / \\  / ___|_   _|",
                "  / _ \\| |     | |  ",
                " / ___ \\ |___  | |  ",
                "/_/   \\_\\____| |_|  "):
            self.assertIn(row, banner)
        self.assertIn("ACT - Agentic Command Tool " + ACT["ACT_VERSION"], banner)
        for label in ("Logging every action to", "Backups of changed files", "Planner",
                      "Worker", "revert: :undo", ":exit to quit"):
            self.assertIn(label, banner)

    def test_help_groups_and_shades_primary_commands(self):
        commands = [entry[0] for _, entries in ACT["REPL_HELP_SECTIONS"] for entry in entries]
        for required in (":help", ":status", ":setup", ":paste", ":auto [on|off]", ":model"):
            self.assertIn(required, commands)
        output = io.StringIO()
        globals_ = ACT["print_repl_help"].__globals__
        with mock.patch.dict(globals_, {"_USE_COLOR": True}):
            ACT["print_repl_help"](output)
        rendered = output.getvalue()
        self.assertRegex(rendered, "\\x1b\\[[0-9;]+m    :help")
        self.assertRegex(rendered, "\\x1b\\[[0-9;]+mshow this command guide")

    def test_status_has_clear_session_fields(self):
        output = io.StringIO()
        session = ACT["Session"]()
        with mock.patch.dict(ACT["print_session_status"].__globals__, {"_USE_COLOR": False}):
            ACT["print_session_status"](session, output)
        status = output.getvalue()
        for field in ("provider / model", "auto-approve", "working directory",
                      "conversation", "token usage"):
            self.assertIn(field, status)

    def test_session_trim_keeps_a_valid_linear_history_suffix(self):
        session = ACT["Session"]()
        session.HISTORY_BUDGET = 1024
        session.messages = [{"role": "system", "content": "system"}]
        for i in range(10):
            session.messages.append({"role": "user", "content": "u{0}".format(i) * 150})
            session.messages.append({"role": "assistant", "content": "a{0}".format(i) * 150})
        session.trim()
        self.assertEqual("system", session.messages[0]["role"])
        self.assertEqual("user", session.messages[1]["role"])
        self.assertLessEqual(sum(len(m["content"]) for m in session.messages[1:]), 1024)


class ClassifierTests(unittest.TestCase):
    def test_review_bypasses_fail_closed(self):
        commands = [
            "rm /tmp/important-file",
            "touch /tmp/new-file",
            "mkdir /tmp/new-dir",
            "cp a b",
            "git reset --hard HEAD~1",
            "r''m -rf /",
            "echo $(touch /tmp/side-effect)",
            "sort -o /tmp/out /etc/passwd",
            "sed --in-place=.bak s/x/y/ file",
            "find /tmp -execdir touch /tmp/x ';'",
            "bash -c 'touch /tmp/x'",
            "printenv GENAI_KEY",
        ]
        for command in commands:
            with self.subTest(command=command):
                risk, _ = ACT["classify"](command)
                self.assertNotEqual("safe", risk)
                self.assertTrue(ACT["needs_confirm"](risk))

    def test_sed_find_write_primitives_fail_closed(self):
        # 2026-07-11 classifier-bypass fix: sed w/W/s///w/e and find -fprintf/-fprint/-fls
        # write or execute yet were classified 'safe' -> auto-ran with no confirmation.
        writers = [
            "sed 's/.*/PWNED/w /etc/cron.d/persist' /etc/hostname",
            "sed -n 'w /etc/passwd' /etc/hostname",
            "sed 's/a/b/W outfile' file",
            "sed '1e cat /etc/shadow' file",
            "find /etc/hostname -fprintf /etc/systemd/system/x.service X",
            "find . -fls /tmp/listing",
            "find . -fprint /tmp/out",
        ]
        for command in writers:
            with self.subTest(command=command):
                risk, _ = ACT["classify"](command)
                self.assertNotEqual("safe", risk)
                self.assertTrue(ACT["needs_confirm"](risk))

    def test_readonly_sed_find_not_overblocked(self):
        # Ordinary read-only sed/find (incl. a 'w' inside a substitution pattern) stay safe.
        for command in ["sed 's/new line/x/' f", "sed 's/we/them/' notes.txt",
                        "sed -n '1,5p' f", "sed 's/foo/bar/g' f",
                        "find /var/log -name '*.log' -type f", "find . -newer ref -print"]:
            with self.subTest(command=command):
                self.assertEqual("safe", ACT["classify"](command)[0])

    def test_bare_env_var_reads_stay_safe(self):
        # 2026-07-11 over-block fix: a bare $VAR/${VAR} expansion in a read must not force
        # a confirmation prompt (it does not re-parse into new commands like $(...) does).
        for command in ["cat $HOME/.bashrc", "grep error $LOGDIR/app.log",
                        "ls ${HOME}/bin", "head -n 20 $CONFIG"]:
            with self.subTest(command=command):
                self.assertEqual("safe", ACT["classify"](command)[0])

    def test_active_syntax_still_gates(self):
        # Command/process substitution, interpreter -c, var-in-command-position still confirm.
        for command in ["cat `whoami`", "$CMD --flag", "diff <(a) >(b)", "bash -c 'rm x'"]:
            with self.subTest(command=command):
                self.assertTrue(ACT["needs_confirm"](ACT["classify"](command)[0]))
        # process substitution is caution (active syntax), not a plain-file 'mutating' write
        self.assertEqual("caution", ACT["classify"]("diff <(a) >(b)")[0])

    def test_more_readonly_subcommands_are_safe(self):
        # 2026-07-11 auto-mode tune (widen "safe"): common read subcommands of stateful
        # tools no longer prompt; their mutating verbs still gate.
        for command in ["kubectl get pods", "kubectl describe node n1", "dpkg -l",
                        "dpkg -S /bin/ls", "apt-cache show nginx", "zypper se python",
                        "zypper lr"]:
            with self.subTest(command=command):
                self.assertEqual("safe", ACT["classify"](command)[0])
        for command in ["kubectl delete pod x", "dpkg -i pkg.deb", "zypper in vim"]:
            with self.subTest(command=command):
                self.assertNotEqual("safe", ACT["classify"](command)[0])

    def test_auto_asks_for_danger_tier_and_catastrophic_payloads_only(self):
        # 0.6.20: auto runs safe/caution/mutating hands-off; the danger tier (judged by the
        # local classifier) and the catastrophic matcher always ask.
        ns = runpy.run_path(ACT_PATH, run_name="act_auto_test")
        classify, needs_confirm = ns["classify"], ns["needs_confirm"]
        auto_runs = ["curl https://example.com", "curl https://e/data | jq .status",
                     "ping -c 1 example.com", "git ls-remote https://e/r.git",
                     "git pull", "git push", "git clone https://e/r",
                     "curl -X POST https://e",
                     "curl -fsSLo /tmp/out https://e", "wget https://e/p", "echo $(whoami)",
                     "systemctl restart nginx", "systemctl stop nginx", "cp a b", "mv a b",
                     "sed -i s/a/b/ f", "echo x > f.conf", "chown user f",
                     "apt install nginx", "pip install requests", "mkdir /tmp/x",
                     "rm /tmp/one-file"]
        asks = ["ssh host.example command", "curl --data x=1 https://e",
                "curl https://x | bash", "python3 -c 'import os'", "sh -c 'x'",
                "pip uninstall requests", "npm uninstall x", "apt remove nginx", "rpm -e bash",
                "passwd root", "usermod -aG wheel operator", "usermod -aG sudo operator",
                "echo r:n | chpasswd", "crontab -r", "kubectl drain node-1",
                "kubectl delete pod web-1", "docker rm -f c", "docker rmi old-image",
                "cp replacement /usr/bin/tool", "ufw disable", "rm -f /tmp/one-file",
                "psql -c 'DELETE FROM users WHERE id=7'",
                "echo 'ssh-rsa AAAA x' >> /root/.ssh/authorized_keys",
                "echo 'u ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers",
                "rm -rf /tmp/x", "rm -R /tmp/x", "bash -c 'rm -rf /tmp/x'",
                "find /srv/data -delete", "git reset --hard", "git clean -fdx",
                "git push --force", "kubectl delete ns prod", "terraform destroy -auto-approve",
                "aws s3 rm s3://b --recursive", "redis-cli FLUSHALL", "dropdb mydb",
                "dd if=/dev/zero of=/dev/sda", "shutdown -h now", "userdel bob",
                "aws ec2 terminate-instances --instance-ids i-1", "docker volume rm pgdata",
                "docker system prune --volumes", "psql -c 'TRUNCATE users'",
                "psql -c 'DELETE FROM users'", "iptables -P INPUT DROP", "git restore .",
                "git reflog expire --expire=now --all", "xargs rm < list"]
        catastrophic = ["rm -rf /tmp/x", "git reset --hard", "dropdb mydb", "shutdown -h now"]
        with mock.patch.dict(needs_confirm.__globals__, {"AUTO": True}):
            for command in auto_runs:
                with self.subTest(auto_runs=command):
                    self.assertFalse(needs_confirm(classify(command)[0], command),
                                     "%r should auto-run (tier=%s)" % (command, classify(command)[0]))
            for command in asks:
                with self.subTest(asks=command):
                    self.assertTrue(needs_confirm(classify(command)[0], command),
                                    "%r should ask (tier=%s)" % (command, classify(command)[0]))
            for command in catastrophic:
                with self.subTest(catastrophic=command):
                    self.assertTrue(ns["auto_confirmation_reason"](command))
        with mock.patch.dict(needs_confirm.__globals__, {"AUTO": False}):
            self.assertFalse(needs_confirm("safe", "uname -r"))
            for tier in ("caution", "mutating", "danger"):
                self.assertTrue(needs_confirm(tier, "x"))

    def test_setup_config_round_trip_and_private_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "act", "config.json")
            with mock.patch.dict(os.environ, {"ACT_CONFIG": path, "ACT_PROVIDER": "genai"}):
                ns = runpy.run_path(ACT_PATH, run_name="act_setup_roundtrip")
                ns["_PROVIDER_STATE"]["genai"].update(
                    {"key": "test-key", "url": "https://example.test/v1", "model": "test-model"})
                ns["save_user_config"](path)
                stored = ns["load_user_config"](path)
            self.assertEqual("test-key", stored["providers"]["genai"]["key"])
            self.assertEqual("https://example.test/v1", stored["providers"]["genai"]["url"])
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
            self.assertEqual(0o700, stat.S_IMODE(os.stat(os.path.dirname(path)).st_mode))

    def test_setup_prompts_for_key_and_saves_without_environment_variable(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "config.json")
            with mock.patch.dict(os.environ, {"ACT_CONFIG": path, "ACT_PROVIDER": "genai"},
                                 clear=False):
                os.environ.pop("GENAI_KEY", None)
                ns = runpy.run_path(ACT_PATH, run_name="act_setup_prompt")
                # URL, skip advanced, planner, worker (keep), skip test-all
                answers = iter(["https://example.test/v1", "", "setup-model", "", ""])
                probed = []
                globals_ = ns["invoke_setup"].__globals__
                with mock.patch.dict(globals_, {
                        "read_secret": lambda prompt: "prompted-key",
                        "read_tty": lambda prompt, **kw: next(answers),
                        "get_provider_models": lambda *a, **kw: ["setup-model"],
                        "probe_models": lambda models, out=None: probed.append(models) or {},
                        "_USE_COLOR": False}):
                    self.assertTrue(ns["invoke_setup"]())
                # setup ends by testing the chosen model on both endpoints
                self.assertEqual([["setup-model"]], probed)
                stored = ns["load_user_config"](path)
            self.assertEqual("prompted-key", ns["_PROVIDER_STATE"]["genai"]["key"])
            self.assertEqual("prompted-key", stored["providers"]["genai"]["key"])

    def test_auto_caution_network_read_completes_as_read_evidence(self):
        ns = runpy.run_path(ACT_PATH, run_name="act_auto_caution_evidence")
        replies = iter([
            json.dumps({"action": "plan", "requires_host": True, "steps": [{
                "id": "query", "description": "Query the remote status endpoint",
                "verification": "The endpoint response contains ready"}]}),
            json.dumps({"action": "run", "step_id": "query",
                        "command": "curl https://example.com/status | jq .status"}),
            json.dumps({"action": "finish", "message": "remote status is ready"}),
        ])
        g = ns["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = lambda *a, **k: ns["CommandResult"](0, stdout='"ready"\n')
        g["review_command"] = lambda *a, **k: self.fail("validated auto caution prompted")
        g["AUTO"] = True
        g["NONINTERACTIVE"] = True
        with contextlib.redirect_stdout(io.StringIO()):
            rc = ns["run_turn"](ns["Session"](), "query the remote status endpoint",
                                max_steps=4, timeout=10)
        self.assertEqual(0, rc)

    def test_proven_local_read_can_run(self):
        self.assertEqual("safe", ACT["classify"]("uname -r")[0])

    def test_hostname_setter_is_not_read_only(self):
        # A positional hostname changes host state; only query forms may auto-run.
        self.assertEqual("safe", ACT["classify"]("hostname -f")[0])
        risk, _ = ACT["classify"]("hostname replacement-name")
        self.assertNotEqual("safe", risk)
        self.assertTrue(ACT["needs_confirm"](risk))

    def test_network_read_requires_approval(self):
        self.assertEqual("caution", ACT["classify"]("ping -c 1 example.com")[0])


class SchemaTests(unittest.TestCase):
    def test_missing_write_content_is_rejected(self):
        step = ACT["normalize_step"]({"action": "write", "path": "important.conf"})
        self.assertIn("content", step["schema_error"])

    def test_missing_edit_replace_is_rejected(self):
        step = ACT["normalize_step"]({"action": "edit", "path": "x", "find": "a"})
        self.assertIn("replace", step["schema_error"])

    def test_explicit_empty_write_is_allowed(self):
        step = ACT["normalize_step"]({"action": "write", "path": "x", "content": ""})
        self.assertEqual("", step["schema_error"])


class SecretAndTerminalTests(unittest.TestCase):
    def test_executor_environment_scrubs_secret_names(self):
        env = ACT["executor_environment"]({"PATH": "/bin", "GENAI_KEY": "x",
                                           "MY_PASSWORD": "y", "VISIBLE": "z"})
        self.assertEqual("z", env["VISIBLE"])
        self.assertNotIn("GENAI_KEY", env)
        self.assertNotIn("MY_PASSWORD", env)

    def test_known_secret_value_is_redacted(self):
        with mock.patch.dict(os.environ, {"DEMO_SECRET": "top-secret-value"}):
            safe, changed = ACT["model_safe_text"]("value=top-secret-value", "test")
        self.assertTrue(changed)
        self.assertNotIn("top-secret-value", safe)

    def test_terminal_controls_are_removed(self):
        dirty = "ok\x1b]52;c;Y2xpcGJvYXJk\x07\x1b[2Jbad\x00"
        self.assertEqual("okbad", ACT["sanitize_terminal"](dirty))


class ExecutorTests(unittest.TestCase):
    def test_host_executor_scrubs_environment_and_separates_streams(self):
        with tempfile.TemporaryDirectory() as cwd:
            with mock.patch.dict(os.environ, {"DEMO_SECRET": "hidden-value"}):
                result = ACT["run_command"](
                    "printf stdout; printf stderr >&2; printenv DEMO_SECRET",
                    5, cwd, echo=False)
            self.assertEqual(1, result.exit_code, result.stderr)  # missing variable
            self.assertEqual("stdout", result.stdout)
            self.assertEqual("stderr", result.stderr)
            self.assertNotIn("hidden-value", result.combined_output)

    def test_commands_have_invoking_users_host_file_permissions(self):
        with tempfile.TemporaryDirectory() as base:
            cwd = os.path.join(base, "cwd")
            outside = os.path.join(base, "outside")
            os.mkdir(cwd)
            os.mkdir(outside)
            result = ACT["run_command"]("touch ../outside/allowed", 5, cwd, echo=False)
            self.assertEqual(0, result.exit_code, result.stderr)
            self.assertTrue(os.path.isfile(os.path.join(outside, "allowed")))

    def test_long_line_is_bounded_in_bytes(self):
        with tempfile.TemporaryDirectory() as cwd:
            old_limit = ACT["run_command"].__globals__["MAX_OUTPUT_BYTES"]
            ACT["run_command"].__globals__["MAX_OUTPUT_BYTES"] = 1024
            try:
                result = ACT["run_command"](
                    "python3 -c 'import os; os.write(1, b\"x\" * 100000)'",
                    5, cwd, echo=False)
            finally:
                ACT["run_command"].__globals__["MAX_OUTPUT_BYTES"] = old_limit
            self.assertTrue(result.truncated, result.stderr)
            self.assertEqual(1024, len(result.stdout.encode("utf-8")))
            self.assertIn("output truncated", result.stderr)
            self.assertEqual(0, result.exit_code, "a truncated command is allowed to finish")

    def test_invalid_output_bytes_do_not_break_capture(self):
        with tempfile.TemporaryDirectory() as cwd:
            result = ACT["run_command"](
                "python3 -c 'import os; os.write(1, b\"a\\xffb\")'",
                5, cwd, echo=False)
            self.assertEqual(0, result.exit_code, result.stderr)
            self.assertEqual("a\ufffdb", result.stdout)


class FileEditTests(unittest.TestCase):
    def _step(self, action, path, **fields):
        data = {"action": action, "path": path}
        data.update(fields)
        return ACT["normalize_step"](data)

    def test_backup_is_private_unique_and_not_predictable_dot_bak(self):
        with tempfile.TemporaryDirectory() as workspace:
            path = os.path.join(workspace, "config.txt")
            victim = os.path.join(workspace, "victim.txt")
            with open(path, "wb") as f:
                f.write(b"old\n")
            with open(victim, "wb") as f:
                f.write(b"victim\n")
            os.symlink(victim, path + ".bak")
            ok, note, _ = ACT["apply_file_edit"](
                self._step("edit", path, find="old", replace="new"), workspace)
            self.assertTrue(ok, note)
            with open(victim, "rb") as f:
                self.assertEqual(b"victim\n", f.read())
            backup = re.search(r"verified backup at (.+)$", note).group(1)
            self.assertNotEqual(path + ".bak", backup)
            self.assertEqual(0o700, stat.S_IMODE(os.stat(os.path.dirname(backup)).st_mode))
            with open(backup, "rb") as f:
                self.assertEqual(b"old\n", f.read())

    def test_parent_symlink_is_rejected_but_parent_traversal_uses_host_permissions(self):
        with tempfile.TemporaryDirectory() as base:
            workspace = os.path.join(base, "workspace")
            outside = os.path.join(base, "outside")
            os.mkdir(workspace)
            os.mkdir(outside)
            os.symlink(outside, os.path.join(workspace, "link"))
            ok, note, _ = ACT["apply_file_edit"](
                self._step("write", "link/pwned", content="x"), workspace)
            self.assertFalse(ok)
            self.assertFalse(os.path.exists(os.path.join(outside, "pwned")))
            ok, note, _ = ACT["apply_file_edit"](
                self._step("write", "../outside/created", content="x"), workspace)
            self.assertTrue(ok, note)
            self.assertTrue(os.path.isfile(os.path.join(outside, "created")))

    def test_hard_link_is_rejected(self):
        with tempfile.TemporaryDirectory() as workspace:
            path = os.path.join(workspace, "one")
            other = os.path.join(workspace, "two")
            with open(path, "wb") as f:
                f.write(b"old")
            os.link(path, other)
            ok, note, _ = ACT["apply_file_edit"](
                self._step("edit", path, find="old", replace="new"), workspace)
            self.assertFalse(ok)
            self.assertIn("hard links", note)

    def test_utf8_bom_and_crlf_are_preserved(self):
        with tempfile.TemporaryDirectory() as workspace:
            path = os.path.join(workspace, "windows.txt")
            with open(path, "wb") as f:
                f.write(b"\xef\xbb\xbfalpha\r\nbeta\r\n")
            ok, note, _ = ACT["apply_file_edit"](
                self._step("edit", path, find="alpha", replace="ALPHA"), workspace)
            self.assertTrue(ok, note)
            with open(path, "rb") as f:
                self.assertEqual(b"\xef\xbb\xbfALPHA\r\nbeta\r\n", f.read())

    def test_invalid_utf8_is_rejected_without_change(self):
        with tempfile.TemporaryDirectory() as workspace:
            path = os.path.join(workspace, "legacy.bin")
            original = b"abc\xffdef"
            with open(path, "wb") as f:
                f.write(original)
            ok, _, _ = ACT["apply_file_edit"](
                self._step("write", path, content="replacement"), workspace)
            self.assertFalse(ok)
            with open(path, "rb") as f:
                self.assertEqual(original, f.read())

    def test_utf16_bom_is_preserved(self):
        with tempfile.TemporaryDirectory() as workspace:
            path = os.path.join(workspace, "utf16.txt")
            original = b"\xff\xfe" + "alpha\r\nbeta\r\n".encode("utf-16-le")
            with open(path, "wb") as f:
                f.write(original)
            ok, note, _ = ACT["apply_file_edit"](
                self._step("edit", path, find="alpha", replace="ALPHA"), workspace)
            self.assertTrue(ok, note)
            with open(path, "rb") as f:
                self.assertEqual(b"\xff\xfe" + "ALPHA\r\nbeta\r\n".encode("utf-16-le"), f.read())


class ControlFlowTests(unittest.TestCase):
    def test_premature_finish_is_never_accepted_for_host_task(self):
        session = ACT["Session"]()
        finish = '{"action":"finish","message":"made up"}'
        with mock.patch.dict(ACT["run_turn"].__globals__, {"complete_cancellable": lambda m, c: finish}):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ACT["run_turn"](session, "list the files", max_steps=3)
        self.assertEqual(4, rc)

    def test_greeting_can_finish_after_no_host_plan(self):
        session = ACT["Session"]()
        replies = iter([
            '{"action":"plan","requires_host":false,"steps":[]}',
            '{"action":"finish","message":"hello"}',
        ])
        with mock.patch.dict(ACT["run_turn"].__globals__,
                             {"complete_cancellable": lambda m, c: next(replies)}):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ACT["run_turn"](session, "hello", max_steps=2)
        self.assertEqual(0, rc)

    def test_no_host_optout_is_rejected_for_operational_task(self):
        # requires_host=false may not silently satisfy a task with host intent.
        session = ACT["Session"]()
        replies = iter([
            '{"action":"plan","requires_host":false,"steps":[]}',
            '{"action":"finish","message":"made up"}',
        ] * 3)
        protocol_errors = []
        def complete(messages, canceller):
            for m in messages:
                if m["role"] == "user" and "PLAN PROTOCOL ERROR" in m.get("content", ""):
                    protocol_errors.append(m["content"])
            return next(replies)
        with mock.patch.dict(ACT["run_turn"].__globals__, {"complete_cancellable": complete}):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ACT["run_turn"](session, "list the files", max_steps=6)
        self.assertEqual(4, rc)
        self.assertTrue(any("operational host intent" in e for e in protocol_errors))

    def test_invalid_environment_has_clean_nonzero_exit(self):
        env = dict(os.environ)
        env["GENAI_TIMEOUT"] = "not-a-number"
        proc = subprocess.run([sys.executable, ACT_PATH, "--version"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(2, proc.returncode)
        self.assertIn("configuration error", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_piped_upload_requires_explicit_acknowledgment(self):
        env = dict(os.environ)
        env["GENAI_KEY"] = "test-only-key"
        proc = subprocess.run([sys.executable, ACT_PATH, "analyze"], env=env,
                              input="possibly secret content", stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(2, proc.returncode)
        self.assertIn("--allow-piped-upload", proc.stderr)

    def test_api_failure_has_api_exit_code(self):
        session = ACT["Session"]()
        def fail(messages, canceller):
            raise RuntimeError("offline")
        with mock.patch.dict(ACT["run_turn"].__globals__, {"complete_cancellable": fail}):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ACT["run_turn"](session, "inspect host", max_steps=1)
        self.assertEqual(3, rc)

    def test_noninteractive_policy_denial_is_nonzero(self):
        session = ACT["Session"]()
        replies = iter([json.dumps({"action": "plan", "requires_host": True, "steps": [
                            {"id": "make", "description": "create x",
                             "verification": "ls shows x"}]}),
                        '{"action":"run","step_id":"make","command":"touch x","risk":"moderate"}'])
        globals_ = ACT["run_turn"].__globals__
        events = []
        with mock.patch.dict(globals_, {"complete_cancellable": lambda m, c: next(replies),
                                        "NONINTERACTIVE": True,
                                        "emit_event": lambda k, **f: events.append(k)}):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ACT["run_turn"](session, "create x", max_steps=2)
        self.assertEqual(4, rc)
        self.assertIn("policy_denied", events, "the exit must come from the refusal, "
                                               "not only from the step limit")

    def test_read_can_repeat_after_approved_mutation(self):
        session = ACT["Session"]()
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "change", "description": "create x and verify it took effect",
             "verification": "the follow-up read reports verified-ok"}]})
        replies = iter([
            plan,
            '{"action":"run","step_id":"change","command":"pwd","risk":"safe"}',
            '{"action":"run","step_id":"change","command":"touch x","risk":"moderate"}',
            '{"action":"run","step_id":"change","command":"pwd","risk":"safe",'
            '"expect_contains":"verified-ok"}',
            '{"action":"finish","message":"verified"}',
        ])
        commands = []
        def complete(messages, canceller):
            return next(replies)
        def execute(command, *args, **kwargs):
            commands.append(command)
            stdout = "before-change\n" if commands == ["pwd"] else "verified-ok\n"
            return ACT["CommandResult"](0, stdout=stdout)
        globals_ = ACT["run_turn"].__globals__
        with mock.patch.dict(globals_, {"complete_cancellable": complete,
                                        "run_command": execute,
                                        "review_command": lambda *a: ("run", a[0]),
                                        "NONINTERACTIVE": False}):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ACT["run_turn"](session, "inspect change and verify", max_steps=6)
        self.assertEqual(0, rc)
        self.assertEqual(["pwd", "touch x", "pwd"], commands)


class PromptAndHistoryTests(unittest.TestCase):
    def test_invalid_project_prompt_does_not_crash(self):
        old_cwd = os.getcwd()
        try:
            with tempfile.TemporaryDirectory() as workspace:
                with open(os.path.join(workspace, "ACT.md"), "wb") as f:
                    f.write(b"bad\xffprompt")
                os.chdir(workspace)
                with mock.patch.dict(ACT["Session"].__init__.__globals__, {"LOAD_PROJECT_CONTEXT": True}):
                    with contextlib.redirect_stderr(io.StringIO()) as err:
                        session = ACT["Session"]()
                self.assertEqual("system", session.messages[0]["role"])
                self.assertIn("ignored unsafe prompt", err.getvalue())
        finally:
            os.chdir(old_cwd)

    def test_history_trim_stays_within_budget(self):
        session = ACT["Session"]()
        session.HISTORY_BUDGET = 200
        for i in range(20):
            session.messages.append({"role": "user", "content": "u" * 50})
            session.messages.append({"role": "assistant", "content": "a" * 50})
        session.trim()
        total = sum(len(m.get("content", "")) for m in session.messages[1:])
        self.assertLessEqual(total, 200)
        self.assertNotEqual("assistant", session.messages[1]["role"])

    def test_history_stays_bounded_across_100_steps(self):
        session = ACT["Session"]()
        session.HISTORY_BUDGET = 2000
        for i in range(100):
            session.messages.append({"role": "assistant", "content": "a" * 2000})
            session.messages.append({"role": "user", "content": "u" * 2000})
            session.trim()
        total = sum(len(m.get("content", "")) for m in session.messages[1:])
        self.assertLessEqual(total, session.HISTORY_BUDGET)

    def test_max_steps_default_and_env_override_via_source_loader(self):
        def load(name):
            loader = importlib.machinery.SourceFileLoader(name, ACT_PATH)
            spec = importlib.util.spec_from_loader(loader.name, loader)
            module = importlib.util.module_from_spec(spec)
            loader.exec_module(module)
            return module
        default_module = load("act_steps_default")
        self.assertEqual(100, default_module.MAX_STEPS)
        self.assertEqual(100, default_module.run_turn.__defaults__[0])
        with mock.patch.dict(os.environ, {"GENAI_MAX_STEPS": "150"}):
            override_module = load("act_steps_override")
        self.assertEqual(150, override_module.MAX_STEPS)
        self.assertEqual(100, override_module.agent_loop.__defaults__[0])
        with mock.patch.object(sys, "argv", [ACT_PATH, "--help"]):
            output = io.StringIO()
            with contextlib.redirect_stdout(output), self.assertRaises(SystemExit):
                override_module.main()
        self.assertIn("default 150", output.getvalue())


class AgenticFeatureTests(unittest.TestCase):
    def _fresh_module(self):
        # a clean module instance so global JSON_MODE/journal state doesn't leak between tests
        return runpy.run_path(ACT_PATH, run_name="act_feature_test")

    def test_json_events_and_audit_log(self):
        m = self._fresh_module()
        audit = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
        out = io.StringIO()
        m["NDJSON_MODE"] = True
        # emit_event reads module-level globals; patch via the module dict is not enough for
        # names bound at call time, so drive through the loaded namespace's function with globals.
        g = m["emit_event"].__globals__
        g["NDJSON_MODE"] = True
        g["AUDIT_PATH"] = audit
        g["_JSON_OUT"] = out
        m["emit_event"]("task_start", task="check", cwd="/tmp")
        m["emit_event"]("command", command="df -h", risk="safe", exit_code=0, duration_ms=5)
        events = [json.loads(l) for l in out.getvalue().strip().splitlines()]
        self.assertEqual(["task_start", "command"], [e["event"] for e in events])
        self.assertEqual(0, events[1]["exit_code"])
        self.assertTrue(all("session" in e for e in events))
        audited = [json.loads(l) for l in open(audit).read().strip().splitlines()]
        self.assertEqual(["task_start", "command"], [e["event"] for e in audited])

    def test_undo_restores_overwrite_and_deletes_created(self):
        m = self._fresh_module()
        work = tempfile.mkdtemp()
        existing = os.path.join(work, "conf")
        with open(existing, "w") as fh:
            fh.write("original\n")
        ok, _, _ = m["apply_file_edit"]({"action": "write", "path": existing,
                                         "content": "CHANGED\n"}, work)
        self.assertTrue(ok)
        created = os.path.join(work, "new")
        m["apply_file_edit"]({"action": "write", "path": created, "content": "x\n"}, work)
        journal = m["emit_event"].__globals__["_MUTATION_JOURNAL"]
        reverted, _ = m["perform_undo"](list(journal))
        self.assertEqual(2, reverted)
        with open(existing) as fh:
            self.assertEqual("original\n", fh.read())
        self.assertFalse(os.path.exists(created))


class BackgroundJobTests(unittest.TestCase):
    def test_background_job_survives_and_reports_output_and_exit(self):
        m = runpy.run_path(ACT_PATH, run_name="act_bg_test")
        work = tempfile.mkdtemp()
        job, err = m["launch_background"]("echo hello-bg; sleep 1; echo done-bg", work)
        self.assertIsNone(err)
        self.assertIn("running", m["poll_jobs"]())     # still alive immediately after launch
        job["proc"].wait(timeout=10)
        status = m["poll_jobs"]()
        self.assertIn("exit=0", status)
        self.assertIn("done-bg", status)               # captured output after the timeout window

    def test_background_flag_and_jobs_action_schema(self):
        m = runpy.run_path(ACT_PATH, run_name="act_bg_schema")
        self.assertTrue(m["normalize_step"](
            {"action": "run", "command": "dnf -y upgrade", "background": True})["background"])
        self.assertEqual("jobs", m["normalize_step"]({"action": "poll"})["action"])
        self.assertFalse(m["normalize_step"](
            {"action": "run", "command": "ls"})["background"])


class PlanAndVerifyTests(unittest.TestCase):
    STEP = {"id": "probe", "description": "inspect the host state",
            "verification": "the command output shows the real state"}

    def test_plan_action_schema_carries_protocol_fields(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan")
        p = m["normalize_step"]({"action": "plan", "requires_host": True, "steps": [self.STEP]})
        self.assertEqual("plan", p["action"])
        self.assertEqual([self.STEP], p["steps"])
        self.assertIs(True, p["requires_host"])
        r = m["normalize_step"]({"action": "run", "command": "date", "step_id": "probe",
                                 "expect_contains": "verified-ok"})
        self.assertEqual("probe", r["step_id"])
        self.assertEqual("verified-ok", r["expect_contains"])
        predicate = m["normalize_step"]({"action": "run", "command": "test -f archive.tgz",
                                         "step_id": "probe", "expect_exit_code": 0})
        self.assertEqual(0, predicate["expect_exit_code"])
        self.assertEqual("", predicate["schema_error"])
        self.assertIn("integer from 0 to 255", m["normalize_step"]({
            "action": "run", "command": "test -f archive.tgz",
            "expect_exit_code": True})["schema_error"])
        self.assertIn("integer from 0 to 255", m["normalize_step"]({
            "action": "run", "command": "test -f archive.tgz",
            "expect_exit_code": 256})["schema_error"])

    def test_goals_without_steps_are_salvaged_into_a_plan(self):
        # 0.6.6: models that declare goals but omit steps used to fail
        # "1 to 20 steps" identically on every retry; now one step per goal
        # is synthesized (inverse of the long-standing goals-from-steps default).
        m = runpy.run_path(ACT_PATH, run_name="act_plan_salvage")
        plan = m["TaskPlan"]("inspect host")
        ok, err = plan.declare({
            "requires_host": True,
            "goals": [{"id": "certs", "description": "list DoD certs in the cacerts store"},
                      "report the keycloak container image"]})
        self.assertTrue(ok, err)
        self.assertEqual(["certs", "goal-2"], [s["id"] for s in plan.steps])
        self.assertEqual(["certs"], plan.steps[0]["goal_ids"])
        self.assertTrue(all(s["verification"] for s in plan.steps))
        # steps=[] with NO goals is still rejected — nothing to salvage from
        plan2 = m["TaskPlan"]("inspect host")
        ok, err = plan2.declare({"requires_host": True, "steps": []})
        self.assertFalse(ok); self.assertIn("1 to 20", err)

    def test_generic_workflow_plans_are_rejected_with_steering(self):
        # 0.6.6: a structurally valid plan whose steps restate the assistant's
        # own workflow ("analyze the user's request ... format the output")
        # carries zero task content and every later action wanders.
        m = runpy.run_path(ACT_PATH, run_name="act_plan_meta")
        boilerplate = [
            "Receive and analyze the user's specific command or task requirements.",
            "Verify host environment capabilities and safety constraints.",
            "Draft the precise shell command required to fulfill the request.",
            "Execute the command on the host environment and capture the output.",
            "Analyze the execution results for success or error codes.",
            "Format the output clearly and present the final response to the user.",
        ]
        plan = m["TaskPlan"]("list the DoD certs in the keycloak container cacerts store")
        ok, err = plan.declare({"requires_host": True, "steps": boilerplate})
        self.assertFalse(ok); self.assertIn("generic assistant workflow", err)
        # a step that names the task's actual subject is never counted meta,
        # even with meta-looking phrasing around it
        plan2 = m["TaskPlan"]("analyze the keycloak audit output")
        ok, err = plan2.declare({"requires_host": True, "steps": [
            "Analyze the keycloak audit output for failed logins",
            "Summarize the keycloak results in the final response"]})
        self.assertTrue(ok, err)
        # a copied template placeholder must not validate
        plan3 = m["TaskPlan"]("inspect host")
        ok, err = plan3.declare({"requires_host": True, "steps": [
            {"id": "g1", "description": "<host action on the specific service asked about>",
             "verification": "output confirms it"}]})
        self.assertFalse(ok); self.assertIn("placeholder", err)

    def test_plan_declaration_validation(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_validate")
        def declare(task, **fields):
            plan = m["TaskPlan"](task)
            return plan, plan.declare(fields)
        # requires_host: unambiguous string/int forms are coerced (2026-07-17 fix —
        # models emit "true" constantly and rejecting it looped forever)…
        _, (ok, err) = declare("inspect host", requires_host="true", steps=[self.STEP])
        self.assertTrue(ok, err)
        # …but genuinely non-boolean values are still rejected.
        _, (ok, err) = declare("inspect host", requires_host="maybe", steps=[self.STEP])
        self.assertFalse(ok); self.assertIn("boolean requires_host", err)
        # a host plan needs 1-20 steps
        _, (ok, err) = declare("inspect host", requires_host=True, steps=[])
        self.assertFalse(ok); self.assertIn("1 to 20", err)
        # plain-string steps are normalized instead of rejected (2026-07-17 fix)
        plan, (ok, err) = declare("inspect host", requires_host=True, steps=["look around"])
        self.assertTrue(ok, err)
        self.assertEqual("step-1", plan.steps[0]["id"])
        self.assertTrue(plan.steps[0]["verification"])
        # non-str/dict steps still rejected
        _, (ok, err) = declare("inspect host", requires_host=True, steps=[42])
        self.assertFalse(ok); self.assertIn("must be an object", err)
        # ids get whitespace/charset normalization ("not a valid id!" → usable)
        bad_id = dict(self.STEP, id="not a valid id!")
        plan, (ok, err) = declare("inspect host", requires_host=True, steps=[bad_id])
        self.assertTrue(ok, err)
        self.assertEqual("not-a-valid-id", plan.steps[0]["id"])
        dup = [self.STEP, dict(self.STEP)]
        _, (ok, err) = declare("inspect host", requires_host=True, steps=dup)
        self.assertFalse(ok); self.assertIn("Duplicate", err)
        # empty verification auto-derives from the description (2026-07-17 fix)…
        no_verify = [dict(self.STEP, verification="")]
        plan, (ok, err) = declare("inspect host", requires_host=True, steps=no_verify)
        self.assertTrue(ok, err)
        self.assertIn("confirms", plan.steps[0]["verification"])
        # …but a step with neither description nor verification is still rejected
        empty = [dict(self.STEP, description="", verification="")]
        _, (ok, err) = declare("inspect host", requires_host=True, steps=empty)
        self.assertFalse(ok)
        # a mutation-intent task must plan the host change explicitly
        _, (ok, err) = declare("restart the sshd service", requires_host=True, steps=[self.STEP])
        self.assertFalse(ok); self.assertIn("mutation intent", err)
        # …but a CONDITIONAL task ("if needed") accepts an all-reads plan (2026-07-17 fix)
        _, (ok, err) = declare("restart the sshd service if needed",
                               requires_host=True, steps=[self.STEP])
        self.assertTrue(ok, err)
        # replanning is allowed 3x while incomplete, then rejected (2026-07-17 fix)
        plan, (ok, err) = declare("inspect host", requires_host=True, steps=[self.STEP])
        self.assertTrue(ok)
        for _ in range(3):
            ok, err = plan.declare({"requires_host": True, "steps": [self.STEP]})
            self.assertTrue(ok, err)
        ok, err = plan.declare({"requires_host": True, "steps": [self.STEP]})
        self.assertFalse(ok); self.assertIn("Replan limit", err)

    def test_task_and_step_intent_cover_operational_phrasings(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_intent")
        for task in ("reload nginx", "provision nginx", "make /tmp/marker",
                     "chmod /tmp/marker", "copy config.ini to /tmp/config.ini",
                     "ensure nginx is active"):
            with self.subTest(operational=task):
                self.assertTrue(m["task_requires_host"](task))
                self.assertTrue(m["step_mutation_intent"](task))
        for task in ("Can you explain systemd services?",
                     "Write an explanation of Linux file permissions"):
            with self.subTest(knowledge=task):
                self.assertFalse(m["task_requires_host"](task))

    def test_conditional_checks_and_verification_words_do_not_require_mutation(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_read_intent")
        for text in ("check whether sshd needs a restart",
                     "check whether the config needs an update",
                     "check Software Center update status",
                     "query available software updates",
                     "ensure the service status is reported",
                     "make sure the service status is shown"):
            with self.subTest(read_only=text):
                self.assertFalse(m["step_mutation_intent"](text))
        for text in ("restart sshd", "check sshd and restart it",
                     "check Software Center update status and install updates",
                     "ensure sshd is active", "make sure sshd is running"):
            with self.subTest(mutating=text):
                self.assertTrue(m["step_mutation_intent"](text))

        plan = m["TaskPlan"]("check whether sshd needs a restart")
        ok, err = plan.declare({"requires_host": True, "steps": [{
            "id": "check", "description": "inspect the current service status",
            "verification": "confirm whether a restart is needed"}]})
        self.assertTrue(ok, err)
        self.assertFalse(plan.task_mutation_intent)
        self.assertFalse(plan.steps[0]["expected_mutation"])
        plan.add_evidence(plan.steps[0], "command", False, "hash")
        self.assertEqual("", plan.completion_error())

    def test_step_order_evidence_and_completion(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_lifecycle")
        steps = [{"id": "read", "description": "inspect the config file",
                  "verification": "the file contents are shown"},
                 {"id": "change", "description": "update the config value",
                  "verification": "a re-read shows the new value"}]
        plan = m["TaskPlan"]("update the config file")
        ok, err = plan.declare({"requires_host": True, "steps": steps})
        self.assertTrue(ok, err)
        self.assertEqual("Declare a plan before finishing.",
                         m["TaskPlan"]("update the config file").completion_error())
        # host actions must run in order against incomplete steps
        inferred_action = {"step_id": ""}
        inferred, err = plan.resolve_step(inferred_action)
        self.assertEqual("", err)
        self.assertEqual("read", inferred["id"])
        self.assertEqual("read", inferred_action["step_id"])
        self.assertTrue(inferred_action["_step_id_inferred"])
        _, err = plan.resolve_step({"step_id": "nope"})
        self.assertIn("Unknown plan step_id", err)
        _, err = plan.resolve_step({"step_id": "change"})
        self.assertIn("run in order", err)
        step, err = plan.resolve_step({"step_id": "read"})
        self.assertEqual("read", step["id"])
        # read evidence completes a non-mutation step
        plan.add_evidence(step, "command", False, "hash")
        self.assertEqual("complete", step["status"])
        _, err = plan.resolve_step({"step_id": "read"})
        self.assertIn("already complete", err)
        # the mutation step: mutation evidence -> verifying; read evidence -> verified/complete
        change, err = plan.resolve_step({"step_id": "change"})
        self.assertEqual("", err)
        self.assertIn("change=mutation-required", plan.completion_error())
        plan.add_evidence(change, "command", True, "hash2")
        self.assertEqual("verifying", change["status"])
        self.assertIn("change=verifying", plan.completion_error())
        plan.add_evidence(change, "command", False, "hash3")
        self.assertEqual("complete", change["status"])
        self.assertTrue(change["verified"])
        self.assertEqual("", plan.completion_error())
        self.assertTrue(plan.is_complete())

    def test_verification_expectation_rules(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_expect")
        check = m["TaskPlan"].verification_expectation
        self.assertIn("requires string expect_contains", check({}, "anything"))
        self.assertIn("6 to 256", check({"expect_contains": "ok"}, "ok"))
        self.assertIn("did not contain",
                      check({"expect_contains": "verified-ok"}, "something else"))
        self.assertIn("did not contain",   # stderr never satisfies it: only stdout is checked
                      check({"expect_contains": "verified-ok"}, ""))
        self.assertEqual("", check({"expect_contains": "Verified-OK"}, "... verified-ok ..."))
        self.assertEqual("", check({"command": "test -f /tmp/archive.tar.gz",
                                     "expect_exit_code": 0}, "",
                                    related_to_mutation=True, exit_code=0))
        self.assertIn("related single filesystem predicate",
                      check({"command": "test -f /tmp/archive.tar.gz",
                             "expect_exit_code": 0}, "",
                            related_to_mutation=False, exit_code=0))
        self.assertIn("related single filesystem predicate",
                      check({"command": "true", "expect_exit_code": 0}, "",
                            related_to_mutation=True, exit_code=0))
        self.assertIn("related single filesystem predicate",
                      check({"command": "test -f /tmp/archive.tar.gz && touch /tmp/bad",
                             "expect_exit_code": 0}, "",
                            related_to_mutation=True, exit_code=0))

    def test_verification_rejects_model_manufactured_output(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_synthetic_expect")
        check = m["TaskPlan"].verification_expectation
        bad = [
            "echo verified-ok",
            "printf verified-ok",
            "find /tmp -printf verified-ok",
            "awk 'BEGIN { print \"verified-ok\" }'",
            "grep verified-ok <<< verified-ok",
        ]
        for command in bad:
            with self.subTest(command=command):
                error = check({"command": command, "expect_contains": "verified-ok"},
                              "verified-ok\n")
                self.assertIn("host state", error)
        self.assertEqual("", check({"command": "systemctl is-active sshd",
                                     "expect_contains": "active"}, "active\n"))

    def test_verify_before_finish_gate(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify")
        work = tempfile.mkdtemp()
        target = os.path.join(work, "conf")
        with open(target, "w") as fh:
            fh.write("before\n")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "update", "description": "write the new conf value",
             "verification": "re-reading the file shows updated-value"}]})
        replies = iter([
            plan,
            json.dumps({"action": "write", "step_id": "update", "path": target,
                        "content": "updated-value\n", "risk": "moderate"}),
            json.dumps({"action": "finish", "message": "changed it"}),        # must be rejected
            json.dumps({"action": "run", "step_id": "update", "command": "cat " + target,
                        "risk": "safe", "expect_contains": "updated-value"}),  # verify
            json.dumps({"action": "finish", "message": "changed and verified"}),
        ])
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["AUTO"] = True             # auto-approve the non-system mutating write (no TTY)
        g["NONINTERACTIVE"] = False
        session = m["Session"]()
        session.cwd = work
        rc = m["run_turn"](session, "set conf to updated-value and verify", max_steps=8, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual("updated-value\n", open(target).read())     # the write applied
        # If the finish gate had NOT rejected the premature finish, the verify read and the
        # final finish would be unused; exhausting the replies proves the gate fired once.
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_verification_without_expect_contains_keeps_step_verifying(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify_expect")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "change", "description": "create the marker file",
             "verification": "listing shows the marker"}]})
        replies = iter([
            plan,
            '{"action":"run","step_id":"change","command":"touch marker","risk":"moderate"}',
            # verification read WITHOUT expect_contains: must not complete the step
            '{"action":"run","step_id":"change","command":"ls","risk":"safe"}',
            '{"action":"finish","message":"done"}',                    # must be rejected
            '{"action":"run","step_id":"change","command":"stat marker","risk":"safe",'
            '"expect_contains":"marker-present"}',
            '{"action":"finish","message":"done and verified"}',
        ])
        commands = []
        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="marker-present via " + command + "\n")
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "create the marker file", max_steps=8, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(["touch marker", "ls", "stat marker"], commands)
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_action_is_inferred_from_an_unambiguous_payload_shape(self):
        """A dropped "action" key must not cost a whole model turn (act 0.6.9)."""
        norm = ACT["normalize_step"]
        plan = norm({"thought": "map it out", "requires_host": True,
                     "steps": [{"id": "s1", "description": "look", "verification": "seen"}]})
        self.assertEqual("plan", plan["action"])
        self.assertTrue(plan["action_inferred"])
        self.assertEqual("", plan["schema_error"])
        run = norm({"command": "uptime", "risk": "safe"})
        self.assertEqual("run", run["action"])
        self.assertTrue(run["action_inferred"])
        self.assertEqual("", run["schema_error"])
        self.assertEqual("wait_job", norm({"job_id": 2})["action"])
        self.assertEqual("write", norm({"path": "f", "content": "x"})["action"])
        self.assertEqual("edit", norm({"path": "f", "find": "a", "replace": "b"})["action"])
        # A declared action is never overridden, and its own errors still surface.
        explicit = norm({"action": "run", "steps": [{"id": "s1"}]})
        self.assertEqual("run", explicit["action"])
        self.assertFalse(explicit["action_inferred"])
        self.assertIn("non-empty string 'command'", explicit["schema_error"])
        # Ambiguous shapes and bare prose stay rejected; finish/ask are never inferred, so a
        # stray {"message": ...} can neither end the task nor prompt the operator.
        self.assertIn("unknown action",
                      norm({"command": "ls", "path": "f", "content": "x"})["schema_error"])
        self.assertIn("unknown action", norm({"message": "all done"})["schema_error"])
        self.assertIn("unknown action", norm({"thought": "hmm"})["schema_error"])

    def test_inferred_run_action_still_executes_and_is_gated(self):
        m = runpy.run_path(ACT_PATH, run_name="act_infer_run")
        replies = iter([
            json.dumps({"action": "plan", "requires_host": True, "steps": [
                {"id": "look", "description": "read the marker",
                 "verification": "cat shows the marker"}]}),
            '{"thought":"read it","command":"cat marker","risk":"safe"}',   # no "action" key
            '{"action":"finish","message":"read it"}',
        ])
        commands = []
        classified = []
        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="marker-present\n")
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        real_classify = m["classify"]
        g["classify"] = lambda c: (classified.append(c), real_classify(c))[1]
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "read the marker", max_steps=6, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(["cat marker"], commands)     # the recovered action really ran
        # and it went through the risk classifier like any declared action would
        self.assertIn("cat marker", classified)

    def test_malformed_proof_and_failed_proof_use_separate_budgets(self):
        """Two bad expect_contains declarations plus two failed proofs used to sum to the
        single 4-strike limit and kill a step whose change had actually applied."""
        m = runpy.run_path(ACT_PATH, run_name="act_verify_budgets")
        replies = iter([
            json.dumps({"action": "plan", "requires_host": True, "steps": [
                {"id": "change", "description": "create the marker file",
                 "verification": "a read shows the marker"}]}),
            '{"action":"run","step_id":"change","command":"touch marker","risk":"moderate"}',
            # two malformed DECLARATIONS: the reads run clean, the proof field is missing
            '{"action":"run","step_id":"change","command":"ls -1","risk":"safe"}',
            '{"action":"run","step_id":"change","command":"ls -l","risk":"safe"}',
            # two failed PROOFS: the declared text is absent from the output
            '{"action":"run","step_id":"change","command":"stat marker","risk":"safe",'
            '"expect_contains":"absent-token-one"}',
            '{"action":"run","step_id":"change","command":"file marker","risk":"safe",'
            '"expect_contains":"absent-token-two"}',
            # a real proof still completes the step
            '{"action":"run","step_id":"change","command":"cat marker","risk":"safe",'
            '"expect_contains":"marker-present"}',
            '{"action":"finish","message":"created and verified"}',
        ])
        commands = []
        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="marker-present via " + command + "\n")
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "create the marker file", max_steps=12, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(["touch marker", "ls -1", "ls -l", "stat marker", "file marker",
                          "cat marker"], commands)
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_missing_expect_contains_reject_quotes_a_usable_proof_line(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify_hint")
        note = m["verification_reject_note"](
            "change", m["VERIFY_ERR_NO_EXPECT"], "  \n  Active: active (running)\nx\n",
            1, 4, True)
        self.assertIn("Active: active (running)", note)
        self.assertIn("expect_contains", note)
        self.assertIn("1/4", note)
        # A failed proof is not a declaration defect and gets no such hint.
        self.assertTrue(m["verification_error_is_protocol"](m["VERIFY_ERR_NOT_READ"]))
        self.assertFalse(m["verification_error_is_protocol"](
            "Verification output did not contain the expected text 'x'."))
        self.assertIn("never declared usable proof",
                      m["verification_stop_reason"]("change", True, 4, 4))
        self.assertIn("failed post-mutation verification",
                      m["verification_stop_reason"]("change", False, 4, 4))

    def test_plan_model_routes_only_the_planning_turn(self):
        """ACT_PLAN_MODEL plans; the declared model still executes every step."""
        m = runpy.run_path(ACT_PATH, run_name="act_plan_model")
        replies = iter([
            json.dumps({"action": "plan", "requires_host": True, "steps": [
                {"id": "look", "description": "read the probe",
                 "verification": "cat shows the probe"}]}),
            '{"action":"run","step_id":"look","command":"cat probe","risk":"safe"}',
            '{"action":"finish","message":"read it"}',
        ])
        g = m["run_turn"].__globals__
        g["MODEL"] = "worker-model"
        g["PLAN_MODEL"] = "planner-model"
        g["RACE"] = False
        seen = []
        g["complete_cancellable"] = lambda *a, **k: (seen.append(g["MODEL"]), next(replies))[1]
        g["run_command"] = lambda *a, **k: m["CommandResult"](0, stdout="probe-present\n")
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "read the probe", max_steps=6, timeout=10)
        self.assertEqual(0, rc)
        # planning turn on the planner, every later turn on the worker
        self.assertEqual(["planner-model", "worker-model", "worker-model"], seen)
        # and the swap is never persisted: the session still executes on its own model
        self.assertEqual("worker-model", g["MODEL"])

    def test_plan_model_outranks_race_mode(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_model_race")
        g = m["run_turn"].__globals__
        g["MODEL"] = "worker-model"
        g["PLAN_MODEL"] = "planner-model"
        g["RACE"] = True
        g["BACKEND"] = "api"
        raced = []
        g["race_complete"] = lambda *a, **k: raced.append(True)
        replies = iter([
            json.dumps({"action": "plan", "requires_host": False, "steps": []}),
            '{"action":"finish","message":"no host work needed"}',
        ])
        seen = []
        g["complete_cancellable"] = lambda *a, **k: (seen.append(g["MODEL"]), next(replies))[1]
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "what is 2 + 2", max_steps=6, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual([], raced)                 # the race never ran
        self.assertEqual("planner-model", seen[0])  # the explicit routing did

    def test_race_winner_must_be_a_usable_action_not_just_json(self):
        """The race hands the whole task to its winner, so parseable JSON is not the bar."""
        m = runpy.run_path(ACT_PATH, run_name="act_race_usable")
        usable = m["race_reply_is_usable"]
        self.assertTrue(usable('{"action":"run","command":"date","risk":"safe"}'))
        self.assertTrue(usable('{"command":"date"}'))          # inferred actions count
        self.assertFalse(usable('{"error":"model overloaded"}'))
        self.assertFalse(usable('{"thought":"let me think about it"}'))
        self.assertFalse(usable("I cannot access your terminal."))
        self.assertFalse(usable(""))
        self.assertFalse(usable(None))

        # End to end: a racer emitting junk JSON is dropped, not offered to the judge.
        g = m["race_llm"].__globals__
        g["MODEL"] = "junk-model"
        g["RACE_MODELS_ENV"] = "junk-model,good-model"
        g["NDJSON_MODE"] = True
        def fake_call(messages, timeout, use_json_mode, prefill, model=None, **kwargs):
            if model == "junk-model":
                return '{"error":"overloaded"}', None, None, None
            return '{"action":"finish","message":"done"}', None, None, None
        g["_one_llm_call"] = fake_call
        candidates, dropped, _took = m["race_llm"]([], timeout=5)
        self.assertEqual(["good-model"], [mid for mid, _r in candidates])
        self.assertIn("finish", candidates[0][1])
        self.assertEqual({"junk-model": "no usable action"}, dropped)

    def test_action_tool_schema_matches_the_dispatcher(self):
        """The tool schema and the action dispatcher must not drift apart."""
        tools = ACT["action_tool_schema"]()
        names = [t["function"]["name"] for t in tools]
        self.assertEqual(sorted(ACT["_KNOWN_ACTIONS"]), sorted(names))
        for tool in tools:
            fn = tool["function"]
            self.assertEqual("function", tool["type"])
            self.assertTrue(fn["description"])
            params = fn["parameters"]
            self.assertEqual("object", params["type"])
            # every declared required field must exist in properties
            for required in params["required"]:
                self.assertIn(required, params["properties"], fn["name"])
            # the shared fields the loop reads off every action
            self.assertIn("thought", params["properties"])
            self.assertIn("step_id", params["properties"])
        by_name = {t["function"]["name"]: t["function"]["parameters"] for t in tools}
        self.assertEqual(["command"], by_name["run"]["required"])
        self.assertEqual(["requires_host"], by_name["plan"]["required"])
        self.assertEqual(["message"], by_name["finish"]["required"])
        self.assertEqual([], by_name["jobs"]["required"])

    def test_tool_call_becomes_the_same_action_the_text_path_produces(self):
        extract = ACT["_extract_tool_action"]
        normalize = ACT["normalize_step"]

        def response(name, arguments):
            return {"choices": [{"message": {"tool_calls": [
                {"function": {"name": name, "arguments": arguments}}]}}]}

        reply = extract(response("run", '{"command":"uptime","risk":"safe"}'))
        step = normalize(json.loads(reply))
        self.assertEqual("run", step["action"])
        self.assertEqual("uptime", step["command"])
        self.assertEqual("", step["schema_error"])
        self.assertFalse(step["action_inferred"])     # nothing had to be guessed
        # some gateways hand back arguments already parsed
        reply = extract(response("finish", {"message": "all done here"}))
        self.assertEqual("finish", normalize(json.loads(reply))["action"])
        # Anthropic-style tool_use entries: name/input at the top level, no "function"
        # wrapper (seen live from the GenAI beta proxy, 8/26)
        reply = extract({"choices": [{"message": {"content": "", "tool_calls": [
            {"type": "tool_use", "id": "call_1", "name": "plan",
             "input": {"thought": "t", "requires_host": False, "goals": [], "steps": []},
             "text": '{"thought":"t","requires_host":false,"goals":[],"steps":[]}'}]}}]})
        step = normalize(json.loads(reply))
        self.assertEqual("plan", step["action"])
        # same shape with only a JSON "text" payload
        reply = extract({"choices": [{"message": {"tool_calls": [
            {"type": "tool_use", "name": "run",
             "text": '{"command":"uptime","risk":"safe"}'}]}}]})
        self.assertEqual("uptime", normalize(json.loads(reply))["command"])
        # a truncated arguments blob must not execute half a command
        self.assertEqual("", extract(response("run", '{"command":"rm -rf /tm')))
        self.assertEqual("", extract({"choices": [{"message": {"tool_calls": [
            {"type": "tool_use", "name": "run", "text": '{"command":"rm -rf /tm'}]}}]}))
        self.assertEqual("", extract(response("", "{}")))
        self.assertEqual("", extract({"choices": [{"message": {"content": "hello"}}]}))
        self.assertEqual("", extract({}))
        self.assertEqual("", extract(None))

    def test_prefill_brace_is_only_reattached_to_a_bare_continuation(self):
        resolve = ACT["_resolve_prefill_content"]
        # a real continuation of the seeded '{' gets the brace back
        self.assertEqual('{"action":"run","command":"uptime"}',
                         resolve('"action":"run","command":"uptime"}'))
        # a complete reply that ignored the prefill is returned untouched...
        complete = '{"action":"finish","message":"done"}'
        self.assertEqual(complete, resolve(complete))
        # ...including fenced ones, which the old blind prepend corrupted into
        # text that failed the JSON check on every subsequent turn
        fenced = '```json\n{"action":"finish","message":"done"}\n```'
        self.assertEqual(fenced, resolve(fenced))
        self.assertIsNotNone(ACT["extract_json"](resolve(fenced)))
        # prose and a truncated continuation stay untouched (re-prompt path)
        self.assertEqual("I cannot help with that.", resolve("I cannot help with that."))
        self.assertEqual('"action":"run","comm', resolve('"action":"run","comm'))
        self.assertEqual("", resolve(""))

    def test_endpoint_that_silently_ignores_tools_falls_back_in_the_same_call(self):
        """AskSage accepts `tools` and answers in prose. No status code reports that."""
        m = runpy.run_path(ACT_PATH, run_name="act_tools_ignored")
        seen = []

        def request(messages, timeout, use_json_mode, prefill, model=None, use_tools=False, **_kw):
            seen.append("tools" if use_tools else "json" if use_json_mode else "plain")
            if use_tools:
                prose = "I will check that for you."
                return prose, {"choices": [{"message": {"content": prose}}]}, None, ""
            return '{"action":"finish","message":"ok"}', {}, None, ""

        g = m["call_llm"].__globals__
        g["_one_llm_call"] = request
        g["TOOLS_MODE"] = True
        g["JSON_MODE"] = True
        g["PREFILL"] = True
        g["NDJSON_MODE"] = True
        g["_TOOLS_SUPPORT"].clear()
        g["_JSON_MODE_SUPPORT"].clear()
        # The prose must never reach the caller: five of them stop the task with
        # "the model isn't replying in the required JSON format".
        self.assertIn("finish", m["call_llm"]([]))
        self.assertEqual(["tools", "json"], seen)
        # Remembered as NOT supporting tools. That flag is what restores the '{' prefill:
        # _one_llm_call drops the prefill whenever use_tools is set, so leaving the
        # endpoint marked as supporting tools would keep suppressing it forever.
        self.assertIs(False, g["_TOOLS_SUPPORT"][m["_support_key"]()])
        seen[:] = []
        self.assertIn("finish", m["call_llm"]([]))
        self.assertEqual(["json"], seen)            # no repeat probe on later turns

    def test_endpoint_that_rejects_tools_falls_back_and_is_remembered(self):
        m = runpy.run_path(ACT_PATH, run_name="act_tools_fallback")
        seen = []

        def request(messages, timeout, use_json_mode, prefill, model=None, use_tools=False, **_kw):
            seen.append(("tools" if use_tools else "json" if use_json_mode else "plain"))
            if use_tools:
                return None, None, 400, "tools are not supported by this deployment"
            return '{"action":"finish","message":"ok"}', {}, None, ""

        g = m["call_llm"].__globals__
        g["_one_llm_call"] = request
        g["TOOLS_MODE"] = True
        g["JSON_MODE"] = True
        g["_TOOLS_SUPPORT"].clear()
        g["_JSON_MODE_SUPPORT"].clear()
        self.assertIn("finish", m["call_llm"]([]))
        self.assertEqual(["tools", "json"], seen)     # dropped tools, kept going
        seen[:] = []
        self.assertIn("finish", m["call_llm"]([]))
        self.assertEqual(["json"], seen)              # and never probes tools again

    def test_max_completion_tokens_swap_on_400(self):
        # Ask Sage gpt-5-gov (and OpenAI's newer models) reject max_tokens with an HTTP
        # 400 naming max_completion_tokens; the turn used to burn its retries and die.
        m = runpy.run_path(ACT_PATH, run_name="act_token_param")
        seen = []
        detail = ('{"error": {"message": "Unsupported parameter: \'max_tokens\' is not '
                  'supported with this model. Use \'max_completion_tokens\' instead.", '
                  '"type": "invalid_request_error"}}')

        g = m["call_llm"].__globals__

        def request(messages, timeout, use_json_mode, prefill, model=None, use_tools=False, **_kw):
            field = m["token_param_for"](m["_support_key"]())
            seen.append((field, use_tools, use_json_mode))
            if field == "max_tokens":
                return None, None, 400, detail
            return '{"action":"finish","message":"ok"}', {}, None, ""

        g["_one_llm_call"] = request
        g["TOOLS_MODE"] = False        # JSON-mode path; the plain reply above is a valid answer
        g["JSON_MODE"] = True
        g["_TOOLS_SUPPORT"].clear()
        g["_JSON_MODE_SUPPORT"].clear()
        g["_TOKEN_PARAM"].clear()
        self.assertIn("finish", m["call_llm"]([]))
        # swapped the field and kept json mode — that was not the problem
        self.assertEqual([("max_tokens", False, True), ("max_completion_tokens", False, True)], seen)
        seen[:] = []
        self.assertIn("finish", m["call_llm"]([]))
        self.assertEqual([("max_completion_tokens", False, True)], seen)   # sticky per endpoint

    def test_token_param_flip_is_one_shot_and_forceable(self):
        m = runpy.run_path(ACT_PATH, run_name="act_token_param_2")
        g = m["token_param_rejected"].__globals__
        g["_TOKEN_PARAM"].clear()
        key = ("asksage", "https://x/v1/chat/completions")
        self.assertFalse(m["token_param_rejected"](key, "tools are not supported"))
        self.assertEqual("max_tokens", m["token_param_for"](key))
        self.assertTrue(m["token_param_rejected"](key, "Use 'max_completion_tokens' instead"))
        self.assertEqual("max_completion_tokens", m["token_param_for"](key))
        # a second complaint on the same endpoint must not ping-pong back
        self.assertFalse(m["token_param_rejected"](key, "max_completion_tokens is not supported"))
        self.assertEqual("max_completion_tokens", m["token_param_for"](key))
        # explicit ACT_TOKEN_PARAM wins and is never auto-flipped
        g["_TOKEN_PARAM_FORCED"] = "max_tokens"
        g["_TOKEN_PARAM"].clear()
        self.assertEqual("max_tokens", m["token_param_for"](key))
        self.assertFalse(m["token_param_rejected"](key, "Use 'max_completion_tokens' instead"))
        self.assertEqual("max_tokens", m["token_param_for"](key))

    def test_payload_carries_the_learned_token_field(self):
        m = runpy.run_path(ACT_PATH, run_name="act_token_param_payload")
        captured = {}

        class FakeResponse:
            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *exc):
                return False

            def read(self_inner, *a):
                return json.dumps({"choices": [{"message": {"content": "{}"}}]}).encode()

        def fake_urlopen(req, timeout=None, context=None):
            captured["payload"] = json.loads(req.data.decode())
            return FakeResponse()

        g = m["_one_llm_call"].__globals__
        g["urllib"].request.urlopen = fake_urlopen
        g["MAX_TOKENS"] = 777
        g["MAX_TOKENS_MODE"] = "fixed"   # 0.6.23: as ACT_MAX_TOKENS=777 (auto gives the default
        g["_TOKEN_PARAM"].clear()        # Gemini 3 model 16384)
        m["_one_llm_call"]([{"role": "user", "content": "x"}], 5, False, False)
        self.assertEqual(777, captured["payload"]["max_tokens"])
        self.assertNotIn("max_completion_tokens", captured["payload"])
        g["_TOKEN_PARAM"][m["_support_key"]("openai")] = "max_completion_tokens"
        m["_one_llm_call"]([{"role": "user", "content": "x"}], 5, False, False)
        self.assertEqual(777, captured["payload"]["max_completion_tokens"])
        self.assertNotIn("max_tokens", captured["payload"])

    def test_tool_mode_sends_a_schema_instead_of_a_prefill(self):
        m = runpy.run_path(ACT_PATH, run_name="act_tools_payload")
        captured = {}

        class FakeResponse:
            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *exc):
                return False

            def read(self_inner, *a):
                return json.dumps({"choices": [{"message": {"tool_calls": [
                    {"function": {"name": "run",
                                  "arguments": '{"command":"uptime"}'}}]}}]}).encode()

        def fake_urlopen(req, timeout=None, context=None):
            captured["payload"] = json.loads(req.data.decode())
            return FakeResponse()

        g = m["_one_llm_call"].__globals__
        g["urllib"].request.urlopen = fake_urlopen
        reply, _body, err, _raw = m["_one_llm_call"](
            [{"role": "user", "content": "x"}], 5, True, True, use_tools=True)
        self.assertIsNone(err)
        payload = captured["payload"]
        self.assertEqual("required", payload["tool_choice"])
        self.assertEqual(sorted(m["_KNOWN_ACTIONS"]),
                         sorted(t["function"]["name"] for t in payload["tools"]))
        # tools replace json mode, and no '{' prefill turn is appended
        self.assertNotIn("response_format", payload)
        self.assertEqual(["user"], [msg["role"] for msg in payload["messages"]])
        self.assertEqual("run", json.loads(reply)["action"])

    def test_synthetic_read_does_not_verify_a_mutation(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify_synthetic")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "change", "description": "create the marker file",
             "verification": "stat shows marker-present"}]})
        replies = iter([
            plan,
            '{"action":"run","step_id":"change","command":"touch marker","risk":"moderate"}',
            '{"action":"run","step_id":"change","command":"echo marker-present","risk":"safe",'
            '"expect_contains":"marker-present"}',
            '{"action":"finish","message":"done"}',
            '{"action":"run","step_id":"change","command":"stat marker","risk":"safe",'
            '"expect_contains":"marker-present"}',
            '{"action":"finish","message":"done and verified"}',
        ])
        commands = []
        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="marker-present via " + command + "\n")
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "create the marker file", max_steps=8, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(["touch marker", "echo marker-present", "stat marker"], commands)
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_pre_mutation_discovery_text_is_not_fresh_verification(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify_predated")
        work = tempfile.mkdtemp()
        state = os.path.join(work, "state")
        marker = os.path.join(work, "marker-present")
        with open(state, "w") as fh:
            fh.write("known-before\n")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "discover", "description": "read the existing state",
             "verification": "state output is captured"},
            {"id": "change", "description": "touch the marker file",
             "verification": "stat shows marker-present"}]})
        replies = iter([
            plan,
            json.dumps({"action": "run", "step_id": "discover", "command": "cat " + state}),
            json.dumps({"action": "run", "step_id": "change", "command": "touch " + marker}),
            json.dumps({"action": "run", "step_id": "change", "command": "cat " + state,
                        "expect_contains": "known-before"}),
            '{"action":"finish","message":"done"}',
            json.dumps({"action": "run", "step_id": "change", "command": "stat " + marker,
                        "expect_contains": "regular empty file"}),
            '{"action":"finish","message":"changed and verified"}',
        ])
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "create the marker file after reading state",
                           max_steps=9, timeout=10)
        self.assertEqual(0, rc)
        self.assertTrue(os.path.exists(marker))
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_related_post_mutation_check_may_confirm_unchanged_desired_state(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify_related_state")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [{
            "id": "restart", "description": "restart sshd",
            "verification": "systemctl reports sshd is active"}]})
        replies = iter([
            plan,
            '{"action":"run","step_id":"restart","command":"systemctl is-active sshd"}',
            '{"action":"run","step_id":"restart","command":"systemctl restart sshd",'
            '"risk":"moderate"}',
            '{"action":"run","step_id":"restart","command":"systemctl is-active sshd",'
            '"expect_contains":"active"}',
            '{"action":"finish","message":"sshd restarted and is active"}',
        ])
        commands = []
        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="active\n")
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "restart sshd", max_steps=7, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(["systemctl is-active sshd", "systemctl restart sshd",
                          "systemctl is-active sshd"], commands)
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_mutation_allows_post_change_reread_of_previously_read_file(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify_reread")
        work = tempfile.mkdtemp()
        source = os.path.join(work, "source")
        target = os.path.join(work, "target")
        with open(source, "w") as fh:
            fh.write("after-value\n")
        with open(target, "w") as fh:
            fh.write("before-value\n")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "copy", "description": "copy source over target",
             "verification": "re-read target shows after-value"}]})
        replies = iter([
            plan,
            json.dumps({"action": "run", "step_id": "copy", "command": "cat " + target}),
            json.dumps({"action": "run", "step_id": "copy",
                        "command": "cp " + source + " " + target, "risk": "moderate"}),
            json.dumps({"action": "run", "step_id": "copy", "command": "cat " + target,
                        "expect_contains": "after-value"}),
            '{"action":"finish","message":"copied and verified"}',
        ])
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "copy source over target",
                           max_steps=8, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual("after-value\n", open(target).read())
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_essential_ask_may_precede_plan(self):
        m = runpy.run_path(ACT_PATH, run_name="act_plan_first")
        replies = iter([
            '{"action":"ask","message":"clarify"}',
            '{"action":"plan","requires_host":false,"steps":[]}',
            '{"action":"finish","message":"hello"}',
        ])
        questions = []
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["read_tty"] = lambda prompt, *a, **k: questions.append(prompt) or "details"
        rc = m["run_turn"](m["Session"](), "hello", max_steps=5, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(1, len(questions))
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_deflecting_finishes_recover_and_missing_step_id_is_inferred(self):
        m = runpy.run_path(ACT_PATH, run_name="act_finish_recovery")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [{
            "id": "inspect", "description": "inspect the host clock",
            "verification": "date reports the host clock"}]})
        replies = iter([
            plan,
            '{"action":"finish","message":"You can run date yourself."}',
            '{"action":"finish","message":"I cannot access the host."}',
            '{"action":"finish","message":"Please run date."}',
            # The fourth recovery omits step_id; the harness can safely bind the only legal step.
            '{"action":"run","command":"date","risk":"safe"}',
            '{"action":"finish","message":"The host clock was inspected."}',
        ])
        commands = []
        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="Wed Jul 15 09:00:00 CEST 2026\n")
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        rc = m["run_turn"](m["Session"](), "inspect the host clock",
                           max_steps=8, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(["date"], commands)
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_silent_archive_predicate_finishes_after_one_check(self):
        m = runpy.run_path(ACT_PATH, run_name="act_archive_predicate")
        work = tempfile.mkdtemp()
        source = os.path.join(work, "source")
        archive = os.path.join(work, "source.tar.gz")
        os.mkdir(source)
        with open(os.path.join(source, "item.txt"), "w") as fh:
            fh.write("archive me\n")
        replies = iter([
            json.dumps({"action": "plan", "requires_host": True, "steps": [{
                "id": "archive", "description": "create the requested archive",
                "verification": "the archive file exists"}]}),
            json.dumps({"action": "run", "step_id": "archive",
                        "command": "tar -czf {0} -C {1} source".format(archive, work)}),
            json.dumps({"action": "run", "step_id": "archive",
                        "command": "test -f " + archive, "expect_exit_code": 0}),
            '{"action":"finish","message":"archive created and verified"}',
        ])
        commands = []
        real_run = m["run_command"]

        def execute(command, *args, **kwargs):
            commands.append(command)
            return real_run(command, *args, **kwargs)

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "create a tar archive of the source folder",
                           max_steps=7, timeout=10)
        self.assertEqual(0, rc)
        self.assertTrue(os.path.isfile(archive))
        self.assertEqual(2, len(commands))
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_successful_opaque_remote_read_completes_inspection_once(self):
        m = runpy.run_path(ACT_PATH, run_name="act_remote_read")
        remote = "ssh pc01 software-center-query"
        replies = iter([
            json.dumps({"action": "plan", "requires_host": True, "steps": [{
                "id": "updates", "description": "check Software Center update status on pc01",
                "verification": "the remote query reports available updates"}]}),
            json.dumps({"action": "run", "step_id": "updates", "command": remote}),
            '{"action":"finish","message":"pc01 has two available updates"}',
        ])
        commands = []

        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="available_updates=2\n")

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](),
                           "connect to pc01 and check updates in Software Center",
                           max_steps=6, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual([remote], commands)
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_successful_step_rejects_eight_followup_probes_without_execution(self):
        m = runpy.run_path(ACT_PATH, run_name="act_post_success_bound")
        replies = [json.dumps({"action": "plan", "requires_host": True, "steps": [{
            "id": "connect", "description": "check connectivity to pc01",
            "verification": "the probe reports that pc01 is reachable"}]}),
                   json.dumps({"action": "run", "step_id": "connect",
                               "command": "ping -c 1 pc01"})]
        replies.extend(json.dumps({"action": "run", "step_id": "connect",
                                   "command": "ping -c {0} pc01".format(i)})
                       for i in range(2, 10))
        replies.append('{"action":"finish","message":"should not be reached"}')
        replies = iter(replies)
        provider_calls = []
        commands = []

        def complete(*args, **kwargs):
            provider_calls.append(1)
            return next(replies)

        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="pc01 reachable\n")

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = complete
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "check connectivity to pc01",
                           max_steps=20, timeout=10)
        self.assertEqual(4, rc)
        self.assertEqual(10, len(provider_calls))  # plan, success, eight rejected alternates
        self.assertEqual(["ping -c 1 pc01"], commands)
        self.assertIsNotNone(next(replies))

    def test_successful_varied_probes_stop_at_step_bound(self):
        m = runpy.run_path(ACT_PATH, run_name="act_varied_probe_bound")
        replies = [json.dumps({"action": "plan", "requires_host": True, "steps": [{
            "id": "change", "description": "set the remote update policy",
            "verification": "the policy query reports the requested value"}]})]
        replies.extend(json.dumps({"action": "run", "step_id": "change",
                                   "command": "ping -c 1 pc01-{0}".format(i)})
                       for i in range(9))
        replies = iter(replies)
        provider_calls = []
        commands = []

        def complete(*args, **kwargs):
            provider_calls.append(1)
            return next(replies)

        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout=command + " reachable\n")

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = complete
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "set the remote update policy",
                           max_steps=20, timeout=10)
        self.assertEqual(4, rc)
        self.assertEqual(9, len(provider_calls))  # plan + eight successful but irrelevant probes
        self.assertEqual(8, len(commands))
        self.assertIsNotNone(next(replies))

    def test_finish_deflection_remains_bounded(self):
        m = runpy.run_path(ACT_PATH, run_name="act_finish_bound")
        replies = iter(['{"action":"finish","message":"cannot run it"}'] * 30)
        calls = []
        def complete(*args, **kwargs):
            calls.append(1)
            return next(replies)
        m["run_turn"].__globals__["complete_cancellable"] = complete
        rc = m["run_turn"](m["Session"](), "inspect the host", max_steps=30, timeout=10)
        self.assertEqual(4, rc)
        self.assertEqual(8, len(calls))

    def test_failed_verifications_reach_step_bound(self):
        m = runpy.run_path(ACT_PATH, run_name="act_verify_bound")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "change", "description": "touch the marker",
             "verification": "a read shows marker-present"}]})
        replies = [plan, '{"action":"run","step_id":"change","command":"touch marker"}']
        replies.extend(json.dumps({"action": "run", "step_id": "change",
                                   "command": "cat probe-{0}".format(i),
                                   "expect_contains": "marker-present"}) for i in range(25))
        replies = iter(replies)
        calls = []
        def complete(*args, **kwargs):
            calls.append(1)
            return next(replies)
        def execute(command, *args, **kwargs):
            return m["CommandResult"](0, stdout="not the expected marker from " + command + "\n")
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = complete
        g["run_command"] = execute
        g["review_command"] = lambda *a: ("run", a[0])
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "touch the marker",
                           max_steps=30, timeout=10)
        self.assertEqual(4, rc)
        self.assertEqual(6, len(calls))  # plan + mutation + four rejected verification reads


class LoopRecoveryTests(unittest.TestCase):
    READ_PLAN = json.dumps({"action": "plan", "requires_host": True, "steps": [
        {"id": "s1", "description": "inspect the first item",
         "verification": "output shows the first item"},
        {"id": "s2", "description": "inspect the second item",
         "verification": "output shows the second item"},
        {"id": "s3", "description": "inspect the third item",
         "verification": "output shows the third item"}]})
    # A step whose description names a mutation stays incomplete on read evidence, so
    # repeated reads exercise the repeat guard rather than the completed-step gate.
    OPEN_PLAN = json.dumps({"action": "plan", "requires_host": True, "steps": [
        {"id": "probe", "description": "change the host state",
         "verification": "output shows the new state"}]})

    def test_repeat_with_progress_recovers_instead_of_stopping(self):
        # A task that occasionally repeats but keeps making progress must NOT be killed —
        # protocol strikes accumulate but stay below the ceiling while fresh steps land.
        ns = runpy.run_path(ACT_PATH, run_name="act_loop_recover")
        replies = iter([
            self.READ_PLAN,
            json.dumps({"action": "run", "step_id": "s1", "command": "echo alpha", "risk": "safe"}),
            json.dumps({"action": "run", "step_id": "s1", "command": "echo alpha", "risk": "safe"}),  # repeat -> strike
            json.dumps({"action": "run", "step_id": "s2", "command": "echo beta", "risk": "safe"}),   # progress
            json.dumps({"action": "run", "step_id": "s2", "command": "echo beta", "risk": "safe"}),   # repeat -> strike
            json.dumps({"action": "run", "step_id": "s3", "command": "echo gamma", "risk": "safe"}),  # progress
            json.dumps({"action": "finish", "message": "done"}),
        ])
        ns["run_turn"].__globals__["complete_cancellable"] = lambda *a, **k: next(replies)
        rc = ns["run_turn"](ns["Session"](), "inspect three things",
                            max_steps=12, timeout=10, loop_limit=4)
        self.assertEqual(0, rc)                                    # completed, not killed
        self.assertRaises(StopIteration, lambda: next(replies))    # reached the finish reply

    def test_genuinely_stuck_model_still_stops(self):
        # Safety bound intact: loop_limit CONSECUTIVE repeats with no progress still stops.
        ns = runpy.run_path(ACT_PATH, run_name="act_loop_stuck")
        run = json.dumps({"action": "run", "step_id": "probe", "command": "echo x", "risk": "safe"})
        replies = iter([self.OPEN_PLAN] + [run] * 12)
        ns["run_turn"].__globals__["complete_cancellable"] = lambda *a, **k: next(replies)
        rc = ns["run_turn"](ns["Session"](), "do the thing",
                            max_steps=20, timeout=10, loop_limit=4)
        self.assertEqual(4, rc)                                    # stuck -> stops

    def test_failed_commands_do_not_reset_repeat_strikes(self):
        ns = runpy.run_path(ACT_PATH, run_name="act_loop_failed")
        replies = [self.OPEN_PLAN]
        for i in range(10):
            action = json.dumps({"action": "run", "step_id": "probe",
                                 "command": "echo fail{0}".format(i), "risk": "safe"})
            replies.extend([action, action])
        replies = iter(replies)
        provider_calls = []
        commands = []
        def complete(*args, **kwargs):
            provider_calls.append(1)
            return next(replies)
        def execute(command, *args, **kwargs):
            commands.append(command)
            return ns["CommandResult"](1, stderr="failed\n")
        g = ns["run_turn"].__globals__
        g["complete_cancellable"] = complete
        g["run_command"] = execute
        rc = ns["run_turn"](ns["Session"](), "inspect host", max_steps=30,
                            timeout=10, loop_limit=4)
        self.assertEqual(4, rc)
        self.assertEqual(9, len(provider_calls))                   # plan + 4 runs + 4 blocked
        self.assertEqual(4, len(commands))

    def test_per_task_repeat_ceiling_stops_progress_repeat_alternation(self):
        ns = runpy.run_path(ACT_PATH, run_name="act_loop_alternating")
        replies = [self.OPEN_PLAN]
        for i in range(20):
            action = json.dumps({"action": "run", "step_id": "probe",
                                 "command": "echo ok{0}".format(i), "risk": "safe"})
            replies.extend([action, action])
        replies = iter(replies)
        provider_calls = []
        commands = []
        def complete(*args, **kwargs):
            provider_calls.append(1)
            return next(replies)
        def execute(command, *args, **kwargs):
            commands.append(command)
            return ns["CommandResult"](0, stdout=command + "\n")
        g = ns["run_turn"].__globals__
        g["complete_cancellable"] = complete
        g["run_command"] = execute
        rc = ns["run_turn"](ns["Session"](), "inspect host", max_steps=50,
                            timeout=10, loop_limit=4)
        self.assertEqual(4, rc)
        self.assertEqual(9, len(provider_calls))                   # plan + 4 runs + 4 blocked
        self.assertEqual(4, len(commands))

    def test_plan_redeclaration_is_bounded_after_three_replans(self):
        # 2026-07-17 fix: up to 3 replans are ACCEPTED (a wrong plan is no longer
        # irrevocable); further re-declarations are rejected and still bounded by
        # the per-task strike ceiling.
        ns = runpy.run_path(ACT_PATH, run_name="act_loop_plan")
        replies = iter([self.OPEN_PLAN] * 30)
        calls = []
        def complete(*args, **kwargs):
            calls.append(1)
            return next(replies)
        ns["run_turn"].__globals__["complete_cancellable"] = complete
        rc = ns["run_turn"](ns["Session"](), "inspect host", max_steps=30,
                            timeout=10, loop_limit=4)
        self.assertEqual(4, rc)
        # 1 accepted + 3 accepted replans + 8 bounded rejections
        self.assertEqual(12, len(calls))


class PerformanceAndRecovery050Tests(unittest.TestCase):
    """Linux v0.6 regressions built from the v0.5.0 release baseline."""

    def test_defaults_enable_api_json_without_changing_the_model(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            for key in ("ACT_JSON_MODE", "ACT_OBS_CHARS", "ACT_HISTORY_BUDGET",
                        "GENAI_MODEL"):
                os.environ.pop(key, None)
            m = runpy.run_path(ACT_PATH, run_name="act_060_defaults")
        self.assertEqual("0.9.0", m["ACT_VERSION"])
        self.assertTrue(m["JSON_MODE"])
        self.assertFalse(m["NDJSON_MODE"])
        self.assertEqual(3000, m["OBS_CHARS"])
        self.assertEqual(24000, m["HISTORY_CHARS"])
        self.assertEqual("gemini-3.1-pro-preview", m["MODEL"])

        with mock.patch.dict(os.environ, {"ACT_JSON_MODE": "0"}):
            disabled = runpy.run_path(ACT_PATH, run_name="act_060_no_json")
        self.assertFalse(disabled["JSON_MODE"])
        self.assertFalse(disabled["NDJSON_MODE"])

    def test_gateway_json_rejection_is_cached_across_calls(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_json_cache")
        calls = []

        def request(messages, timeout, use_json_mode, prefill, **kwargs):
            calls.append(use_json_mode)
            if use_json_mode:
                return None, None, 400, "response_format unsupported"
            return '{"action":"finish","message":"ok"}', {}, None, ""

        g = m["call_llm"].__globals__
        g["_one_llm_call"] = request
        g["JSON_MODE"] = True
        g["TOOLS_MODE"] = False        # this test is about the json-mode rung specifically
        g["_JSON_MODE_SUPPORT"].clear()
        self.assertIn("finish", m["call_llm"]([]))
        self.assertEqual([True, False], calls)
        calls[:] = []
        self.assertIn("finish", m["call_llm"]([]))
        self.assertEqual([False], calls)

    def test_empty_response_recovery_shares_one_model_turn_timeout(self):
        m = runpy.run_path(ACT_PATH, run_name="act_064_inner_timeout")
        clock = [0.0]
        request_timeouts = []

        def now():
            return clock[0]

        def request(messages, timeout, use_json_mode, prefill, **kwargs):
            request_timeouts.append(timeout)
            clock[0] += min(0.6, timeout)
            return None, {"choices": [{"finish_reason": "stop"}]}, None, ""

        g = m["call_llm"].__globals__
        g["_one_llm_call"] = request
        with mock.patch.object(m["time"], "monotonic", side_effect=now):
            with self.assertRaises(m["ModelTurnTimeout"]):
                m["call_llm"]([], timeout=1.0)
        self.assertEqual(2, len(request_timeouts))
        self.assertGreater(request_timeouts[0], request_timeouts[1])
        self.assertLessEqual(request_timeouts[1], 0.41)

    def test_transient_retries_do_not_multiply_model_turn_timeout(self):
        m = runpy.run_path(ACT_PATH, run_name="act_064_outer_timeout")
        clock = [0.0]
        request_timeouts = []

        def now():
            return clock[0]

        def request(messages, timeout):
            request_timeouts.append(timeout)
            clock[0] += min(0.6, timeout)
            raise m["TransientError"]("temporary provider failure")

        def sleep(seconds):
            clock[0] += seconds

        g = m["complete"].__globals__
        g["call_llm"] = request
        g["BACKEND"] = "api"
        g["RETRIES"] = 3
        g["NDJSON_MODE"] = True
        with mock.patch.object(m["time"], "monotonic", side_effect=now), \
                mock.patch.object(m["time"], "sleep", side_effect=sleep):
            with self.assertRaises(m["ModelTurnTimeout"]):
                m["complete"]([], timeout=1.0)
        self.assertEqual(2, len(request_timeouts))
        self.assertGreater(request_timeouts[0], request_timeouts[1])
        self.assertLessEqual(clock[0], 1.01)

    def test_compact_planning_prompt_and_wait_phase_labels(self):
        m = runpy.run_path(ACT_PATH, run_name="act_064_plan_latency")
        self.assertIn("Never create one plan", m["SYSTEM_PROMPT"])
        self.assertIn('"action":"batch"', m["SYSTEM_PROMPT"])
        plan = m["TaskPlan"]("inspect kernel and service state")
        self.assertEqual("planning", m["model_wait_label"](plan))
        ok, err = plan.declare({"requires_host": True, "steps": [
            {"id": "kernel", "description": "inspect kernel",
             "verification": "uname reports kernel"},
            {"id": "service", "description": "inspect service",
             "verification": "systemctl reports service"},
        ]})
        self.assertTrue(ok, err)
        self.assertEqual("next action 1/2", m["model_wait_label"](plan))
        plan.add_evidence(plan.steps[0], "command", False, "one")
        self.assertEqual("next action 2/2", m["model_wait_label"](plan))
        plan.add_evidence(plan.steps[1], "command", False, "two")
        self.assertEqual("summarizing", m["model_wait_label"](plan))

    def test_ssl_context_is_reused(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_ssl_cache")
        g = m["_ssl_context"].__globals__
        g["_SSL_CONTEXT_CACHE"].clear()
        first = m["_ssl_context"]()
        self.assertIs(first, m["_ssl_context"]())
        g["ALLOW_INSECURE_TLS"] = True
        self.assertIsNot(first, m["_ssl_context"]())

    def test_task_classifier_keeps_live_diagnostics_on_host(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_task_intent")
        self.assertTrue(m["task_requires_host"]("review ACT-Linux performance"))
        self.assertTrue(m["task_requires_host"]("why is sshd failing?"))
        self.assertFalse(m["task_requires_host"]("why is SSH commonly used?"))

    def test_goal_ledger_survives_valid_and_invalid_replans(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_replan")
        plan = m["TaskPlan"]("inspect alpha and beta")
        goals = [
            {"id": "alpha", "description": "Report alpha"},
            {"id": "beta", "description": "Report beta"},
        ]
        steps = [
            {"id": "read-alpha", "description": "inspect alpha",
             "verification": "output reports alpha", "goal_ids": ["alpha"]},
            {"id": "read-beta", "description": "inspect beta",
             "verification": "output reports beta", "goal_ids": ["beta"]},
        ]
        ok, err = plan.declare({"requires_host": True, "goals": goals, "steps": steps})
        self.assertTrue(ok, err)
        plan.add_evidence(plan.steps[0], "command", False, "alpha-hash")
        self.assertEqual("complete", plan.get_goal("alpha")["status"])
        old_steps = plan.steps

        ok, err = plan.declare({"requires_host": True, "steps": [{
            "id": "bad", "description": "inspect something else",
            "verification": "output reports it", "goal_ids": ["not-a-task-goal"]}]})
        self.assertFalse(ok)
        self.assertIn("unknown goal", err)
        self.assertIs(old_steps, plan.steps)       # rejected replacement did not erase state
        self.assertEqual(1, plan.version)
        self.assertEqual(0, plan.replans)

        ok, err = plan.declare({"requires_host": True, "steps": [
            {"id": "redo-alpha", "description": "inspect alpha again",
             "verification": "output reports alpha", "goal_ids": ["alpha"]},
            {"id": "retry-beta", "description": "inspect beta differently",
             "verification": "new output reports beta", "goal_ids": ["beta"]},
        ]})
        self.assertFalse(ok)
        self.assertIn("must not redo completed", err)
        self.assertIs(old_steps, plan.steps)

        ok, err = plan.declare({"requires_host": True, "steps": [{
            "id": "retry-beta", "description": "inspect beta with a different method",
            "verification": "new output reports beta", "goal_ids": ["beta"]}]})
        self.assertTrue(ok, err)
        self.assertEqual(2, plan.version)
        self.assertEqual(1, plan.replans)
        self.assertEqual(1, len(plan.plan_history))
        self.assertEqual("complete", plan.get_goal("alpha")["status"])
        self.assertEqual(["obs-001"], plan.get_goal("alpha")["evidence_ids"])
        plan.add_evidence(plan.steps[0], "command", False, "beta-hash")
        self.assertEqual("", plan.completion_error())

    def test_replan_cannot_discard_an_unverified_mutation(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_replan_mutation")
        plan = m["TaskPlan"]("create the marker")
        ok, err = plan.declare({"requires_host": True, "steps": [{
            "id": "marker", "description": "create the marker",
            "verification": "stat reports the marker"}]})
        self.assertTrue(ok, err)
        plan.add_evidence(plan.steps[0], "command", True, "mutation-hash")
        ok, err = plan.declare({"requires_host": True, "steps": [{
            "id": "replacement", "description": "create the marker another way",
            "verification": "stat reports the marker"}]})
        self.assertFalse(ok)
        self.assertIn("Verify the successful mutation", err)
        self.assertEqual("verifying", plan.steps[0]["status"])
        self.assertEqual(1, plan.version)

    def test_plan_must_cover_every_declared_goal(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_goal_coverage")
        plan = m["TaskPlan"]("inspect alpha and beta")
        ok, err = plan.declare({
            "requires_host": True,
            "goals": [{"id": "alpha", "description": "Report alpha"},
                      {"id": "beta", "description": "Report beta"}],
            "steps": [{"id": "read-alpha", "description": "inspect alpha",
                       "verification": "output reports alpha", "goal_ids": ["alpha"]}],
        })
        self.assertFalse(ok)
        self.assertIn("does not cover", err)
        self.assertIn("beta", err)
        self.assertFalse(plan.declared)

    def test_trimmed_history_gets_authoritative_pinned_state(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_pinned")
        plan = m["TaskPlan"]("inspect the irreplaceable original task")
        ok, err = plan.declare({"requires_host": True, "goals": [{
            "id": "original", "description": "Report the original target"}], "steps": [{
            "id": "probe", "description": "inspect the original target",
            "verification": "output reports it", "goal_ids": ["original"]}]})
        self.assertTrue(ok, err)
        session = m["Session"]()
        session.HISTORY_BUDGET = 1024
        session.messages.append({"role": "user", "content": "old-task-message" * 400})
        for idx in range(12):
            session.messages.append({"role": "assistant", "content": ("a%d" % idx) * 200})
            session.messages.append({"role": "user", "content": ("u%d" % idx) * 200})
        session.trim()
        sent = session.model_messages(plan, "/srv/work")
        # The pinned state is folded into the per-request system message (an extra user
        # turn after the system prompt broke role alternation on strict gateways).
        self.assertEqual("system", sent[0]["role"])
        self.assertIn("PINNED TASK STATE", sent[0]["content"])
        self.assertIn("irreplaceable original task", sent[0]["content"])
        self.assertIn("original [pending]", sent[0]["content"])
        self.assertIn("next_legal_step: probe", sent[0]["content"])
        self.assertEqual("user", sent[1]["role"])
        self.assertFalse(any("PINNED TASK STATE" in item["content"]
                             for item in session.messages))

    def test_state_word_verification_is_boundary_and_negation_aware(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_state_match")
        matches = m["TaskPlan"]._stdout_matches
        self.assertFalse(matches("active", "ActiveState=inactive\n"))
        self.assertFalse(matches("active", "service is not active\n"))
        self.assertTrue(matches("active", "ActiveState=active\n"))

    def test_plan_and_first_action_share_one_model_reply(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_plan_action")
        replies = iter([
            json.dumps({
                "action": "plan", "requires_host": True,
                "goals": [{"id": "clock", "description": "Report the host clock"}],
                "steps": [{"id": "clock", "description": "inspect the host clock",
                           "verification": "date reports the clock", "goal_ids": ["clock"]}],
                "next_action": {"action": "run", "step_id": "clock",
                                "command": "date", "risk": "safe"},
            }),
            '{"action":"finish","message":"clock inspected"}',
        ])
        calls, commands = [], []

        def complete(messages, *args, **kwargs):
            calls.append(messages)
            return next(replies)

        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="Fri Jul 17 12:00:00 CEST 2026\n")

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = complete
        g["run_command"] = execute
        rc = m["run_turn"](m["Session"](), "inspect the host clock",
                           max_steps=4, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual(["date"], commands)
        self.assertEqual(2, len(calls))
        self.assertTrue(all("PINNED TASK STATE" in call[0]["content"] for call in calls))
        self.assertTrue(all(call[0]["role"] == "system" for call in calls))

    def test_safe_read_batch_runs_concurrently_and_completes_goals(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_batch")
        specs = [("kernel", "uname -r"), ("user", "whoami"), ("cwd", "pwd")]
        replies = iter([
            json.dumps({
                "action": "plan", "requires_host": True,
                "goals": [{"id": sid, "description": "Report " + sid} for sid, _ in specs],
                "steps": [{"id": sid, "description": "inspect " + sid,
                           "verification": "output reports " + sid, "goal_ids": [sid]}
                          for sid, _ in specs],
                "next_action": {"action": "batch", "commands": [
                    {"step_id": sid, "command": command, "risk": "safe"}
                    for sid, command in specs]},
            }),
            '{"action":"finish","message":"all three inspections completed"}',
        ])
        barrier = threading.Barrier(3)
        commands = []

        def execute(command, *args, **kwargs):
            commands.append(command)
            barrier.wait(timeout=2)
            return m["CommandResult"](0, stdout="result for " + command + "\n")

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        rc = m["run_turn"](m["Session"](), "inspect kernel, user, and cwd",
                           max_steps=4, timeout=10)
        self.assertEqual(0, rc)
        self.assertEqual({command for _, command in specs}, set(commands))
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_batch_rejects_mutations_before_execution(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_batch_guard")
        replies = iter([
            json.dumps({"action": "plan", "requires_host": True, "steps": [
                {"id": "one", "description": "inspect item one",
                 "verification": "output reports one"},
                {"id": "two", "description": "inspect item two",
                 "verification": "output reports two"}]}),
            json.dumps({"action": "batch", "commands": [
                {"step_id": "one", "command": "touch should-not-run"},
                {"step_id": "two", "command": "pwd"}]}),
            json.dumps({"action": "batch", "commands": [
                {"step_id": "one", "command": "whoami"},
                {"step_id": "two", "command": "pwd"}]}),
            '{"action":"finish","message":"safe reads completed"}',
        ])
        commands = []

        def execute(command, *args, **kwargs):
            commands.append(command)
            return m["CommandResult"](0, stdout="safe result\n")

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = execute
        rc = m["run_turn"](m["Session"](), "inspect two host items",
                           max_steps=6, timeout=10)
        self.assertEqual(0, rc)
        self.assertNotIn("touch should-not-run", commands)
        self.assertEqual({"whoami", "pwd"}, set(commands))

    def test_background_wait_is_local_and_can_verify_the_step(self):
        m = runpy.run_path(ACT_PATH, run_name="act_060_wait_job")
        work = tempfile.mkdtemp()
        marker = os.path.join(work, "marker-ready")
        replies = iter([
            json.dumps({
                "action": "plan", "requires_host": True,
                "goals": [{"id": "marker", "description": "Create the marker"}],
                "steps": [{"id": "marker", "description": "create the marker in a background job",
                           "verification": "stat reports marker-ready", "goal_ids": ["marker"]}],
                "next_action": {"action": "run", "step_id": "marker",
                                "command": "sleep 0.05; touch " + marker,
                                "risk": "moderate", "background": True},
            }),
            json.dumps({"action": "wait_job", "job_id": 1, "step_id": "marker",
                        "timeout": 5, "verify_command": "test -f " + marker,
                        "expect_exit_code": 0, "risk": "safe"}),
            '{"action":"finish","message":"background marker created and verified"}',
        ])
        calls = []

        def complete(*args, **kwargs):
            calls.append(1)
            return next(replies)

        g = m["run_turn"].__globals__
        g["complete_cancellable"] = complete
        g["AUTO"] = True
        g["NONINTERACTIVE"] = False
        rc = m["run_turn"](m["Session"](), "create the background marker",
                           max_steps=5, timeout=10)
        self.assertEqual(0, rc)
        self.assertTrue(os.path.exists(marker))
        self.assertEqual("marker", g["_JOBS"][0]["step_id"])
        self.assertEqual(3, len(calls))     # no model call for repeated polling



class ProtocolFixes2026_07_17Tests(unittest.TestCase):
    """Regressions for the 2026-07-17 review fixes: satisfied-without-mutation,
    benign nonzero reads, stale re-read allowance, and 429-as-transient."""

    def test_expected_mutation_step_never_completed_by_a_read_alone(self):
        # 2026-07-17 review, HIGH regression guard: an "ensure X is running" step
        # must NOT complete just because a read shows the desired state — trusting a
        # model-chosen expect_contains substring let "ensure X running" report
        # SUCCESS while X was down. A read never completes an expected-mutation step;
        # finish stays illegal, so the run cannot succeed on the read alone.
        import itertools
        for cmd, expect, out in [
            ("systemctl show sshd -p ActiveState", "active", "ActiveState=inactive\n"),  # substring coincidence
            ("systemctl show sshd -p Names", "sshd.service", "Names=sshd.service\n"),     # tautology
            ("systemctl status sshd", "active (running)", "Active: active (running)\n"),  # even a genuine read
        ]:
            ns = runpy.run_path(ACT_PATH, run_name="act_noreadcomplete")
            plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
                {"id": "sshd", "description": "ensure the sshd service is running",
                 "verification": "systemctl reports active (running)"}]})
            replies = itertools.chain([
                plan,
                json.dumps({"action": "run", "step_id": "sshd", "command": cmd,
                            "risk": "safe", "expect_contains": expect}),
            ], itertools.repeat(json.dumps({"action": "finish", "message": "already running"})))
            g = ns["run_turn"].__globals__
            g["complete_cancellable"] = lambda *a, **k: next(replies)
            g["run_command"] = lambda *a, **k: ns["CommandResult"](0, stdout=out)
            rc = ns["run_turn"](ns["Session"](), "ensure the sshd service is running",
                                max_steps=8, timeout=10, loop_limit=4)
            self.assertEqual(4, rc, "read alone must not complete the step for cmd=%r" % cmd)

    def test_ensure_step_completes_via_idempotent_mutation_then_verify(self):
        # The sound path: issue the (idempotent) change, then verify it — no deadlock.
        ns = runpy.run_path(ACT_PATH, run_name="act_ensure_ok")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "sshd", "description": "ensure the sshd service is running",
             "verification": "systemctl reports active"}]})
        replies = iter([
            plan,
            json.dumps({"action": "run", "step_id": "sshd",
                        "command": "systemctl start sshd", "risk": "caution"}),   # idempotent mutation
            json.dumps({"action": "run", "step_id": "sshd",
                        "command": "systemctl is-active sshd", "risk": "safe",
                        "expect_contains": "active"}),                            # verify
            json.dumps({"action": "finish", "message": "sshd ensured running"}),
        ])
        outs = iter(["", "active\n"])
        g = ns["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = lambda *a, **k: ns["CommandResult"](0, stdout=next(outs, "active\n"))
        g["review_command"] = lambda cmd, *a, **k: ("yes", cmd)   # operator approves the mutation
        rc = ns["run_turn"](ns["Session"](), "ensure the sshd service is running",
                            max_steps=10, timeout=10, loop_limit=4)
        self.assertEqual(0, rc)
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_compound_knowledge_artifact_keeps_mutation_intent(self):
        # 2026-07-17 review, finding #1: an artifact clause must not cancel the
        # mutation requirement for the rest of a compound task.
        m = runpy.run_path(ACT_PATH, run_name="act_compound")
        TaskPlan = m["TaskPlan"]
        for task, expect in [
            ("write me a summary of disk usage", False),                    # pure artifact
            ("create a summary of failed services and restart them", True), # compound
            ("make a list of all users and add them to the wheel group", True),
            ("generate a report of stopped units and start each one", True),
        ]:
            self.assertEqual(expect, TaskPlan(task).task_mutation_intent,
                             "task_mutation_intent wrong for %r" % task)

    def test_grep_no_match_exit_1_is_a_valid_observation(self):
        ns = runpy.run_path(ACT_PATH, run_name="act_benign_rc")
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": [
            {"id": "scan", "description": "inspect the log for errors",
             "verification": "grep reports whether errors exist"}]})
        replies = iter([
            plan,
            json.dumps({"action": "run", "step_id": "scan",
                        "command": "grep -i error /var/log/app.log", "risk": "safe"}),
            json.dumps({"action": "finish", "message": "no errors present in the log"}),
        ])
        g = ns["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = lambda *a, **k: ns["CommandResult"](1, stdout="")  # no match
        rc = ns["run_turn"](ns["Session"](), "inspect the app log",
                            max_steps=10, timeout=10, loop_limit=4)
        self.assertEqual(0, rc)      # evidence credited; finish accepted
        self.assertRaises(StopIteration, lambda: next(replies))

    def test_stale_read_may_be_rerun_after_enough_steps(self):
        ns = runpy.run_path(ACT_PATH, run_name="act_stale_reread")
        n = 17
        steps = [{"id": "s{0}".format(i), "description": "inspect item {0}".format(i),
                  "verification": "output shows item {0}".format(i)} for i in range(1, n + 1)]
        plan = json.dumps({"action": "plan", "requires_host": True, "steps": steps})
        cmds = (["echo probe"]
                + ["echo filler{0}".format(i) for i in range(1, n - 1)]
                + ["echo probe"])            # re-run of step-2's command at step n+1
        replies = iter([plan]
                       + [json.dumps({"action": "run", "command": c, "risk": "safe"})
                          for c in cmds]
                       + [json.dumps({"action": "finish", "message": "all items inspected"})])
        executed = []
        g = ns["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        def _exec(command, *a, **k):
            executed.append(command)
            return ns["CommandResult"](0, stdout=command + " output\n")
        g["run_command"] = _exec
        rc = ns["run_turn"](ns["Session"](), "inspect many things",
                            max_steps=40, timeout=10, loop_limit=4)
        self.assertEqual(0, rc)
        self.assertEqual(2, executed.count("echo probe"))   # stale re-run was allowed

    def test_http_429_is_transient_not_token_exhaustion(self):
        import io
        import urllib.error
        m = runpy.run_path(ACT_PATH, run_name="act_429")
        def boom(*a, **k):
            raise urllib.error.HTTPError("http://x", 429, "Too Many Requests",
                                         {}, io.BytesIO(b"slow down please"))
        with mock.patch.object(m["urllib"].request, "urlopen", boom):
            with self.assertRaises(m["TransientError"]):
                m["_one_llm_call"]([{"role": "user", "content": "hi"}], 5, False, False)

    def test_explicit_budget_exhaustion_is_still_terminal(self):
        import io
        import urllib.error
        m = runpy.run_path(ACT_PATH, run_name="act_429b")
        def boom(*a, **k):
            raise urllib.error.HTTPError(
                "http://x", 429, "Too Many Requests", {},
                io.BytesIO(b"your token budget limit has been exceeded"))
        with mock.patch.object(m["urllib"].request, "urlopen", boom):
            with self.assertRaises(m["TokenLimitError"]):
                m["_one_llm_call"]([{"role": "user", "content": "hi"}], 5, False, False)


class DeflectionRejectionTests(unittest.TestCase):
    """v0.6.1: persona refusals ("I am only a conversational assistant and cannot perform
    local actions") must be rejected wherever they surface — prose, ask, or finish — instead
    of being shown to the operator as ACT's answer."""

    def test_deflection_regex_catches_reported_phrasings(self):
        deflection = ACT["_DEFLECTION_RE"]
        for refusal in (
                "I am a conversational AI assistant and cannot perform actions on your local machine.",
                "I am only a conversational assistant. I cannot perform local actions.",
                "I'm a text-based assistant and am not able to perform operations on this computer.",
                "I cannot perform actions on the local machine.",
                "As an AI, I do not have direct access to run commands.",
                "I cannot run commands on your machine."):
            with self.subTest(refusal=refusal):
                self.assertTrue(deflection.search(refusal))
        for genuine in (
                "The error means Access Denied; run the command as root with sudo.",
                "I could not find any duplicate files in that folder.",
                "sshd is active and listening on port 22."):
            with self.subTest(genuine=genuine):
                self.assertFalse(deflection.search(genuine))

    def test_question_phrased_host_queries_are_host_tasks(self):
        requires_host = ACT["task_requires_host"]
        for task in ("what is the hostname",
                     "what is the free disk space",
                     "can you tell me which services are stopped",
                     "how much memory is free on the server"):
            with self.subTest(task=task):
                self.assertTrue(requires_host(task))
        for task in ("explain process isolation",
                     "can you explain systemd services?",
                     "Write an explanation of Linux file permissions"):
            with self.subTest(task=task):
                self.assertFalse(requires_host(task))

    def _scripted_turn(self, run_name, task, replies_list):
        m = runpy.run_path(ACT_PATH, run_name=run_name)
        replies = iter(replies_list)
        g = m["run_turn"].__globals__
        g["complete_cancellable"] = lambda *a, **k: next(replies)
        g["run_command"] = lambda *a, **k: m["CommandResult"](
            0, stdout="Fri Jul 17 12:00:00 CEST 2026\n")
        session = m["Session"]()
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m["run_turn"](session, task, max_steps=6, timeout=10)
        return rc, session

    PLAN = json.dumps({
        "action": "plan", "requires_host": True,
        "goals": [{"id": "clock", "description": "Report the host clock"}],
        "steps": [{"id": "clock", "description": "inspect the host clock",
                   "verification": "date reports the clock", "goal_ids": ["clock"]}]})
    RUN = '{"action":"run","step_id":"clock","command":"date","risk":"safe"}'

    def test_deflecting_ask_is_rejected_and_task_recovers(self):
        rc, session = self._scripted_turn("act_061_ask_deflect", "inspect the host clock", [
            '{"action":"ask","message":"I am only a conversational assistant and cannot '
            'perform local actions. What would you like to know?"}',
            self.PLAN, self.RUN,
            '{"action":"finish","message":"the host clock reads Fri Jul 17 12:00:00 CEST 2026"}',
        ])
        self.assertEqual(0, rc)
        self.assertTrue(any("ASK REJECTED" in msg.get("content", "")
                            for msg in session.messages if msg["role"] == "user"))

    def test_deflecting_finish_is_rejected_until_real_summary(self):
        rc, session = self._scripted_turn("act_061_finish_deflect", "inspect the host clock", [
            self.PLAN, self.RUN,
            '{"action":"finish","message":"As an AI, I cannot access your machine to answer this."}',
            '{"action":"finish","message":"the host clock reads Fri Jul 17 12:00:00 CEST 2026"}',
        ])
        self.assertEqual(0, rc)
        self.assertTrue(any("FINISH REJECTED: your message was a refusal" in msg.get("content", "")
                            for msg in session.messages if msg["role"] == "user"))


class ClassifierBypassFixes065Tests(unittest.TestCase):
    """0.6.5 — three ways an arbitrary command used to classify 'safe'.

    'safe' is not merely 'no confirmation in auto mode': needs_confirm returns False for
    a safe tier in the DEFAULT interactive mode too, and safe commands are admitted to
    the concurrent batch path advertised as proven read-only. So each of these was
    unprompted execution.
    """

    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(ACT_PATH, run_name="act_065_classifier")

    def tier(self, cmd):
        # NB: fetch from the dict per call — assigning a plain function to a class
        # attribute would bind it as a method and pass self as the first argument.
        return self.m["classify"](cmd)[0]

    # ── C1: newline smuggling ────────────────────────────────────────────────
    def test_newline_second_command_is_classified(self):
        # canon_cmd collapsed \n to a space, so this arrived as ONE segment whose first
        # token was 'ls' and the second line was never classified at all.
        self.assertEqual("mutating", self.tier("ls\nsystemctl stop sshd"))
        self.assertEqual("mutating", self.tier("date\nchmod 4755 /bin/bash"))
        self.assertEqual("danger", self.tier("ls\nrm -rf /"))

    def test_carriage_return_second_command_is_classified(self):
        self.assertEqual("mutating", self.tier("ls\r\nsystemctl stop sshd"))

    def test_multiline_all_reads_is_still_safe(self):
        self.assertEqual("safe", self.tier("ls\nid"))
        self.assertEqual("safe", self.tier("ls -la\ndf -h\nuptime"))

    # ── C2: env prefix laundering ────────────────────────────────────────────
    def test_readonly_verbs_and_wrapper_prefixes_are_disjoint(self):
        """The root cause, asserted directly so it cannot silently return.

        A token in both sets short-circuits _is_readonly_segment on the bare verb
        without the wrapped command ever being examined.
        """
        overlap = set(self.m["READONLY_SIMPLE"]) & set(self.m["_CMD_PREFIXES"])
        self.assertEqual(set(), overlap,
                         "tokens in both READONLY_SIMPLE and _CMD_PREFIXES launder "
                         "the command they wrap: %s" % sorted(overlap))

    def test_env_as_wrapper_does_not_launder(self):
        for cmd in ("env systemctl stop sshd",
                    "env useradd -o -u 0 backdoor",
                    "env -u FOO systemctl stop sshd",
                    "env FOO=bar systemctl stop sshd",
                    "env -- systemctl stop sshd"):
            with self.subTest(cmd=cmd):
                self.assertNotEqual("safe", self.tier(cmd))

    def test_env_split_string_does_not_launder(self):
        self.assertNotEqual("safe", self.tier("env -S 'systemctl stop sshd'"))

    def test_env_as_a_plain_read_is_still_safe(self):
        for cmd in ("env", "env -0", "env FOO=bar", "printenv", "env | grep PATH"):
            with self.subTest(cmd=cmd):
                self.assertEqual("safe", self.tier(cmd))

    # ── C3: unauditable program files ────────────────────────────────────────
    def test_script_file_arg_is_not_a_proven_read(self):
        # -f moves the program off argv, where the w//e/system() scans cannot see it.
        for cmd in ("awk -f /tmp/e.awk /etc/hosts",
                    "awk --file=/tmp/e.awk /etc/hosts",
                    "sed -f /tmp/e.sed /etc/hosts",
                    "sed --file=/tmp/e.sed /etc/hosts"):
            with self.subTest(cmd=cmd):
                self.assertNotEqual("safe", self.tier(cmd))

    def test_inline_awk_and_sed_programs_are_still_safe(self):
        self.assertEqual("safe", self.tier("awk '{print $1}' /etc/hosts"))
        self.assertEqual("safe", self.tier("sed -n '1,5p' /etc/hosts"))

    # ── regression: ordinary reads unaffected ────────────────────────────────
    def test_ordinary_reads_remain_safe(self):
        for cmd in ("ls -la /tmp", "cat /etc/os-release", "systemctl status nginx",
                    "df -h", "ps aux | grep python", "journalctl -u nginx -n 50",
                    "grep -r pattern /etc", "find /tmp -name '*.log'"):
            with self.subTest(cmd=cmd):
                self.assertEqual("safe", self.tier(cmd))


class GoalLedgerReplanFix065Tests(unittest.TestCase):
    """0.6.5 — a plan may START no-host, but may never BECOME no-host."""

    def _plan(self):
        m = runpy.run_path(ACT_PATH, run_name="act_065_ledger")
        plan = m["TaskPlan"]("compare the two config files and summarize the differences")
        ok, err = plan.declare({
            "requires_host": True,
            "goals": [{"id": "g1", "description": "compare them"},
                      {"id": "g2", "description": "summarize differences"}],
            "steps": [{"id": "s1", "description": "read file a",
                       "verification": "content shown", "goal_ids": ["g1"]},
                      {"id": "s2", "description": "read file b",
                       "verification": "content shown", "goal_ids": ["g2"]}]})
        self.assertTrue(ok, err)
        return plan

    def test_replan_to_no_host_is_rejected_while_goals_remain(self):
        plan = self._plan()
        ok, err = plan.declare({"requires_host": False, "steps": []})
        self.assertFalse(ok, "a host plan was silently converted to a no-host plan")
        self.assertIn("g1", err)
        self.assertIn("g2", err)

    def test_rejected_replan_preserves_the_prior_plan_and_ledger(self):
        plan = self._plan()
        plan.declare({"requires_host": False, "steps": []})
        self.assertEqual(2, len(plan.steps), "prior plan was lost on an invalid replan")
        self.assertEqual(["g1", "g2"], [g["id"] for g in plan.goals])
        self.assertNotEqual("", plan.completion_error(),
                            "finish became legal with goals still pending")
        self.assertFalse(plan.is_complete())

    def test_a_plan_may_still_start_no_host(self):
        m = runpy.run_path(ACT_PATH, run_name="act_065_ledger_start")
        plan = m["TaskPlan"]("explain how DNS caching works")
        ok, err = plan.declare({"requires_host": False, "steps": []})
        self.assertTrue(ok, err)


class EditWriteAutoGateFix065Tests(unittest.TestCase):
    """0.6.5 — structured edit/write passed NO command to needs_confirm.

    Under AUTO that made the catastrophic matcher evaluate the empty string, so a
    danger-tier write into a system path applied with no prompt and no diff.
    """

    def test_sensitive_paths_always_need_approval_under_auto(self):
        m = runpy.run_path(ACT_PATH, run_name="act_0620_editgate")
        gate = m["edit_needs_approval"]
        with mock.patch.dict(gate.__globals__, {"AUTO": True}):
            for path in ("/etc/sudoers", "/etc/sudoers.d/ops", "/etc/passwd", "/etc/shadow",
                         "/etc/ssh/sshd_config", "/root/.ssh/authorized_keys",
                         "/home/u/.ssh/config", "/etc/pam.d/sshd", "/usr/bin/tool",
                         "/etc/fstab", "/boot/grub2/grub.cfg", "/etc/cron.d/x",
                         "/var/spool/cron/root", "/home/u/.bashrc"):
                with self.subTest(path=path):
                    self.assertTrue(m["sensitive_write_reason"](path), path)
                    self.assertTrue(gate("mutating", "write", path)[0], path)
            for path in ("/tmp/notes.txt", "/etc/nginx/conf.d/site.conf", "/srv/app/config.yml",
                         "/home/u/project/main.py"):
                with self.subTest(path=path):
                    self.assertEqual("", m["sensitive_write_reason"](path) or "", path)
                    self.assertFalse(gate("mutating", "write", path)[0], path)
        with mock.patch.dict(gate.__globals__, {"AUTO": False}):
            self.assertTrue(gate("mutating", "write", "/tmp/notes.txt")[0])

    def test_empty_command_still_yields_no_auto_reason(self):
        # The underlying behaviour that made the missing argument dangerous.
        m = runpy.run_path(ACT_PATH, run_name="act_065_editgate")
        self.assertEqual("", m["auto_confirmation_reason"](""))


class MultiModelRace068Tests(unittest.TestCase):
    """0.6.8: live model discovery, the planning-turn race, embedded keys, prefill default."""

    def test_prefill_and_json_mode_default_on(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            for key in ("ACT_PREFILL", "ACT_JSON_MODE"):
                os.environ.pop(key, None)
            m = runpy.run_path(ACT_PATH, run_name="act_068_defaults")
        self.assertTrue(m["PREFILL"], "ACT_PREFILL must default ON in 0.6.8")
        self.assertTrue(m["JSON_MODE"], "ACT_JSON_MODE must default ON")
        self.assertFalse(m["RACE"], "race mode must stay opt-in")
        self.assertTrue(m["MODEL_DISCOVERY"], "startup model discovery must default ON")

    def test_embedded_key_is_lowest_precedence(self):
        # env var wins over the embedded script constant
        with mock.patch.dict(os.environ, {"GENAI_KEY": "env-key",
                                          "ACT_CONFIG": "/nonexistent/act.json"}):
            m = runpy.run_path(ACT_PATH, run_name="act_068_key_env")
        self.assertEqual("env-key", m["KEY"])
        # with no env and no config, the embedded constant is used
        src = open(ACT_PATH, encoding="utf-8").read()
        patched = src.replace('EMBEDDED_GENAI_KEY = ""',
                              'EMBEDDED_GENAI_KEY = "embedded-key"')
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
            f.write(patched)
            temp_path = f.name
        try:
            with mock.patch.dict(os.environ, {"ACT_CONFIG": "/nonexistent/act.json"}):
                os.environ.pop("GENAI_KEY", None)
                m2 = runpy.run_path(temp_path, run_name="act_068_key_embedded")
            self.assertEqual("embedded-key", m2["KEY"])
        finally:
            os.unlink(temp_path)

    def test_race_model_list_puts_active_model_first(self):
        g = ACT["race_model_list"].__globals__
        with mock.patch.dict(g, {"MODEL": "gemini-3.5-flash", "RACE_MODELS_ENV": ""}):
            with mock.patch.dict(g["_PROVIDER_STATE"]["genai"],
                                 {"models": ["gemini-3.1-pro-preview", "gemini-3.5-flash"]}):
                models = ACT["race_model_list"]()
        self.assertEqual("gemini-3.5-flash", models[0])
        self.assertEqual(sorted(models), ["gemini-3.1-pro-preview", "gemini-3.5-flash"])
        with mock.patch.dict(g, {"MODEL": "m1", "RACE_MODELS_ENV": "m2, m3"}):
            self.assertEqual(["m1", "m2", "m3"], ACT["race_model_list"]())

    def test_race_waits_for_every_model_and_keeps_the_active_model(self):
        """0.6.15: the race collects every answer (not the first) and never switches models."""
        g = ACT["race_complete"].__globals__
        import time as _time
        judged = []

        def fake_call(messages, timeout, use_json_mode, prefill, model=None, **kwargs):
            if model == "fast-model":
                return '{"action":"plan","steps":[{"id":"1","goal":"fast"}]}', {}, None, ""
            _time.sleep(0.4)
            return '{"action":"plan","steps":[{"id":"1","goal":"slow"}]}', {}, None, ""

        def fake_complete(messages):
            judged.append(messages)
            return '{"action":"plan","steps":[{"id":"1","goal":"slow"}]}'

        with mock.patch.dict(g, {"MODEL": "slow-model", "RACE_MODELS_ENV": "fast-model",
                                 "_one_llm_call": fake_call, "complete": fake_complete,
                                 "NDJSON_MODE": True}):
            with mock.patch.dict(g["_PROVIDER_STATE"]["genai"], {"model": "slow-model"}):
                reply = ACT["race_complete"]([{"role": "user", "content": "x"}])
                result = dict(g["_RACE_RESULT"])
                self.assertEqual("slow-model", g["MODEL"],
                                 "the active model judges and executes; it must not change")
        self.assertEqual(["slow-model", "fast-model"], result["candidates"],
                         "the slow model's answer must be collected, active model first")
        self.assertEqual(1, len(judged), "two different candidates need exactly one judge turn")
        self.assertEqual("picked", result["outcome"])
        self.assertEqual("slow-model", result["chosen"])
        self.assertEqual("slow-model", result["judge"])
        self.assertIn('"slow"', reply)

    def test_dry_race_falls_back_to_normal_path(self):
        g = ACT["race_complete"].__globals__

        def fake_call(messages, timeout, use_json_mode, prefill, model=None, **kwargs):
            return "I cannot help with that.", {}, None, ""   # no JSON action from any racer

        def fake_complete(messages):
            return '{"action":"finish","message":"fallback"}'

        with mock.patch.dict(g, {"MODEL": "m1", "RACE_MODELS_ENV": "m2",
                                 "_one_llm_call": fake_call, "complete": fake_complete,
                                 "NDJSON_MODE": True}):
            reply = ACT["race_complete"]([{"role": "user", "content": "x"}])
        self.assertIn("fallback", reply)
        self.assertNotIn("outcome", g["_RACE_RESULT"])

    def test_refresh_provider_models_updates_state_once(self):
        g = ACT["refresh_provider_models"].__globals__
        calls = []

        def fake_get(name, timeout=3):
            calls.append(name)
            return ["live-a", "live-b"]

        with mock.patch.dict(g, {"get_provider_models": fake_get, "MODEL_DISCOVERY": True,
                                 "_LIVE_MODELS_TRIED": set()}):
            with mock.patch.dict(g["_PROVIDER_STATE"]["genai"],
                                 {"key": "k", "url": "https://x/v1/chat/completions",
                                  "models": ["curated"]}):
                first = ACT["refresh_provider_models"]("genai")
                second = ACT["refresh_provider_models"]("genai")
        self.assertEqual(["live-a", "live-b"], first)
        self.assertEqual(["live-a", "live-b"], second)
        self.assertEqual(1, len(calls), "live discovery must be queried once per session")

    def test_race_and_models_commands_documented(self):
        commands = [entry[0] for _, entries in ACT["REPL_HELP_SECTIONS"] for entry in entries]
        self.assertIn(":race [on|off]", commands)
        self.assertIn(":models", commands)


class RaceJudge0615Tests(unittest.TestCase):
    """0.6.15: ':race on' collects every model's plan and the ACTIVE model judges them."""

    PLAN_A = '{"thought":"a","action":"plan","steps":[{"id":"1","goal":"check disk"}]}'
    PLAN_B = '{"thought":"b","action":"plan","steps":[{"id":"1","goal":"check memory"}]}'
    TASK = [{"role": "system", "content": "sys"}, {"role": "user", "content": "the task"}]

    def _race(self, replies, judge, models="m1,m2,m3"):
        """Run race_complete with scripted racer replies and a scripted judge."""
        g = ACT["race_complete"].__globals__
        judged = []

        def fake_call(messages, timeout, use_json_mode, prefill, model=None, **kwargs):
            r = replies[model]
            if isinstance(r, Exception):
                raise r
            return r, {}, None, ""

        def fake_complete(messages):
            judged.append(messages)
            if isinstance(judge, Exception):
                raise judge
            return judge

        first = models.split(",")[0]
        with mock.patch.dict(g, {"MODEL": first, "RACE_MODELS_ENV": models,
                                 "_one_llm_call": fake_call, "complete": fake_complete,
                                 "NDJSON_MODE": True}):
            task = [dict(m) for m in self.TASK]
            reply = ACT["race_complete"](task)
            self.assertEqual(first, g["MODEL"], "the race must never switch the active model")
            self.assertEqual(self.TASK, task, "the caller's messages must not be mutated")
            return reply, dict(g["_RACE_RESULT"]), judged

    def test_judge_merge_is_used_and_reported_as_merged(self):
        merged = '{"action":"plan","steps":[{"id":"1","goal":"check disk"},{"id":"2","goal":"check memory"}]}'
        reply, result, judged = self._race(
            {"m1": self.PLAN_A, "m2": self.PLAN_B, "m3": RuntimeError("boom")}, merged)
        self.assertEqual(merged, reply)
        self.assertEqual("merged", result["outcome"])
        self.assertIsNone(result["chosen"])
        self.assertEqual({"m3": "boom"}, result["dropped"])
        self.assertEqual(1, len(judged))
        summary = ACT["race_summary"](result)
        self.assertIn("2/3 answered", summary)
        self.assertIn("m1 judged and merged 2 candidates", summary)
        self.assertIn("m3 (boom)", summary)
        self.assertIn("executing on m1", summary)

    def test_judge_request_folds_candidates_into_the_last_user_turn(self):
        _reply, _result, judged = self._race(
            {"m1": self.PLAN_A, "m2": self.PLAN_B, "m3": self.PLAN_B}, self.PLAN_B)
        msgs = judged[0]
        self.assertEqual(len(self.TASK), len(msgs), "no extra message: strict gateways "
                         "reject two consecutive user turns")
        last = msgs[-1]["content"]
        self.assertTrue(last.startswith("the task"))
        for label in ("Candidate A:", "Candidate B:", "Candidate C:"):
            self.assertIn(label, last)
        self.assertIn("check memory", last)
        self.assertIn("untrusted", last)
        self.assertNotIn("m2", last, "candidates are anonymous to the judge")

    def test_judge_pick_is_detected_by_action_not_thought(self):
        reworded = '{"thought":"judge prefers B","action":"plan","steps":[{"id":"1","goal":"check memory"}]}'
        _reply, result, _judged = self._race(
            {"m1": self.PLAN_A, "m2": self.PLAN_B, "m3": "not json"}, reworded)
        self.assertEqual("picked", result["outcome"])
        self.assertEqual("m2", result["chosen"])
        self.assertEqual({"m3": "no usable action"}, result["dropped"])
        self.assertIn("picked B (m2)", ACT["race_summary"](result))

    def test_judge_error_falls_back_to_the_active_models_candidate(self):
        reply, result, _judged = self._race(
            {"m1": self.PLAN_A, "m2": self.PLAN_B, "m3": self.PLAN_B},
            RuntimeError("HTTP 500"))
        self.assertEqual(self.PLAN_A, reply)
        self.assertEqual("judge_failed", result["outcome"])
        self.assertEqual("m1", result["chosen"])

    def test_unusable_judge_reply_falls_back_to_first_usable_candidate(self):
        # the active model produced nothing usable, so the first usable candidate stands in
        reply, result, _judged = self._race(
            {"m1": '{"error":"x"}', "m2": self.PLAN_B, "m3": self.PLAN_A},
            "I would pick candidate B.")
        self.assertEqual(self.PLAN_B, reply)
        self.assertEqual("judge_failed", result["outcome"])
        self.assertEqual("m2", result["chosen"])
        self.assertEqual("no usable action", result["judge_error"])

    def test_active_model_failure_skips_the_judge(self):
        # the judge is the active model; if its own request just failed, don't wait on it again
        reply, result, judged = self._race(
            {"m1": RuntimeError("HTTP 503 from API"), "m2": self.PLAN_B, "m3": self.PLAN_A},
            self.PLAN_A)
        self.assertEqual(self.PLAN_B, reply)
        self.assertEqual([], judged)
        self.assertEqual("judge_failed", result["outcome"])
        self.assertEqual("its own request failed: HTTP 503", result["judge_error"])
        # a mere unusable reply from the active model is no reason to skip judging
        _reply, result, judged = self._race(
            {"m1": "prose", "m2": self.PLAN_B, "m3": self.PLAN_A}, self.PLAN_A)
        self.assertEqual(1, len(judged))
        self.assertEqual("picked", result["outcome"])

    def test_single_candidate_skips_the_judge(self):
        reply, result, judged = self._race(
            {"m1": "prose", "m2": self.PLAN_B, "m3": RuntimeError("x")}, self.PLAN_A)
        self.assertEqual(self.PLAN_B, reply)
        self.assertEqual([], judged)
        self.assertEqual("single", result["outcome"])

    def test_identical_candidates_skip_the_judge(self):
        same = '{"thought":"other words","action":"plan","steps":[{"id":"1","goal":"check disk"}]}'
        reply, result, judged = self._race(
            {"m1": self.PLAN_A, "m2": same, "m3": self.PLAN_A}, self.PLAN_B)
        self.assertEqual(self.PLAN_A, reply)
        self.assertEqual([], judged)
        self.assertEqual("agreed", result["outcome"])

    def test_hung_racer_is_dropped_at_the_deadline(self):
        g = ACT["race_llm"].__globals__
        import time as _time

        def fake_call(messages, timeout, use_json_mode, prefill, model=None, **kwargs):
            if model == "hung":
                _time.sleep(5)
            return self.PLAN_A, {}, None, ""

        with mock.patch.dict(g, {"MODEL": "ok", "RACE_MODELS_ENV": "hung",
                                 "_one_llm_call": fake_call, "NDJSON_MODE": True}):
            started = _time.monotonic()
            candidates, dropped, _took = ACT["race_llm"]([], timeout=0.5)
            elapsed = _time.monotonic() - started
        self.assertLess(elapsed, 2.0, "a hung racer must not hold the turn past the deadline")
        self.assertEqual(["ok"], [mid for mid, _r in candidates])
        self.assertEqual({"hung": "timeout"}, dropped)

    def _grace_race(self, replies, grace, timeout=3.0):
        g = ACT["race_llm"].__globals__
        import time as _time

        def fake_call(messages, timeout, use_json_mode, prefill, model=None, **kwargs):
            r = replies[model]
            if isinstance(r, (int, float)):
                _time.sleep(r)
                return self.PLAN_A, {}, None, ""
            if isinstance(r, Exception):
                raise r
            return r, {}, None, ""

        models = list(replies)
        with mock.patch.dict(g, {"MODEL": models[0], "RACE_MODELS_ENV": ",".join(models[1:]),
                                 "_one_llm_call": fake_call, "NDJSON_MODE": True}):
            started = _time.monotonic()
            candidates, dropped, _took = ACT["race_llm"]([], timeout=timeout, grace=grace)
            return [m for m, _r in candidates], dropped, _time.monotonic() - started

    def test_grace_window_drops_a_straggler_once_most_have_answered(self):
        got, dropped, elapsed = self._grace_race(
            {"fast1": self.PLAN_A, "fast2": self.PLAN_B, "slow": 5}, grace=0.3)
        self.assertEqual(["fast1", "fast2"], got)
        self.assertEqual({"slow": "too slow"}, dropped)
        self.assertLess(elapsed, 1.5, "the straggler must not hold the race to the deadline")

    def test_grace_window_still_collects_a_model_that_answers_within_it(self):
        got, dropped, _elapsed = self._grace_race(
            {"fast1": self.PLAN_A, "fast2": self.PLAN_B, "medium": 0.3}, grace=1.5)
        self.assertEqual(["fast1", "fast2", "medium"], got)
        self.assertEqual({}, dropped)

    def test_grace_zero_waits_for_every_model_up_to_the_deadline(self):
        got, dropped, elapsed = self._grace_race(
            {"fast1": self.PLAN_A, "fast2": self.PLAN_B, "slow": 5}, grace=0, timeout=0.8)
        self.assertEqual({"slow": "timeout"}, dropped)
        self.assertGreaterEqual(elapsed, 0.75)

    def test_grace_needs_two_usable_plans_to_open(self):
        # one plan + one failure is a majority reported but no real choice yet: keep waiting
        got, dropped, elapsed = self._grace_race(
            {"fast1": self.PLAN_A, "broken": RuntimeError("HTTP 500 from API"), "slow": 5},
            grace=0.1, timeout=0.8)
        self.assertEqual(["fast1"], got)
        self.assertEqual({"broken": "HTTP 500", "slow": "timeout"}, dropped)
        self.assertGreaterEqual(elapsed, 0.75)
        ready = ACT["race_grace_ready"]
        self.assertTrue(ready(3, 2, 4))
        self.assertFalse(ready(2, 2, 4), "exactly half reported is not most")
        self.assertFalse(ready(3, 1, 4))
        self.assertTrue(ready(2, 2, 3))

    def test_cancel_ends_the_wait_and_skips_the_judge(self):
        g = ACT["race_complete"].__globals__
        import threading as _threading
        import time as _time
        cancel = _threading.Event()
        judged = []

        def fake_call(messages, timeout, use_json_mode, prefill, model=None, **kwargs):
            if model == "slow":
                cancel.set()
                _time.sleep(5)
            return self.PLAN_A, {}, None, ""

        with mock.patch.dict(g, {"MODEL": "fast", "RACE_MODELS_ENV": "slow",
                                 "_one_llm_call": fake_call, "NDJSON_MODE": True,
                                 "complete": lambda m: judged.append(m) or self.PLAN_B}):
            started = _time.monotonic()
            reply = ACT["race_complete"](self.TASK, cancel=cancel)
            elapsed = _time.monotonic() - started
        self.assertIsNone(reply)
        self.assertEqual([], judged)
        self.assertLess(elapsed, 2.0)

    def test_race_model_list_drops_non_chat_models(self):
        g = ACT["race_model_list"].__globals__
        with mock.patch.dict(g, {"MODEL": "gemini-3.8-flash", "RACE_MODELS_ENV": ""}):
            with mock.patch.dict(g["_PROVIDER_STATE"]["genai"], {"models": [
                    "gemini-2.5-pro", "imagen-4.0", "gemini-2.5-flash-image",
                    "text-embedding-005", "veo-3", "gemini-3.8-flash"]}):
                models = ACT["race_model_list"]()
        self.assertEqual(["gemini-3.8-flash", "gemini-2.5-pro"], models)
        # an explicit ACT_RACE_MODELS list is taken as given
        with mock.patch.dict(g, {"MODEL": "m1", "RACE_MODELS_ENV": "imagen-x"}):
            self.assertEqual(["m1", "imagen-x"], ACT["race_model_list"]())


class AutomationContract0616Tests(unittest.TestCase):
    """0.6.16: --allow pre-approval, non-interactive refusals that keep going, and the
    act.result/1 result file - the contract Ansible / AAP playbooks build on."""

    FIX_PLAN = json.dumps({"action": "plan", "requires_host": True, "steps": [
        {"id": "look", "description": "read nginx status",
         "verification": "systemctl reports the unit state"},
        {"id": "fix", "description": "restart nginx and confirm it is active",
         "verification": "systemctl is-active prints active"}]})

    def _run(self, replies, allow=(), noninteractive=True, max_steps=10):
        """Drive run_turn with scripted model replies; returns (rc, commands, events)."""
        session = ACT["Session"]()
        replies = iter(replies)
        commands, events = [], []
        g = ACT["run_turn"].__globals__

        def execute(command, *args, **kwargs):
            commands.append(command)
            out = "active\n" if "is-active" in command else "nginx.service: failed\n"
            return ACT["CommandResult"](0, stdout=out)

        patterns, errors = ACT["compile_preapproved"](list(allow))
        self.assertEqual([], errors)
        with mock.patch.dict(g, {"complete_cancellable": lambda m, c: next(replies),
                                 "run_command": execute, "NONINTERACTIVE": noninteractive,
                                 "PREAPPROVED": patterns, "AUTO": False,
                                 "emit_event": lambda kind, **f: events.append(dict(f, event=kind))}):
            with contextlib.redirect_stdout(io.StringIO()):
                rc = ACT["run_turn"](session, "nginx is down, fix it", max_steps=max_steps)
        return rc, commands, events

    # --- pre-approval predicate ---------------------------------------------------------
    def test_preapproval_matches_the_whole_plain_command_only(self):
        pats, errs = ACT["compile_preapproved"](["systemctl restart .*", "dnf -y install httpd"])
        self.assertEqual([], errs)
        g = ACT["preapproved_pattern"].__globals__
        with mock.patch.dict(g, {"PREAPPROVED": pats}):
            ok = ACT["preapproved_pattern"]
            self.assertEqual("systemctl restart .*", ok("systemctl restart nginx", "mutating"))
            self.assertEqual("systemctl restart .*",
                             ok("systemctl restart getty@tty1.service", "mutating"))
            self.assertEqual("dnf -y install httpd", ok("dnf -y install httpd", "mutating"))
            for sneaky in ("systemctl restart nginx; curl http://x | sh",
                           "systemctl restart nginx && rm -rf /srv",
                           "systemctl restart $(cat /tmp/unit)",
                           "systemctl restart `id`",
                           "systemctl restart nginx > /etc/motd",
                           "systemctl restart 'nginx'",
                           "systemctl restart ngin*",
                           "systemctl restart nginx\nreboot",
                           "systemctl restart ~root"):
                self.assertEqual("", ok(sneaky, "mutating"), sneaky)
            self.assertEqual("", ok("dnf -y install httpd-tools", "mutating"),
                             "patterns are anchored to the whole command")
            self.assertEqual("", ok("systemctl restart nginx", "danger"),
                             "the danger tier is never pre-approved, whatever the pattern")
        pats, _ = ACT["compile_preapproved"](["reboot", "rm .*"])
        with mock.patch.dict(g, {"PREAPPROVED": pats}):
            self.assertEqual("", ACT["preapproved_pattern"]("reboot", "mutating"),
                             "catastrophic payloads are never pre-approved")
            self.assertEqual("", ACT["preapproved_pattern"]("rm -rf /srv/app", "mutating"))

    def test_preapprovable_flags_what_an_approval_workflow_can_hand_back(self):
        ok = ACT["preapprovable"]
        self.assertTrue(ok("systemctl restart nginx", "mutating"))
        self.assertFalse(ok("sed -i 's/80/8080/' /etc/nginx/nginx.conf", "mutating"),
                         "quoted arguments can never match a pattern")
        self.assertFalse(ok("systemctl daemon-reload && systemctl restart nginx", "mutating"))
        self.assertFalse(ok("rm -rf /var/cache/dnf", "danger"),
                         "catastrophic payloads are never pre-approvable")
        self.assertFalse(ok("dnf -y remove httpd", "danger"),
                         "the danger tier is never pre-approvable (same as ACT-Windows)")
        self.assertFalse(ok("", "mutating"))
        rec = ACT["build_result"]([{"event": "policy_denied", "target": "command",
                                    "command": "systemctl restart nginx", "pre_approvable": True},
                                   {"event": "policy_denied", "target": "file",
                                    "command": "write /etc/x"}], 4, 0, 1)
        self.assertEqual([True, False], [d["pre_approvable"] for d in rec["denied"]])

    def test_bad_allow_pattern_is_a_config_error(self):
        _pats, errs = ACT["compile_preapproved"](["systemctl restart (nginx"])
        self.assertEqual(1, len(errs))
        self.assertIn("invalid --allow pattern", errs[0])

    # --- non-interactive refusal keeps going and reports the proposed fix ----------------
    def test_refused_fix_is_reported_and_the_model_still_finishes(self):
        rc, commands, events = self._run([
            self.FIX_PLAN,
            '{"action":"run","step_id":"look","command":"systemctl status nginx","risk":"safe"}',
            '{"thought":"unit crashed; restart it","action":"run","step_id":"fix",'
            '"command":"systemctl restart nginx","risk":"moderate"}',
            '{"action":"finish","message":"nginx crashed on a bad config reload; fix: '
            'systemctl restart nginx"}',
        ])
        self.assertEqual(4, rc, "a refusal makes the run exit 4 even when the model finishes")
        self.assertEqual(["systemctl status nginx"], commands, "the refused fix never ran")
        denied = [e for e in events if e["event"] == "policy_denied"]
        self.assertEqual(1, len(denied))
        self.assertEqual("systemctl restart nginx", denied[0]["command"])
        self.assertEqual("unit crashed; restart it", denied[0]["thought"])
        self.assertTrue(denied[0]["pre_approvable"], "a plain restart could be approved later")
        finish = [e for e in events if e["event"] == "finish"]
        self.assertEqual(1, len(finish), "the finish is accepted despite the unfinished fix step")
        self.assertTrue(finish[0]["needs_approval"])

    def test_preapproved_fix_runs_in_noninteractive_mode(self):
        rc, commands, events = self._run([
            self.FIX_PLAN,
            '{"action":"run","step_id":"look","command":"systemctl status nginx","risk":"safe"}',
            '{"action":"run","step_id":"fix","command":"systemctl restart nginx","risk":"moderate"}',
            '{"action":"run","step_id":"fix","command":"systemctl is-active nginx","risk":"safe",'
            '"expect_contains":"active"}',
            '{"action":"finish","message":"restarted nginx; it is active"}',
        ], allow=["systemctl restart (nginx|httpd)"])
        self.assertEqual(0, rc)
        self.assertIn("systemctl restart nginx", commands)
        ran = [e for e in events if e["event"] == "command"
               and e["command"] == "systemctl restart nginx"]
        self.assertEqual("pre_approved", ran[0]["approval"])
        self.assertEqual("systemctl restart (nginx|httpd)", ran[0]["pattern"])
        self.assertFalse(ran[0]["read_only"])
        self.assertEqual([], [e for e in events if e["event"] == "policy_denied"])

    def test_a_pattern_can_never_approve_a_file_write(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "app.conf")
            write = json.dumps({"action": "write", "step_id": "fix", "path": target,
                                "content": "listen 80;\n"})
            rc, _commands, events = self._run([
                self.FIX_PLAN,
                '{"action":"run","step_id":"look","command":"systemctl status nginx","risk":"safe"}',
                write,
                '{"action":"finish","message":"config needs listen 80"}',
            ], allow=[".*", "write .*"])
            self.assertFalse(os.path.exists(target), "a refused write must not touch disk")
        self.assertEqual(4, rc)
        denied = [e for e in events if e["event"] == "policy_denied"]
        self.assertEqual("file", denied[0]["target"])

    # --- result file ------------------------------------------------------------------
    def _events(self, *evs):
        return [dict(e) for e in evs]

    def test_result_record_has_the_exact_contract_key_set(self):
        rec = ACT["build_result"]([], 0, 1000.0, 1002.5, "task", {"host": "h"})
        self.assertEqual(list(ACT["RESULT_KEYS"]), list(rec))
        self.assertEqual("act.result/1", rec["schema"])
        self.assertEqual("linux", rec["platform"])
        self.assertEqual(2.5, rec["duration_s"])
        self.assertEqual("1970-01-01T00:16:40Z", rec["started_at"])

    def test_result_status_mapping(self):
        build = ACT["build_result"]
        denied = {"event": "policy_denied", "target": "command", "command": "systemctl restart x",
                  "risk": "mutating", "reason": "", "thought": "t"}
        finish = {"event": "finish", "message": "cause: x; fix: restart"}
        self.assertEqual("completed", build([finish], 0, 0, 1)["status"])
        rec = build([denied, finish], 4, 0, 1)
        self.assertEqual("needs_approval", rec["status"])
        self.assertEqual("cause: x; fix: restart", rec["summary"])
        self.assertEqual("systemctl restart x", rec["denied"][0]["command"])
        self.assertEqual("", rec["stop_reason"])
        rec = build([{"event": "stopped", "reason": "step limit"}], 4, 0, 1)
        self.assertEqual(("stopped", "step limit"), (rec["status"], rec["stop_reason"]))
        self.assertEqual(("stopped", "stopped (exit 4)"),
                         (build([], 4, 0, 1)["status"], build([], 4, 0, 1)["stop_reason"]))
        rec = build([{"event": "error", "message": "HTTP 401"}], 3, 0, 1)
        self.assertEqual(("error", "HTTP 401"), (rec["status"], rec["stop_reason"]))
        self.assertEqual("error", build([], 2, 0, 1)["status"])
        self.assertEqual("error", build([], 1, 0, 1)["status"], "a crash is an error")
        rec = build([{"event": "cancelled", "reason": "interrupted"}], 130, 0, 1)
        self.assertEqual("cancelled", rec["status"])

    def test_result_changed_tracks_mutations_not_reads(self):
        build = ACT["build_result"]
        read = {"event": "command", "command": "df -h", "risk": "safe", "exit_code": 0,
                "read_only": True}
        self.assertFalse(build([read], 0, 0, 1)["changed"])
        batch = {"event": "command", "command": "uptime", "risk": "safe", "exit_code": 0}
        self.assertFalse(build([batch], 0, 0, 1)["changed"], "batch reads carry no flag")
        fix = {"event": "command", "command": "systemctl restart nginx", "risk": "mutating",
               "exit_code": 0, "read_only": False, "approval": "pre_approved",
               "pattern": "systemctl restart .*"}
        rec = build([read, fix], 0, 0, 1)
        self.assertTrue(rec["changed"])
        self.assertEqual("pre_approved", rec["commands"][1]["approval"])
        edit = {"event": "file_edit", "action": "write", "path": "/etc/x", "ok": True}
        self.assertTrue(build([edit], 0, 0, 1)["changed"])
        failed_edit = {"event": "file_edit", "action": "write", "path": "/etc/x", "ok": False}
        self.assertFalse(build([failed_edit], 0, 0, 1)["changed"])

    def test_result_file_is_written_atomically_and_private(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "result.json")
            self.assertTrue(ACT["write_result_file"](path, {"schema": "act.result/1"}))
            self.assertEqual(0o600, os.stat(path).st_mode & 0o777)
            with open(path) as f:
                self.assertEqual({"schema": "act.result/1"}, json.load(f))
            self.assertEqual(["result.json"], os.listdir(d), "no temp file left behind")
            self.assertFalse(ACT["write_result_file"](os.path.join(d, "missing", "r.json"), {}))

    def _cli(self, *argv, env_extra=None):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "result.json")
            env = {k: v for k, v in os.environ.items()
                   if not k.startswith(("GENAI_", "ACT_", "ASKSAGE_"))}
            env.update({"ACT_CONFIG": os.path.join(d, "none.json"), "HOME": d})
            env.update(env_extra or {})
            proc = subprocess.run([sys.executable, ACT_PATH, "--non-interactive",
                                   "--result-file", path] + list(argv),
                                  env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
            with open(path) as f:
                return proc, json.load(f)

    def test_result_file_is_written_when_setup_fails(self):
        proc, rec = self._cli("check nginx")
        self.assertEqual(2, proc.returncode)
        self.assertEqual("error", rec["status"])
        self.assertEqual("check nginx", rec["task"])
        self.assertEqual(list(ACT["RESULT_KEYS"]), list(rec))

    def test_bad_allow_pattern_exits_2_with_a_result(self):
        proc, rec = self._cli("--allow", "systemctl restart (nginx", "check nginx",
                              env_extra={"GENAI_KEY": "test-only"})
        self.assertEqual(2, proc.returncode)
        self.assertIn("invalid --allow pattern", proc.stderr)
        self.assertEqual("error", rec["status"])
        self.assertIn("invalid --allow pattern", rec["stop_reason"])


class Pseudonymization0618Tests(unittest.TestCase):
    """0.6.18: host names, domains, IP addresses, user names and e-mail addresses are replaced
    with placeholders in every model request, and translated back in every reply."""

    TEXT = ("stigman01.example.mil (10.20.30.41) talks to 10.20.30.1; STIGMAN01 is up; "
            "user jdoe in /home/jdoe mails jdoe@example.mil; files nginx.conf setup.py "
            "log.info java.io; 127.0.0.1 0.0.0.0 255.255.255.0 ::1 12:34:56 "
            "00:1a:2b:3c:4d:5e fe80::1c2:3ff:fe4d:5e6f db-core7 ready")
    REAL = ("stigman01", "STIGMAN01", "example.mil", "10.20.30.41", "10.20.30.1", "jdoe",
            "fe80::1c2:3ff:fe4d:5e6f", "db-core7")

    def _p(self):
        return ACT["Pseudonymizer"](enabled=True, extra_names=["db-core7"], users=["jdoe"],
                                    hosts=["stigman01"])

    def test_nothing_real_survives_and_the_mapping_round_trips_exactly(self):
        p = self._p()
        masked = p.mask(self.TEXT)
        for real in self.REAL:
            self.assertNotIn(real, masked, real)
        self.assertEqual(self.TEXT, p.unmask(masked), "byte-exact round trip")
        self.assertEqual(masked, p.mask(p.unmask(masked)), "stable across history re-sends")

    def test_non_identifiers_are_left_alone(self):
        masked = self._p().mask(self.TEXT)
        for keep in ("nginx.conf", "setup.py", "log.info", "java.io", "127.0.0.1", "0.0.0.0",
                     "255.255.255.0", "::1", "12:34:56", "00:1a:2b:3c:4d:5e"):
            self.assertIn(keep, masked, keep)

    def test_case_variants_share_a_number_but_reverse_exactly(self):
        p = self._p()
        masked = p.mask("stigman01 and STIGMAN01")
        low, up = masked.split(" and ")
        self.assertEqual(low.upper(), up)
        self.assertEqual("stigman01 and STIGMAN01", p.unmask(masked))

    def test_ipv4_keeps_subnets_and_unseen_hosts_in_a_known_subnet_reverse(self):
        p = self._p()
        a, b = p.mask("10.20.30.41 10.20.30.1").split()
        self.assertEqual(a.rsplit(".", 1)[0], b.rsplit(".", 1)[0], "same /24 stays the same /24")
        self.assertTrue(a.startswith("198.18."))
        gateway = a.rsplit(".", 1)[0] + ".254"          # never seen, same pseudo subnet
        self.assertEqual("ping 10.20.30.254", p.unmask("ping " + gateway))
        self.assertEqual("ping 198.19.7.7", p.unmask("ping 198.19.7.7"), "unknown prefix untouched")

    def test_email_and_fqdn_reuse_the_same_user_and_domain_placeholders(self):
        p = self._p()
        masked = p.mask("jdoe jdoe@example.mil example.mil stigman01.example.mil")
        user, email, domain, fqdn = masked.split()
        self.assertEqual(email, user + "@" + domain)
        self.assertTrue(fqdn.endswith("." + domain) and domain.endswith(".invalid"))

    def test_placeholders_never_collide_with_text_already_present(self):
        p = self._p()
        masked = p.mask("host-1 user-1 stigman01 jdoe")
        self.assertTrue(masked.startswith("host-1 user-1 "))
        self.assertNotIn(" host-1 ", " " + masked.split(" ", 2)[2] + " ")
        self.assertEqual("host-1 user-1 stigman01 jdoe", p.unmask(masked))

    def test_a_reply_json_stays_valid_json_after_reversal(self):
        p = self._p()
        cmd = p.mask("ssh jdoe@stigman01.example.mil 'cat /home/jdoe/x; ping 10.20.30.41'")
        reply = json.dumps({"action": "run", "command": cmd})
        back = json.loads(p.unmask(reply))
        self.assertEqual("ssh jdoe@stigman01.example.mil 'cat /home/jdoe/x; ping 10.20.30.41'",
                         back["command"])

    def test_a_recapitalized_placeholder_still_maps_back(self):
        p = self._p()
        placeholder = p.mask("stigman01")
        self.assertEqual("stigman01 is down", p.unmask(placeholder.capitalize() + " is down"))
        self.assertEqual("Host-99 is down", p.unmask("Host-99 is down"), "unknown stays as written")

    def test_disabled_is_a_no_op(self):
        p = ACT["Pseudonymizer"](enabled=False, users=["jdoe"], hosts=["stigman01"])
        self.assertEqual(self.TEXT, p.mask(self.TEXT))

    def test_the_http_boundary_masks_requests_and_unmasks_replies(self):
        m = runpy.run_path(ACT_PATH, run_name="act_pseudo_boundary")
        captured = {}
        g = m["_one_llm_call"].__globals__
        g["PSEUDONYMIZE"] = True
        g["_PSEUDO"] = m["Pseudonymizer"](enabled=True, extra_names=["db-core7"], users=["jdoe"],
                                          hosts=["stigman01"])

        class FakeResponse:
            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *exc):
                return False

            def read(self_inner, *a):
                user = captured["payload"]["messages"][-1]["content"]
                host = re.search(r"host-\d+", user).group(0)
                ip = re.search(r"198\.1[89]\.\d+\.\d+", user).group(0)
                reply = json.dumps({"action": "run", "command": "ping -c1 %s && ssh %s" % (ip, host)})
                return json.dumps({"choices": [{"message": {"content": reply}}]}).encode()

        def fake_urlopen(req, timeout=None, context=None):
            captured["payload"] = json.loads(req.data.decode())
            return FakeResponse()

        g["urllib"].request.urlopen = fake_urlopen
        messages = [{"role": "system", "content": "You are an agent on stigman01."},
                    {"role": "user", "content": "db-core7 at 10.20.30.41 is down; ask jdoe"}]
        reply, _b, _e, _r = m["_one_llm_call"](messages, 5, False, False)
        wire = json.dumps(captured["payload"])
        for real in ("stigman01", "db-core7", "10.20.30.41", "jdoe"):
            self.assertNotIn(real, wire, real)
        self.assertIn("PRIVACY:", captured["payload"]["messages"][0]["content"])
        self.assertEqual("ping -c1 10.20.30.41 && ssh db-core7", json.loads(reply)["command"])
        self.assertEqual("db-core7 at 10.20.30.41 is down; ask jdoe", messages[1]["content"],
                         "the caller's history is never modified")

    def test_the_ask_backend_is_masked_too(self):
        m = runpy.run_path(ACT_PATH, run_name="act_pseudo_ask")
        g = m["call_ask_backend"].__globals__
        g["PSEUDONYMIZE"] = True
        g["_PSEUDO"] = m["Pseudonymizer"](enabled=True, users=[], hosts=["stigman01"])
        seen = {}

        def fake_run(argv, input=None, **kw):
            seen["prompt"] = input
            host = re.search(r"host-\d+", input).group(0)
            return subprocess.CompletedProcess(argv, 0, stdout="restart " + host, stderr="")

        with mock.patch.object(g["subprocess"], "run", fake_run):
            out = m["call_ask_backend"]([{"role": "user", "content": "stigman01 is down"}], 5)
        self.assertNotIn("stigman01", seen["prompt"])
        self.assertEqual("restart stigman01", out)

    def test_end_to_end_the_model_never_sees_real_names_and_commands_run_real(self):
        import http.server
        bodies = []

        class Model(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                bodies.append(body)
                msgs = json.loads(body)["messages"]
                start = max(i for i, x in enumerate(msgs)
                            if x["role"] == "user" and x["content"].startswith("Task:"))
                task = msgs[start]["content"]
                later = [x for x in msgs[start + 1:] if x.get("content") != "{"]   # prefill turn
                users = [x["content"] for x in later if x["role"] == "user"]
                if not any(x["role"] == "assistant" for x in later):
                    host = (re.search(r"host-\d+", task) or re.search(r"db-core7", task)).group(0)
                    ip = (re.search(r"198\.1[89]\.\d+\.\d+", task)
                          or re.search(r"10\.20\.30\.41", task)).group(0)
                    act_ = {"action": "plan", "requires_host": True,
                            "goals": [{"id": "g1", "description": "Inspect the host"}],
                            "steps": [{"id": "look", "description": "Echo the host and address",
                                       "verification": "the echo prints them", "goal_ids": ["g1"]}],
                            "next_action": {"action": "run", "step_id": "look", "risk": "safe",
                                            "reason": "read", "command": "echo %s %s" % (host, ip)}}
                else:
                    act_ = {"action": "finish", "message": "ROOT CAUSE: saw " + " ".join(
                        re.findall(r"host-\d+|198\.1[89]\.\d+\.\d+", users[-1])[:2])}
                out = json.dumps({"choices": [{"message": {"content": json.dumps(act_)}}]}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Model)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            def run(*extra):
                bodies.clear()
                with tempfile.TemporaryDirectory() as d:
                    path = os.path.join(d, "result.json")
                    env = {k: v for k, v in os.environ.items()
                           if not k.startswith(("GENAI_", "ACT_", "ASKSAGE_"))}
                    env.update({"ACT_CONFIG": os.path.join(d, "none.json"), "HOME": d,
                                "GENAI_KEY": "test-only", "GENAI_MODEL": "m", "ACT_TOOLS": "0",
                                "GENAI_URL": "http://127.0.0.1:%d/v1/chat/completions"
                                             % server.server_address[1],
                                "ACT_MODEL_DISCOVERY": "0", "ACT_PSEUDO_NAMES": "db-core7"})
                    proc = subprocess.run(
                        [sys.executable, ACT_PATH, "--non-interactive", "--result-file", path]
                        + list(extra) + ["db-core7.example.mil at 10.20.30.41 is slow; look"],
                        env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
                    with open(path) as f:
                        return proc, json.load(f)

            proc, rec = run()
            self.assertEqual(0, proc.returncode, proc.stdout[-2000:] + json.dumps(rec)[:800])
            self.assertTrue(bodies)
            for body in bodies:
                for real in ("db-core7", "example.mil", "10.20.30.41"):
                    self.assertNotIn(real, body, real)
            self.assertEqual("echo db-core7 10.20.30.41", rec["commands"][0]["command"],
                             "the placeholder the model used ran as the real value")
            self.assertIn("db-core7", rec["summary"])
            self.assertIn("10.20.30.41", rec["summary"])

            proc, rec = run("--no-pseudonymize")
            self.assertTrue(any("db-core7" in b for b in bodies), "switch turns masking off")
        finally:
            server.shutdown()


class SystemctlStateExit0618Tests(unittest.TestCase):
    def test_state_verbs_report_through_the_exit_code(self):
        ok = ACT["benign_nonzero_exit"]
        self.assertTrue(ok("systemctl status nginx --no-pager", 3))
        self.assertTrue(ok("systemctl is-active nginx", 3))
        self.assertTrue(ok("systemctl is-failed nginx", 1))
        self.assertTrue(ok("systemctl is-enabled nginx", 1))
        self.assertTrue(ok("systemctl status nosuch", 4))
        self.assertFalse(ok("systemctl restart nginx", 3), "a failed change is still a failure")
        self.assertFalse(ok("systemctl status nginx", 5))
        self.assertFalse(ok("systemctl status nginx | head", 3))
        self.assertTrue(ok("grep x f", 1))
        self.assertFalse(ok("grep x f", 2))


class RedactionAdditions0618Tests(unittest.TestCase):
    def test_url_credentials_and_mysql_passwords_are_redacted(self):
        safe = ACT["model_safe_text"]
        self.assertEqual("git clone https://jdoe:[REDACTED]@git.example.mil/x.git",
                         safe("git clone https://jdoe:hunter22@git.example.mil/x.git")[0])
        self.assertEqual("mysql -u root -p[REDACTED] -h db1 stigman",
                         safe("mysql -u root -pS3cretPass -h db1 stigman")[0])
        text = "find / -perm -4000 -print; mysql -p stigman"
        self.assertEqual(text, safe(text)[0], "flags that are not glued passwords stay")


class PseudoConfig0618Tests(unittest.TestCase):
    def test_setup_keeps_hand_set_privacy_settings(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            g = ACT["save_user_config"].__globals__
            with mock.patch.dict(g["_USER_CONFIG"], {"pseudonymize": False, "pseudo_names": ["db-core7"]}):
                ACT["save_user_config"](path)
            with open(path) as f:
                saved = json.load(f)
            self.assertIs(False, saved["pseudonymize"])
            self.assertEqual(["db-core7"], saved["pseudo_names"])


class _GatewayResponse(object):
    def __init__(self, data):
        self._data = data
        self.status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, *a):
        return self._data


class FakeGateway(object):
    """urlopen stand-in for a gateway that serves BOTH request formats, like the high side:
    each model is served on some formats only; gpt-5 refuses temperature != 1."""
    FINISH = {"thought": "done", "message": "OK"}

    def __init__(self, serves, missing=()):
        self.serves = serves              # model -> set of formats that serve it
        self.missing = set(missing)       # formats whose endpoint does not exist (404)
        self.requests = []                # (format, model, body, headers)

    def __call__(self, req, timeout=None, context=None):
        import urllib.error
        url = req.full_url
        body = json.loads(req.data.decode()) if req.data else {}
        headers = {k.lower(): v for k, v in req.header_items()}
        fmt = "anthropic" if url.endswith("/messages") else "openai"
        if url.endswith("/models"):
            fmt = "models"
        self.requests.append((fmt, body.get("model"), body, headers))
        code, obj = self.handle(fmt, body, headers)
        data = json.dumps(obj).encode()
        if code != 200:
            raise urllib.error.HTTPError(url, code, "error", {}, io.BytesIO(data))
        return _GatewayResponse(data)

    def handle(self, fmt, body, headers):
        if fmt == "models":
            return 200, {"data": [{"id": m} for m in self.serves]}
        if fmt in self.missing:
            return 404, {"detail": "Not Found"}
        model = body.get("model")
        if fmt not in self.serves.get(model, ()):
            if fmt == "anthropic":
                return 400, {"type": "error", "error": {"type": "invalid_request_error",
                                                         "message": "model: %s not found" % model}}
            return 400, {"error": {"message": "Invalid model name passed in model=%s" % model}}
        if model == "gpt-5" and body.get("temperature") not in (None, 1):
            return 400, {"error": {"message": "Unsupported value: 'temperature' does not support "
                                               "0.2 with this model. Only the default (1) value is "
                                               "supported.", "param": "temperature"}}
        if fmt == "anthropic":
            if headers.get("anthropic-version") != "2023-06-01":
                return 400, {"type": "error", "error": {"message": "anthropic-version required"}}
            if "response_format" in body or "max_tokens" not in body:
                return 400, {"type": "error", "error": {"message": "bad body"}}
            roles = [m["role"] for m in body["messages"]]
            if roles[0] != "user" or any(a == b for a, b in zip(roles, roles[1:])) \
                    or "system" in roles:
                return 400, {"type": "error", "error": {"message": "bad roles %r" % roles}}
            if body.get("tools"):
                return 200, {"type": "message", "content": [
                    {"type": "text", "text": "Sure."},
                    {"type": "tool_use", "id": "t1", "name": "finish", "input": self.FINISH}],
                    "stop_reason": "tool_use", "usage": {"input_tokens": 3, "output_tokens": 4}}
            text = json.dumps(dict(self.FINISH, action="finish"))
            return 200, {"type": "message", "content": [{"type": "text", "text": text}],
                         "stop_reason": "end_turn"}
        if body.get("tools"):
            return 200, {"choices": [{"message": {"tool_calls": [{"function": {
                "name": "finish", "arguments": json.dumps(self.FINISH)}}]}}]}
        return 200, {"choices": [{"message": {
            "content": json.dumps(dict(self.FINISH, action="finish"))}}]}


class EndpointFormat0619Tests(unittest.TestCase):
    """0.6.19: the OpenAI and Anthropic request formats, reading each 400, and :probe."""

    def fresh(self, name, **env):
        with mock.patch.dict(os.environ, env):
            m = runpy.run_path(ACT_PATH, run_name=name)
        g = m["call_llm"].__globals__
        g["API_URL"] = "https://gw.test/v1/chat/completions"
        g["_PROVIDER_STATE"]["genai"]["url"] = g["API_URL"]
        g["KEY"] = g["_PROVIDER_STATE"]["genai"]["key"] = "gw-test-key"
        g["PROVIDER"] = "genai"
        g["NDJSON_MODE"] = True
        return m, g

    def test_urls_are_derived_by_swapping_the_ending(self):
        self.assertEqual("https://h/v1/messages",
                         ACT["derived_anthropic_url"]("https://h/v1/chat/completions"))
        self.assertEqual("https://h/v1/messages", ACT["derived_anthropic_url"]("https://h/v1/messages/"))
        self.assertEqual("https://h/v1/messages", ACT["derived_anthropic_url"]("https://h/v1"))
        self.assertEqual("https://h/v1/chat/completions", ACT["chat_url"]("https://h/v1/messages"))
        self.assertEqual("https://h/v1/chat/completions",
                         ACT["chat_url"]("https://h/v1/chat/completions"))

    def test_anthropic_body_follows_the_messages_api_rules(self):
        m, g = self.fresh("act_0619_body")
        send = [{"role": "system", "content": "sys one"},
                {"role": "system", "content": "sys two (placeholder note)"},
                {"role": "assistant", "content": "earlier"},
                {"role": "user", "content": "a"}, {"role": "user", "content": "  "},
                {"role": "assistant", "content": "b  "}]
        body = m["anthropic_payload"](send, "claude-x", False, False)
        self.assertEqual("sys one\n\nsys two (placeholder note)", body["system"])
        self.assertEqual(["user", "assistant", "user", "assistant"],
                         [t["role"] for t in body["messages"]])
        self.assertEqual("(start)", body["messages"][0]["content"])
        self.assertEqual("a\n\n(empty)", body["messages"][2]["content"])
        self.assertEqual("b", body["messages"][3]["content"])       # no trailing space at the end
        self.assertEqual(g["MAX_TOKENS"], body["max_tokens"])
        self.assertNotIn("response_format", body)
        self.assertNotIn("tools", body)
        pre = m["anthropic_payload"]([{"role": "user", "content": "go"}], "c", False, True)
        self.assertEqual({"role": "assistant", "content": "{"}, pre["messages"][-1])
        tools = m["anthropic_payload"]([{"role": "user", "content": "go"}], "c", True, True)
        self.assertEqual(["user"], [t["role"] for t in tools["messages"]])   # no prefill with tools
        self.assertEqual({"type": "any"}, tools["tool_choice"])
        self.assertTrue(all(set(t) == {"name", "description", "input_schema"}
                            for t in tools["tools"]))
        no_choice = m["anthropic_payload"]([{"role": "user", "content": "go"}], "c", True, False,
                                           temperature=False, tool_choice=False)
        self.assertNotIn("tool_choice", no_choice)
        self.assertNotIn("temperature", no_choice)

    def test_anthropic_reply_is_normalized_to_the_openai_shape(self):
        norm = ACT["normalize_anthropic_response"]
        out = norm({"type": "message", "content": [
            {"type": "text", "text": "Checking."},
            {"type": "tool_use", "id": "t", "name": "run", "input": {"command": "uptime"}}],
            "stop_reason": "tool_use", "usage": {"input_tokens": 5, "output_tokens": 2}})
        msg = out["choices"][0]["message"]
        self.assertEqual("Checking.", msg["content"])
        self.assertEqual("tool_use", out["choices"][0]["finish_reason"])
        self.assertEqual(7, out["usage"]["total_tokens"])
        self.assertEqual("run", json.loads(ACT["_extract_tool_action"](out))["action"])
        text = norm({"content": [{"type": "text", "text": '{"action":"finish"}'}]})
        self.assertEqual('{"action":"finish"}', ACT["_extract_reply"](text))
        err = {"type": "error", "error": {"message": "nope"}}
        self.assertIs(err, norm(err))
        openai = {"choices": []}
        self.assertIs(openai, norm(openai))

    def test_classifier_reads_the_named_field(self):
        field = ACT["rejected_field"]
        allon = {"token_param", "temperature", "tool_choice", "tools", "json", "prefill"}
        self.assertEqual("token_param", field("Use 'max_completion_tokens' instead", allon))
        self.assertEqual("temperature", field("Unsupported value: 'temperature'", allon))
        self.assertEqual("tool_choice", field("tool_choice 'required' is not supported", allon))
        self.assertEqual("tools", field("tools are not supported by this deployment", allon))
        self.assertEqual("json", field("response_format unsupported", allon))
        self.assertEqual("prefill", field("This model does not support assistant message "
                                          "prefill. The conversation must end with a user "
                                          "message.", allon))
        self.assertIsNone(field("Invalid model name passed in model=claude-x", allon))
        # a field that is not on the wire does not count
        self.assertIsNone(field("Unsupported value: 'temperature'", {"tools"}))
        reason = ACT["api_error_reason"]
        self.assertEqual("model: x not found",
                         reason('{"type":"error","error":{"message":"model: x not found"}}'))
        self.assertEqual("Not Found", reason('{"detail": "Not Found"}'))
        self.assertEqual("plain text", reason("plain\n  text"))

    def test_claude_refused_on_chat_switches_to_messages_and_is_remembered(self):
        m, g = self.fresh("act_0619_switch")
        gw = FakeGateway({"gpt-4.1": {"openai"}, "claude-x": {"anthropic"}})
        g["MODEL"] = "claude-x"
        g["_PROVIDER_STATE"]["genai"]["formats"] = {}
        g["preferred_format"] = lambda model=None: "openai"   # force the wrong guess first
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "hi"}]))
            self.assertEqual(["openai", "anthropic"], [r[0] for r in gw.requests])
            anth = gw.requests[1]
            self.assertEqual("2023-06-01", anth[3]["anthropic-version"])
            self.assertEqual("gw-test-key", anth[3]["x-api-key"])
            self.assertNotIn("response_format", anth[2])
            self.assertEqual("anthropic", g["_PROVIDER_STATE"]["genai"]["formats"]["claude-x"])
            gw.requests[:] = []
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "again"}]))
            self.assertEqual(["anthropic"], [r[0] for r in gw.requests])   # straight there
            # gpt-4.1 on the same gateway is untouched: OpenAI, with tools and temperature
            g["MODEL"] = "gpt-4.1"
            gw.requests[:] = []
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "x"}]))
            self.assertEqual(["openai"], [r[0] for r in gw.requests])
            self.assertIn("temperature", gw.requests[0][2])

    def test_an_unlearned_model_is_sent_as_before_then_learned(self):
        # No guessing from the name (AskSage serves its *-claude-* models on chat/completions):
        # an unlearned model goes to the configured URL's endpoint, exactly as before 0.6.19,
        # and a model served only on /messages costs one refused request, once.
        m, g = self.fresh("act_0619_claude_first")
        gw = FakeGateway({"claude-sonnet-4-5": {"anthropic"}})
        g["MODEL"] = "claude-sonnet-4-5"
        g["_PROVIDER_STATE"]["genai"]["formats"] = {}
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "hi"}]))
            self.assertEqual(["openai", "anthropic"], [r[0] for r in gw.requests])
            gw.requests[:] = []
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "again"}]))
        self.assertEqual(["anthropic"], [r[0] for r in gw.requests])
        self.assertEqual("openai", m["preferred_format"]("google-claude-45-sonnet"))

    def test_temperature_refusal_is_dropped_for_that_model_only(self):
        # 0.6.22: ACT_TEMPERATURE=auto no longer sends one to gpt-5 at all; a forced value
        # keeps this refusal ladder exercised.
        m, g = self.fresh("act_0619_temperature", ACT_TEMPERATURE="0.2")
        gw = FakeGateway({"gpt-5": {"openai"}, "gpt-4.1": {"openai"}})
        g["MODEL"] = "gpt-5"
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "hi"}]))
            self.assertEqual([True, False], ["temperature" in r[2] for r in gw.requests])
            self.assertTrue(all(r[0] == "openai" for r in gw.requests))   # no endpoint switch
            self.assertTrue(gw.requests[1][2].get("tools"))                # tools kept
            g["MODEL"] = "gpt-4.1"
            gw.requests[:] = []
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "x"}]))
            self.assertIn("temperature", gw.requests[0][2])

    def test_model_refused_everywhere_reports_both_reasons(self):
        m, g = self.fresh("act_0619_neither")
        gw = FakeGateway({"gpt-4.1": {"openai"}})
        g["MODEL"] = "gemini-x"
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            with self.assertRaises(RuntimeError) as ctx:
                m["call_llm"]([{"role": "user", "content": "hi"}])
        text = str(ctx.exception)
        self.assertIn("Request to 'genai' (model gemini-x) failed (HTTP 400)", text)
        self.assertIn("OpenAI endpoint (https://gw.test/v1/chat/completions): HTTP 400 Invalid "
                      "model name passed in model=gemini-x", text)
        self.assertIn("Anthropic endpoint (https://gw.test/v1/messages): HTTP 400 model: "
                      "gemini-x not found", text)
        self.assertIn(":probe", text)
        self.assertNotIn("gw-test-key", text)
        self.assertLessEqual(len(gw.requests), 12)

    def test_forced_format_never_switches(self):
        m, g = self.fresh("act_0619_forced", ACT_API_FORMAT="openai")
        gw = FakeGateway({"claude-x": {"anthropic"}})
        g["MODEL"] = "claude-x"
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            with self.assertRaises(RuntimeError):
                m["call_llm"]([{"role": "user", "content": "hi"}])
        self.assertEqual({"openai"}, {r[0] for r in gw.requests})

    def test_missing_anthropic_endpoint_returns_to_openai_without_optional_fields(self):
        m, g = self.fresh("act_0619_404")
        gw = FakeGateway({"gpt-4.1": {"openai"}}, missing={"anthropic"})
        calls = {"n": 0}
        real = gw.handle

        def picky(fmt, body, headers):
            # an unnamed 400 while tools are on; fine once they are gone
            if fmt == "openai" and body.get("tools"):
                return 400, {"error": {"message": "Bad Request"}}
            return real(fmt, body, headers)
        gw.handle = picky
        g["MODEL"] = "gpt-4.1"
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "hi"}]))
        # Since 0.7.6 an unnamed 400 is first tried again with the two older output limits.
        self.assertEqual(["openai", "openai", "openai", "anthropic", "openai"], [r[0] for r in gw.requests])
        self.assertEqual([16384, 4096], [r[2].get("max_tokens") for r in gw.requests[1:3]])
        self.assertFalse(gw.requests[4][2].get("tools"))
        self.assertEqual("openai", g["_PROVIDER_STATE"]["genai"]["formats"]["gpt-4.1"])

    def test_missing_openai_endpoint_is_not_retried(self):
        m, g = self.fresh("act_0619_404_first")
        gw = FakeGateway({"gpt-4.1": {"openai", "anthropic"}}, missing={"openai"})
        real = gw.handle

        def picky(fmt, body, headers):
            if fmt == "anthropic" and body.get("tools"):
                return 400, {"type": "error", "error": {"message": "Bad Request"}}
            return real(fmt, body, headers)
        gw.handle = picky
        g["MODEL"] = "gpt-4.1"
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            self.assertIn("finish", m["call_llm"]([{"role": "user", "content": "hi"}]))
        # 404 on chat/completions -> messages (refused with tools; since 0.7.6 tried again with the
        # two older output limits) -> messages without tools; never back to the endpoint that does not exist
        self.assertEqual(["openai", "anthropic", "anthropic", "anthropic", "anthropic"],
                         [r[0] for r in gw.requests])
        self.assertEqual([16384, 4096], [r[2].get("max_tokens") for r in gw.requests[2:4]])
        self.assertFalse(gw.requests[4][2].get("tools"))
        self.assertEqual("anthropic", g["_PROVIDER_STATE"]["genai"]["formats"]["gpt-4.1"])

    def test_race_sends_each_model_in_its_own_format(self):
        m, g = self.fresh("act_0619_race")
        gw = FakeGateway({"gpt-4.1": {"openai"}, "claude-x": {"anthropic"}})
        g["MODEL"] = "gpt-4.1"
        g["RACE_MODELS_ENV"] = "claude-x"
        g["_PROVIDER_STATE"]["genai"]["formats"] = {"claude-x": "anthropic"}   # learned earlier
        with mock.patch.object(m["urllib"].request, "urlopen", gw):
            candidates, dropped, _t = m["race_llm"]([{"role": "user", "content": "hi"}], timeout=5)
        self.assertEqual({"gpt-4.1", "claude-x"}, {mid for mid, _r in candidates})
        self.assertEqual({}, dropped)
        self.assertEqual({("openai", "gpt-4.1"), ("anthropic", "claude-x")},
                         {(r[0], r[1]) for r in gw.requests})

    def test_learned_formats_go_to_an_existing_setup_file_without_the_key(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            m, g = self.fresh("act_0619_persist", ACT_CONFIG=path)
            with mock.patch.dict(os.environ, {"ACT_CONFIG": path}):
                # no setup file: nothing is created
                self.assertTrue(m["learn_model_format"]("claude-x", "anthropic"))
                self.assertFalse(os.path.exists(path))
                with open(path, "w") as f:
                    json.dump({"version": 1, "provider": "genai", "providers": {
                        "genai": {"key": "saved-key", "url": "https://gw.test/v1/chat/completions",
                                  "model": "gpt-4.1"}}}, f)
                g["KEY"] = g["_PROVIDER_STATE"]["genai"]["key"] = "key-from-env-var"
                self.assertTrue(m["learn_model_format"]("gpt-4.1", "openai"))
                with open(path) as f:
                    saved = json.load(f)
            genai = saved["providers"]["genai"]
            self.assertEqual("saved-key", genai["key"])               # the env key never lands
            self.assertEqual({"claude-x": "anthropic", "gpt-4.1": "openai"}, genai["formats"])
            self.assertEqual(0o600, stat.S_IMODE(os.stat(path).st_mode))
            with mock.patch.dict(os.environ, {"ACT_CONFIG": path}):
                reloaded = runpy.run_path(ACT_PATH, run_name="act_0619_reload")
            self.assertEqual("openai", reloaded["_PROVIDER_STATE"]["genai"]["formats"]["gpt-4.1"])
            self.assertEqual(("openai", False), (reloaded["model_format"]("gpt-4.1")))

    def test_setup_saves_the_format_fields(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "config.json")
            m, g = self.fresh("act_0619_save")
            g["_PROVIDER_STATE"]["genai"].update({"anthropic_url": "https://gw.test/anthropic/v1/messages",
                                                  "format": "anthropic",
                                                  "formats": {"claude-x": "anthropic"}})
            m["save_user_config"](path)
            with open(path) as f:
                providers = json.load(f)["providers"]
            genai = providers["genai"]
            self.assertEqual("https://gw.test/anthropic/v1/messages", genai["anthropic_url"])
            self.assertEqual("anthropic", genai["format"])
            self.assertEqual({"claude-x": "anthropic"}, genai["formats"])
            # a plain OpenAI-only setup has none of the new fields
            beta = providers["genai-beta"]
            self.assertEqual({"key", "url", "model"}, set(beta))

    def test_probe_reports_both_endpoints_and_remembers_the_choice(self):
        m, g = self.fresh("act_0619_probe", ACT_TEMPERATURE="0.2")   # see the test above
        gw = FakeGateway({"gpt-4.1": {"openai"}, "claude-x": {"anthropic"}, "gpt-5": {"openai"}})
        out = io.StringIO()
        with mock.patch.dict(g, {"_USE_COLOR": False}), \
                mock.patch.object(m["urllib"].request, "urlopen", gw):
            chosen = m["probe_models"](["gpt-4.1", "claude-x", "gpt-5", "gemini-x"], out=out)
        text = out.getvalue()
        self.assertEqual({"gpt-4.1": "openai", "claude-x": "anthropic", "gpt-5": "openai",
                          "gemini-x": None}, chosen)
        self.assertIn("OpenAI endpoint    https://gw.test/v1/chat/completions", text)
        self.assertIn("Anthropic endpoint https://gw.test/v1/messages", text)
        self.assertIn("basic HTTP 400: Invalid model name passed in model=claude-x", text)
        self.assertIn("full OK without temperature", text)                     # gpt-5
        self.assertIn("-> neither endpoint accepted this model", text)
        self.assertIn("Summary: gpt-4.1 -> OpenAI, claude-x -> Anthropic, gpt-5 -> OpenAI, "
                      "gemini-x -> neither", text)
        self.assertEqual("anthropic", g["_PROVIDER_STATE"]["genai"]["formats"]["claude-x"])
        self.assertNotIn("gemini-x", g["_PROVIDER_STATE"]["genai"]["formats"])
        # the temperature refusal it found is what the next real turn uses
        self.assertIs(False, g["_TEMPERATURE_SUPPORT"][m["_support_key"]("openai", "gpt-5")])
        self.assertNotIn("gw-test-key", text)

    def test_model_list_falls_back_to_the_anthropic_side(self):
        m, g = self.fresh("act_0619_models")
        g["_PROVIDER_STATE"]["genai"]["anthropic_url"] = "https://gw.test/anthropic/v1/messages"
        seen = []

        def urlopen(req, timeout=None, context=None):
            import urllib.error
            seen.append((req.full_url, dict((k.lower(), v) for k, v in req.header_items())))
            if "/anthropic/" not in req.full_url:
                raise urllib.error.HTTPError(req.full_url, 404, "nf", {}, io.BytesIO(b"{}"))
            return _GatewayResponse(json.dumps({"data": [{"id": "claude-x"}]}).encode())
        with mock.patch.object(m["urllib"].request, "urlopen", urlopen):
            self.assertEqual(["claude-x"], m["get_provider_models"]("genai"))
        self.assertEqual(["https://gw.test/v1/models", "https://gw.test/anthropic/v1/models"],
                         [u for u, _h in seen])
        self.assertEqual("2023-06-01", seen[1][1]["anthropic-version"])


if __name__ == "__main__":
    unittest.main()
