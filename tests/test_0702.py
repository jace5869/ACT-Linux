"""0.7.2 model-role resolution, visibility, fallback, and suggestion regressions.

All network calls are mocked. Python 3.6+ compatible.
"""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

ACT = str(Path(__file__).resolve().parents[1] / "act")
LIVE_MODELS = [
    "gemini-4-neon",
    "gemini-4-hydrogen",
    "gemini-4-helium",
    "gpt-4.1-gov",
]


def _http_err(url, code, message):
    body = json.dumps({"error": {"message": message}}).encode("utf-8")
    return urllib.error.HTTPError(url, code, "err", {}, io.BytesIO(body))


def _ok_resp(obj):
    data = json.dumps({"choices": [{"message": {"content": json.dumps(obj)},
                                    "finish_reason": "stop"}]}).encode("utf-8")
    return io.BytesIO(data)


def _plan_and_run():
    return [
        {"action": "plan", "requires_host": True, "steps": [
            {"id": "check", "description": "read marker",
             "verification": "marker output is visible"}]},
        {"action": "run", "step_id": "check", "command": "cat /etc/os-release"},
        {"action": "finish", "message": "done"},
    ]


class Act0702Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.state = self.home / "state" / "act"
        self.cfg = self.home / "config.json"
        env = dict(HOME=tmp.name, XDG_STATE_HOME=str(self.state.parent),
                   ACT_CONFIG=str(self.cfg), GENAI_KEY="placeholder-key",
                   ASKSAGE_KEY="placeholder-asksage-key",
                   GENAI_BETA_KEY="placeholder-beta-key",
                   ACT_MODEL_DISCOVERY="0", PATH=os.environ.get("PATH", ""),
                   NO_COLOR="1")
        patch = mock.patch.dict(os.environ, env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.out, self.err = io.StringIO(), io.StringIO()
        for redir in (contextlib.redirect_stdout(self.out),
                      contextlib.redirect_stderr(self.err)):
            redir.__enter__()
            self.addCleanup(redir.__exit__, None, None, None)

    def load(self):
        g = runpy.run_path(ACT, run_name="act_0702")["main"].__globals__
        g.update(get_provider_models=mock.Mock(return_value=list(LIVE_MODELS)),
                 probe_models=mock.Mock(),
                 _pending_stdin=lambda: False)
        return g

    def write_cfg(self, providers, active="genai"):
        self.cfg.write_text(json.dumps({"version": 1, "provider": active,
                                        "providers": providers}))

    def run_repl(self, g, lines, argv=("act",), run_turn=None):
        if run_turn is not None:
            g["run_turn"] = run_turn
        with mock.patch.object(sys, "argv", list(argv)), \
                mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=lines):
            return g["main"]()


class ResolutionAndMenuTests(Act0702Base):
    def test_exact_user_case_saved_old_model_ignored(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "gemini-3.7-flash",
            "plan_model": "gemini-4-neon",
            "worker_model": "gemini-4-hydrogen",
        }})
        g = self.load()
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])
        self.assertEqual("gemini-4-neon", g["PLAN_MODEL"])
        self.assertEqual("gemini-4-hydrogen", g["WORKER_MODEL"])

        seen = []
        replies = iter(_plan_and_run())

        def fake_urlopen(req, timeout):
            payload = json.loads(req.data.decode("utf-8"))
            seen.append(payload["model"])
            return _ok_resp(next(replies))

        g.update(api_urlopen=fake_urlopen, PREFILL=False, TOOLS_MODE=False,
                 STREAM_SETTING="off",
                 run_command=mock.Mock(return_value=g["CommandResult"](0, stdout="ok\n")))
        rc = g["run_turn"](g["Session"](), "check os", max_steps=5)
        self.assertEqual(0, rc)
        self.assertEqual(["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-hydrogen"], seen)
        self.assertNotIn("gemini-3.7-flash", seen)
        self.assertIn("planning on gemini-4-neon; executing on gemini-4-hydrogen",
                      self.out.getvalue())

        g["print_banner"](self.err)
        self.assertIn("Planner gemini-4-neon", self.err.getvalue())
        self.assertIn("Worker gemini-4-hydrogen", self.err.getvalue())

    def test_menu_picks_take_effect_immediately(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "gemini-3.7-flash",
            "plan_model": "gemini-4-neon",
            "worker_model": "gemini-4-helium",
        }})
        g = self.load()
        seen = []
        replies = iter([
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": "ok"},
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": "ok"},
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": "ok"},
        ])

        def fake_run_turn(session, task, **kw):
            # Capture planning and step models as run_turn routes them.
            seen.append((g["PLAN_MODEL"] or g["MODEL"], g["MODEL"]))
            next(replies)
            next(replies)
            return 0

        rc = self.run_repl(g, [
            ":model", "2", "2", "q",          # pick gemini-4-hydrogen in :model
            "first task",
            ":worker gemini-4-helium",        # pick via :worker
            "second task",
            ":planmodel gemini-4-neon",       # pick via :planmodel
            "third task",
            ":planmodel off",
            ":exit",
        ], run_turn=fake_run_turn)
        self.assertEqual(0, rc)
        self.assertEqual([
            ("gemini-4-neon", "gemini-4-hydrogen"),
            ("gemini-4-neon", "gemini-4-helium"),
            ("gemini-4-neon", "gemini-4-helium"),
        ], seen)
        self.assertEqual("", g["PLAN_MODEL"])

    def test_worker_off_returns_to_next_in_order(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "saved-fallback",
            "plan_model": "gemini-4-neon",
            "worker_model": "gemini-4-hydrogen",
        }})
        # Without env var: saved worker -> :worker off -> saved model
        g = self.load()
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])
        g["_save_role"]("worker_model", "picked-now")
        self.assertEqual("picked-now", g["MODEL"])
        g["_save_role"]("worker_model", "")
        self.assertEqual("saved-fallback", g["MODEL"])

        # With env var: session pick -> :worker off -> env var
        os.environ["GENAI_MODEL"] = "env-model"
        g2 = self.load()
        self.assertEqual("env-model", g2["MODEL"])
        g2["_save_role"]("worker_model", "picked-in-session")
        self.assertEqual("picked-in-session", g2["MODEL"])
        g2["_save_role"]("worker_model", "")
        self.assertEqual("env-model", g2["MODEL"])

    def test_genai_model_env_then_setup_then_restart(self):
        os.environ["GENAI_MODEL"] = "gemini-3.7-flash"
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "plan_model": "gemini-4-neon",
            "worker_model": "gemini-4-hydrogen",
        }})
        g = self.load()
        self.assertEqual("gemini-3.7-flash", g["MODEL"])

        # :status and :model show origin
        g["print_session_status"](g["Session"](), self.out)
        self.assertIn("Worker model  gemini-3.7-flash  (from GENAI_MODEL in your environment)",
                      self.out.getvalue())
        self.out.truncate(0)
        self.out.seek(0)
        self.run_repl(g, [":model", "q", ":exit"])
        self.assertIn("Worker model  gemini-3.7-flash  (from GENAI_MODEL in your environment)",
                      self.out.getvalue())
        self.assertIn("Planner gemini-4-neon", self.err.getvalue())
        self.assertIn("Worker gemini-3.7-flash", self.err.getvalue())

        # :setup picks gemini-4-hydrogen: active now, yellow reminder printed
        self.out.truncate(0)
        self.out.seek(0)
        g["read_secret"] = mock.Mock(return_value="placeholder-key")
        g["read_tty"] = mock.Mock(side_effect=["", "", "1", "2", "n"])
        self.assertTrue(g["invoke_setup"]())
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])
        self.assertEqual("gemini-4-neon", g["PLAN_MODEL"])
        self.assertIn(
            "GENAI_MODEL=gemini-3.7-flash is set in your environment and will be used "
            "again at the next start. Remove it from your shell profile to keep this choice.",
            self.out.getvalue(),
        )

        # Restart with GENAI_MODEL still set -> GENAI_MODEL wins again
        g2 = self.load()
        self.assertEqual("gemini-3.7-flash", g2["MODEL"])

    def test_flag_origin_shown_and_session_pick_overrides_flag(self):
        g = self.load()
        rc = self.run_repl(g, [":status", ":model", "q", ":worker gemini-4-hydrogen", ":exit"],
                           argv=("act", "--model", "flag-model"))
        self.assertEqual(0, rc)
        self.assertIn("Worker model  flag-model  (from --model)", self.out.getvalue())
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])

    def test_each_provider_uses_real_env_var_name(self):
        cases = (
            ("genai", "GENAI_MODEL", "old-genai"),
            ("asksage", "ASKSAGE_MODEL", "old-asksage"),
            ("genai-beta", "GENAI_BETA_MODEL", "old-beta"),
        )
        for provider, env_name, env_val in cases:
            with self.subTest(provider=provider):
                buf = io.StringIO()
                os.environ[env_name] = env_val
                os.environ["ACT_PROVIDER"] = provider
                try:
                    g = self.load()
                    g["print_session_status"](g["Session"](), buf)
                    self.assertIn(
                        "Worker model  {0}  (from {1} in your environment)".format(
                            env_val, env_name),
                        buf.getvalue(),
                    )
                    with contextlib.redirect_stdout(buf):
                        g["_save_role"]("worker_model", "gemini-4-hydrogen")
                    self.assertIn(
                        "{0}={1} is set in your environment and will be used again at the "
                        "next start. Remove it from your shell profile to keep this choice.".format(
                            env_name, env_val),
                        buf.getvalue(),
                    )
                    self.assertEqual("gemini-4-hydrogen", g["MODEL"])
                finally:
                    os.environ.pop(env_name, None)
                    os.environ.pop("ACT_PROVIDER", None)

    def test_menu_never_defaults_to_unavailable_old_model_when_live_list_exists(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "gemini-3.7-flash",
            "plan_model": "retired-planner",
            "worker_model": "retired-worker",
        }})
        g = self.load()
        prompts = []
        g["read_secret"] = mock.Mock(return_value="placeholder-key")

        def fake_tty(prompt, **kw):
            prompts.append(prompt)
            return ""

        g["read_tty"] = fake_tty
        self.assertTrue(g["invoke_setup"]())
        self.assertEqual("gemini-4-neon", g["PLAN_MODEL"])
        self.assertEqual("gemini-4-helium", g["WORKER_MODEL"])
        joined = "\n".join(prompts)
        self.assertNotIn("gemini-3.7-flash", joined)
        self.assertNotIn("retired-planner", joined)
        self.assertNotIn("retired-worker", joined)

        # Offline keeps saved default
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "gemini-3.7-flash",
            "plan_model": "retired-planner",
            "worker_model": "retired-worker",
        }})
        g2 = self.load()
        g2["get_provider_models"].return_value = []
        g2["read_secret"] = mock.Mock(return_value="placeholder-key")
        g2["read_tty"] = mock.Mock(side_effect=["", "", "", ""])
        self.assertTrue(g2["invoke_setup"]())
        self.assertEqual("retired-worker", g2["MODEL"])

    def test_version_is_072(self):
        g = self.load()
        self.assertEqual("0.9.0", g["ACT_VERSION"])
        g["print_banner"](self.err)
        self.assertIn("ACT - Agentic Command Tool 0.9.0", self.err.getvalue())


class FallbackTests(Act0702Base):
    def _configure_roles(self, env_model=None, worker="gemini-4-hydrogen",
                         planner="gemini-4-neon"):
        if env_model:
            os.environ["GENAI_MODEL"] = env_model
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "gemini-3.7-flash",
            "plan_model": planner,
            "worker_model": worker,
        }})
        return self.load()

    def test_403_falls_back_to_worker_then_planner_and_remembers_refused(self):
        g = self._configure_roles(env_model="gemini-3.7-flash")
        calls = []
        replies = iter([
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": "ok"},
        ])

        def fake_urlopen(req, timeout):
            model = json.loads(req.data.decode("utf-8"))["model"]
            calls.append(model)
            if model == "gemini-3.7-flash":
                raise _http_err(req.full_url, 403,
                                "Your team does not have access to this model")
            if model == "gemini-4-hydrogen":
                raise _http_err(req.full_url, 404, "model 'gemini-4-hydrogen' not found")
            return _ok_resp(next(replies))

        g.update(api_urlopen=fake_urlopen, PREFILL=False, TOOLS_MODE=False,
                 STREAM_SETTING="off")
        rc = g["run_turn"](g["Session"](), "say ok", max_steps=4)
        self.assertEqual(0, rc)
        # Turn 1 (planning) runs on neon; turn 2 tries env flash -> 403 -> worker hydrogen -> 404 -> planner neon.
        self.assertEqual([
            "gemini-4-neon",
            "gemini-3.7-flash",
            "gemini-4-hydrogen",
            "gemini-4-hydrogen",  # other endpoint format probe on 404
            "gemini-4-neon",
        ], calls)
        out = self.out.getvalue()
        self.assertIn("gemini-3.7-flash is not available to your key; using gemini-4-hydrogen.", out)
        self.assertIn("gemini-4-hydrogen is not available to your key; using gemini-4-neon.", out)
        self.assertIn(("genai", "gemini-3.7-flash"), g["_REFUSED_MODELS"])
        self.assertIn(("genai", "gemini-4-hydrogen"), g["_REFUSED_MODELS"])

        # Subsequent turn stays on gemini-4-neon and does not retry refused models.
        before = len(calls)
        replies2 = iter([
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": "ok again"},
        ])
        g["api_urlopen"] = lambda req, timeout: (
            calls.append(json.loads(req.data.decode("utf-8"))["model"]),
            _ok_resp(next(replies2)),
        )[1]
        self.assertEqual(0, g["run_turn"](g["Session"](), "again", max_steps=4))
        self.assertEqual(["gemini-4-neon", "gemini-4-neon"], calls[before:])

    def test_400_unknown_model_falls_back(self):
        g = self._configure_roles(env_model="bad-model")
        calls = []
        replies = iter([
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": "ok"},
        ])

        def fake_urlopen(req, timeout):
            model = json.loads(req.data.decode("utf-8"))["model"]
            calls.append(model)
            if model == "bad-model":
                raise _http_err(req.full_url, 400, "unknown model: bad-model")
            return _ok_resp(next(replies))

        g.update(api_urlopen=fake_urlopen, PREFILL=False, TOOLS_MODE=False,
                 STREAM_SETTING="off")
        self.assertEqual(0, g["run_turn"](g["Session"](), "say ok", max_steps=4))
        self.assertIn("bad-model is not available to your key; using gemini-4-hydrogen.",
                      self.out.getvalue())

    def test_401_and_non_model_errors_do_not_fall_back(self):
        cases = (
            (401, "Invalid API key"),
            (403, "quota exceeded for this model"),
            (400, "content policy violation"),
            (403, "Access denied"),
        )
        for code, msg in cases:
            with self.subTest(code=code, msg=msg):
                g = self._configure_roles(env_model="gemini-3.7-flash")
                calls = []

                def fake_urlopen(req, timeout):
                    calls.append(json.loads(req.data.decode("utf-8"))["model"])
                    raise _http_err(req.full_url, code, msg)

                g["api_urlopen"] = fake_urlopen
                rc = g["run_turn"](g["Session"](), "say ok", max_steps=3)
                self.assertEqual(3, rc)
                self.assertNotIn("gemini-4-hydrogen", calls)
                self.assertNotIn("is not available to your key; using", self.out.getvalue())

    def test_network_error_does_not_fall_back(self):
        g = self._configure_roles(env_model="gemini-3.7-flash")
        g["RETRIES"] = 0
        calls = []

        def fake_urlopen(req, timeout):
            calls.append(json.loads(req.data.decode("utf-8"))["model"])
            raise urllib.error.URLError("connection refused")

        g["api_urlopen"] = fake_urlopen
        self.assertEqual(3, g["run_turn"](g["Session"](), "say ok", max_steps=3))
        self.assertNotIn("gemini-4-hydrogen", calls)

    def test_all_refused_names_model_source_and_menu_command(self):
        g = self._configure_roles(env_model="gemini-3.7-flash")

        def fake_urlopen(req, timeout):
            raise _http_err(req.full_url, 403,
                            "Your team does not have access to this model")

        g["api_urlopen"] = fake_urlopen
        rc = g["run_turn"](g["Session"](), "say ok", max_steps=3)
        self.assertEqual(3, rc)
        out = self.out.getvalue()
        self.assertIn("gemini-4-neon", out)
        self.assertIn("saved planner", out)
        self.assertIn(":model", out)

        # Also when only the env model exists in an interactive session
        os.environ["GENAI_MODEL"] = "only-bad"
        self.cfg.write_text(json.dumps({"version": 1, "provider": "genai",
                                        "providers": {"genai": {"key": "placeholder-key"}}}))
        g2 = self.load()
        g2["_INTERACTIVE_SESSION"] = True
        g2["api_urlopen"] = fake_urlopen
        self.out.truncate(0)
        self.out.seek(0)
        rc2 = g2["run_turn"](g2["Session"](), "say ok", max_steps=3)
        self.assertEqual(3, rc2)
        out2 = self.out.getvalue()
        self.assertIn("only-bad", out2)
        self.assertIn("GENAI_MODEL in your environment", out2)
        self.assertIn(":model", out2)

    def test_fallback_preserves_approvals_grading_and_redaction(self):
        g = self._configure_roles(env_model="gemini-3.7-flash")
        g.update(AUTO=False, NONINTERACTIVE=True)
        seen_bodies = []
        replies = iter([
            {"action": "plan", "requires_host": True, "steps": [
                {"id": "change", "description": "modify marker",
                 "verification": "marker updated"}]},
            {"action": "run", "step_id": "change", "command": "touch /tmp/act-0702-never"},
            {"action": "finish", "message": "stopped"},
        ])

        def fake_urlopen(req, timeout):
            body = json.loads(req.data.decode("utf-8"))
            seen_bodies.append(body)
            if body["model"] == "gemini-3.7-flash":
                raise _http_err(req.full_url, 403,
                                "Your team does not have access to this model")
            return _ok_resp(next(replies))

        g.update(api_urlopen=fake_urlopen, PREFILL=False, TOOLS_MODE=False,
                 STREAM_SETTING="off")
        g["run_command"] = mock.Mock(side_effect=AssertionError("must not run without approval"))
        rc = g["run_turn"](g["Session"](), "touch marker with api_key=SITEA_SECRET", max_steps=4)
        self.assertEqual(4, rc)
        g["run_command"].assert_not_called()
        for body in seen_bodies:
            self.assertNotIn("SITEA_SECRET", json.dumps(body))

    def test_no_config_automation_unchanged_and_no_fallback(self):
        g = self.load()
        self.assertEqual("gemini-3.1-pro-preview", g["MODEL"])
        self.assertEqual("", g["PLAN_MODEL"])
        self.assertEqual("", g["WORKER_MODEL"])
        self.assertFalse(g["_fallback_enabled"]())

        # 403 in non-interactive automation without saved roles must NOT fall back
        calls = []
        g["api_urlopen"] = lambda req, timeout: (
            calls.append(json.loads(req.data.decode("utf-8"))["model"]),
            (_ for _ in ()).throw(_http_err(req.full_url, 403,
                                            "Your team does not have access to this model")),
        )[1]
        self.assertEqual(3, g["run_turn"](g["Session"](), "say ok", max_steps=3))
        self.assertEqual(["gemini-3.1-pro-preview"], calls)
        self.assertNotIn("is not available to your key; using", self.out.getvalue())

        # ACT_PLAN_MODEL, ACT_WORKER_MODEL, and race remain unchanged
        os.environ["ACT_PLAN_MODEL"] = "auto-planner"
        os.environ["ACT_WORKER_MODEL"] = "auto-worker"
        g2 = self.load()
        self.assertEqual("gemini-3.1-pro-preview", g2["MODEL"])
        self.assertEqual("auto-planner", g2["PLAN_MODEL"])
        self.assertEqual("auto-worker", g2["WORKER_MODEL"])
        os.environ.pop("ACT_PLAN_MODEL")
        os.environ.pop("ACT_WORKER_MODEL")

        g3 = self.load()
        g3.update(RACE=True, BACKEND="api", race_complete=mock.Mock(
            return_value='{"action":"plan","requires_host":false,"steps":[]}'),
            complete=mock.Mock(return_value='{"action":"finish","message":"done"}'))
        self.assertEqual(0, g3["run_turn"](g3["Session"](), "2+2", max_steps=3))
        g3["race_complete"].assert_called_once()


class DigitsOnlyModelTests(Act0702Base):
    def test_choose_model_no_list_refuses_digits_and_reprompts(self):
        g = self.load()
        g["get_provider_models"].return_value = []
        g["read_tty"] = mock.Mock(side_effect=["6", "gemini-4-hydrogen"])
        picked = g["choose_model"]("gemini-4-neon", [], "Planner model")
        self.assertEqual("gemini-4-hydrogen", picked)
        self.assertIn(
            "The model list did not load, so numbers do not work here. "
            "Type the full model name, or press Enter to keep gemini-4-neon.",
            self.out.getvalue(),
        )
        # Enter default passed to choose_model is never digits only even offline.
        self.out.truncate(0)
        self.out.seek(0)
        g["read_tty"] = mock.Mock(side_effect=["6", ""])
        picked2 = g["choose_model"]("6", [], "Worker model")
        self.assertEqual("gemini-3.1-pro-preview", picked2)
        self.assertIn(
            "press Enter to keep gemini-3.1-pro-preview.",
            self.out.getvalue(),
        )

    def test_choose_model_out_of_range_refuses_and_reprompts(self):
        g = self.load()
        g["read_tty"] = mock.Mock(side_effect=["6", "0", "999999999999", "2"])
        picked = g["choose_model"]("gemini-4-neon", list(LIVE_MODELS), "Worker model")
        self.assertEqual("gemini-4-hydrogen", picked)
        self.assertEqual(
            3,
            self.out.getvalue().count("Choose a listed number or type the model name."),
        )

    def test_saved_model_6_with_neon_hydrogen_runs_on_hydrogen(self):
        raw = json.dumps({"version": 1, "provider": "genai", "providers": {"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "6",
            "plan_model": "gemini-4-neon",
            "worker_model": "gemini-4-hydrogen",
        }}})
        self.cfg.write_text(raw)
        g = self.load()
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])
        self.assertEqual("gemini-4-neon", g["PLAN_MODEL"])
        self.assertEqual("gemini-4-hydrogen", g["WORKER_MODEL"])

        # Startup emits one warning line naming 6 and :setup without rewriting config.
        rc_repl = self.run_repl(g, [":exit"])
        self.assertEqual(0, rc_repl)
        warn_lines = [line for line in self.err.getvalue().splitlines()
                      if "Ignored invalid saved model setting" in line]
        self.assertEqual(1, len(warn_lines))
        self.assertIn("6", warn_lines[0])
        self.assertIn(":setup", warn_lines[0])
        self.assertEqual(raw, self.cfg.read_text())

        seen = []
        replies = iter(_plan_and_run())

        def fake_urlopen(req, timeout):
            seen.append(json.loads(req.data.decode("utf-8"))["model"])
            return _ok_resp(next(replies))

        g.update(api_urlopen=fake_urlopen, PREFILL=False, TOOLS_MODE=False,
                 STREAM_SETTING="off",
                 run_command=mock.Mock(return_value=g["CommandResult"](0, stdout="ok\n")))
        rc = g["run_turn"](g["Session"](), "check os", max_steps=5)
        self.assertEqual(0, rc)
        self.assertEqual(["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-hydrogen"], seen)
        self.assertNotIn("6", seen)
        # Model format discovery may save "formats", but saved "model" is not rewritten.
        self.assertEqual("6", json.loads(self.cfg.read_text())["providers"]["genai"]["model"])

    def test_saved_model_6_alone_uses_default_and_non_interactive_warns(self):
        raw = json.dumps({"version": 1, "provider": "genai", "providers": {"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "6",
        }}})
        self.cfg.write_text(raw)
        g = self.load()
        self.assertEqual("gemini-3.1-pro-preview", g["MODEL"])
        self.assertEqual("", g["PLAN_MODEL"])
        self.assertEqual("", g["WORKER_MODEL"])

        g["agent_loop"] = mock.Mock(return_value=0)
        with mock.patch.object(sys, "argv", ["act", "--non-interactive", "check host"]), \
                mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=AssertionError("must not prompt")):
            self.assertEqual(0, g["main"]())
        warn_lines = [line for line in self.err.getvalue().splitlines()
                      if "Ignored invalid saved model setting" in line]
        self.assertEqual(1, len(warn_lines))
        self.assertIn("6", warn_lines[0])
        self.assertIn(":setup", warn_lines[0])
        self.assertEqual(raw, self.cfg.read_text())

        # Next setup pick replaces saved "6".
        g["read_secret"] = mock.Mock(return_value="placeholder-key")
        g["read_tty"] = mock.Mock(side_effect=["", "", "1", "2", "n"])
        self.assertTrue(g["invoke_setup"]())
        saved = json.loads(self.cfg.read_text())["providers"]["genai"]
        self.assertEqual("gemini-4-neon", saved["model"])
        self.assertEqual("gemini-4-neon", saved["plan_model"])
        self.assertEqual("gemini-4-hydrogen", saved["worker_model"])

    def test_saved_digits_roles_ignored_at_start(self):
        raw = json.dumps({"version": 1, "provider": "genai", "providers": {"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "plan_model": "6",
            "worker_model": "12",
        }}})
        self.cfg.write_text(raw)
        g = self.load()
        self.assertEqual("gemini-3.1-pro-preview", g["MODEL"])
        self.assertEqual("", g["PLAN_MODEL"])
        self.assertEqual("", g["WORKER_MODEL"])
        self.assertFalse(g["_has_saved_roles"]())
        self.assertEqual(0, self.run_repl(g, [":exit"]))
        warn_lines = [line for line in self.err.getvalue().splitlines()
                      if "Ignored invalid saved model setting" in line]
        self.assertEqual(1, len(warn_lines))
        self.assertIn("plan_model='6'", warn_lines[0])
        self.assertIn("worker_model='12'", warn_lines[0])
        self.assertIn(":setup", warn_lines[0])
        self.assertEqual(raw, self.cfg.read_text())

    def test_worker_6_with_and_without_list(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "worker_model": "gemini-4-helium",
        }})
        g = self.load()
        # With live list: out of range refuses and saves nothing; valid index picks model.
        self.assertEqual(0, self.run_repl(g, [":worker 6", ":worker 2", ":exit"]))
        self.assertIn("Choose a listed number or type the model name.", self.out.getvalue())
        saved = json.loads(self.cfg.read_text())["providers"]["genai"]
        self.assertEqual("gemini-4-hydrogen", saved["worker_model"])

        # Without live list: refuses and saves nothing wrong.
        self.out.truncate(0)
        self.out.seek(0)
        g2 = self.load()
        g2["get_provider_models"].return_value = []
        self.assertEqual(0, self.run_repl(g2, [":worker 6", ":exit"]))
        self.assertIn(
            "The model list did not load, so numbers do not work here. "
            "Type the full model name, or press Enter to keep gemini-4-hydrogen.",
            self.out.getvalue(),
        )
        saved2 = json.loads(self.cfg.read_text())["providers"]["genai"]
        self.assertEqual("gemini-4-hydrogen", saved2["worker_model"])

    def test_planmodel_digits_and_zero_stays_off(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "plan_model": "gemini-4-neon",
            "worker_model": "gemini-4-hydrogen",
        }})
        g = self.load()
        self.assertEqual(0, self.run_repl(g, [":planmodel 6", ":planmodel 0", ":planmodel 1", ":exit"]))
        self.assertIn("Choose a listed number or type the model name.", self.out.getvalue())
        self.assertEqual("gemini-4-neon", json.loads(self.cfg.read_text())["providers"]["genai"]["plan_model"])

        # Also :planmodel 0 turns planner off.
        g2 = self.load()
        self.assertEqual(0, self.run_repl(g2, [":planmodel 0", ":exit"]))
        self.assertEqual("", json.loads(self.cfg.read_text())["providers"]["genai"]["plan_model"])
        self.assertEqual("", g2["PLAN_MODEL"])

        # Without live list, :planmodel 6 refuses and keeps existing planner.
        g3 = self.load()
        g3["get_provider_models"].return_value = []
        self.assertEqual(0, self.run_repl(g3, [":planmodel 6", ":exit"]))
        self.assertIn("The model list did not load, so numbers do not work here.", self.out.getvalue())

    def test_no_saved_roles_never_shows_or_delegates_suggested_worker(self):
        g = self.load()
        g["MODEL_DISCOVERY"] = True
        self.assertEqual(0, self.run_repl(g, [":status", ":model", "q", ":worker", ":exit"]))
        self.assertEqual("gemini-3.1-pro-preview", g["MODEL"])
        self.assertEqual("", g["WORKER_MODEL"])
        self.assertIn("Planner gemini-3.1-pro-preview   Worker gemini-3.1-pro-preview",
                      self.err.getvalue())
        out = self.out.getvalue()
        self.assertIn("Worker model  gemini-3.1-pro-preview", out)
        self.assertIn("2) Worker model  gemini-3.1-pro-preview", out)
        self.assertIn("worker model: gemini-3.1-pro-preview", out)
        self.assertNotIn("Worker model  gemini-4-hydrogen", out)
        self.assertNotIn("worker model: gemini-4-hydrogen", out)

        seen = []

        def fake_complete(messages, timeout=None, expect_action=True):
            seen.append(g["current_worker"]().model)
            return '{"action":"ask","message":"done"}'

        g.update(complete=fake_complete, _RESULT_TASK="check", BACKEND="api")
        action = {"action": "delegate", "task": "subtask", "mode": "read",
                  "context": "", "model": "", "max_steps": 2}
        g["delegate_tasks"](action, g["DelegateGroup"](), os.getcwd(), 5, 4,
                            __import__("time").monotonic() + 30)
        self.assertEqual(["gemini-3.1-pro-preview"], seen)

    def test_ask_backend_passes_resolved_worker_for_ordinary_steps(self):
        os.environ["GENAI_MODEL"] = "gemini-3.7-flash"
        g = self.load()
        g["_save_role"]("worker_model", "gemini-4-hydrogen")
        captured = {}

        def fake_run(cmd, input=None, env=None, **kw):
            captured["env"] = env
            return mock.Mock(returncode=0, stdout='{"action":"finish","message":"ok"}', stderr="")

        with mock.patch.object(g["subprocess"], "run", side_effect=fake_run):
            g["call_ask_backend"]([{"role": "user", "content": "hi"}], timeout=5)
        self.assertEqual("gemini-4-hydrogen", captured["env"]["GENAI_MODEL"])

    def test_404_then_401_does_not_fall_back_but_404_then_bare_404_does(self):
        g = self.load()
        g.update(PREFILL=False, TOOLS_MODE=False, STREAM_SETTING="off", MODEL="bad-model")
        seq = iter([
            (404, "model 'bad-model' not found"),
            (401, "Invalid API key"),
        ])

        def fake_404_401(req, timeout):
            code, msg = next(seq)
            raise _http_err(req.full_url, code, msg)

        g["api_urlopen"] = fake_404_401
        with self.assertRaises(RuntimeError) as cm:
            g["call_llm"]([{"role": "user", "content": "hi"}], timeout=5)
        self.assertNotIsInstance(cm.exception, g["ModelUnavailableError"])

        g2 = self.load()
        g2.update(PREFILL=False, TOOLS_MODE=False, STREAM_SETTING="off", MODEL="bad-model")
        seq2 = iter([
            (404, "model 'bad-model' not found"),
            (404, "Not Found"),
        ])

        def fake_404_bare(req, timeout):
            code, msg = next(seq2)
            raise _http_err(req.full_url, code, msg)

        g2["api_urlopen"] = fake_404_bare
        with self.assertRaises(g2["ModelUnavailableError"]):
            g2["call_llm"]([{"role": "user", "content": "hi"}], timeout=5)

    def test_parameter_and_blocked_errors_do_not_fall_back(self):
        g = self.load()
        for code, msg in (
            (400, "Invalid model parameter: temperature"),
            (400, "Response blocked"),
            (403, "content moderation rejected request"),
        ):
            with self.subTest(code=code, msg=msg):
                self.assertFalse(g["is_model_unavailable"](code, msg, "gemini-4-hydrogen"))

    def test_flag_refused_fallback_survives_provider_switch_and_updates_displays(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "worker_model": "gemini-4-hydrogen",
        }, "asksage": {
            "key": "placeholder-asksage-key",
            "url": "https://ask.example.invalid/v1/chat/completions",
            "model": "gpt-4.1-gov",
        }})
        g = self.load()
        g.update(PREFILL=False, TOOLS_MODE=False, STREAM_SETTING="off")
        replies = iter([
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": "ok"},
        ])

        def fake_urlopen(req, timeout):
            model = json.loads(req.data.decode("utf-8"))["model"]
            if model == "flag-bad":
                raise _http_err(req.full_url, 403,
                                "Your team does not have access to this model")
            return _ok_resp(next(replies))

        g["api_urlopen"] = fake_urlopen
        with mock.patch.object(sys, "argv", ["act", "--model", "flag-bad"]), \
                mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=[":exit"]):
            self.assertEqual(0, g["main"]())
        self.assertEqual("flag-bad", g["MODEL"])
        self.assertEqual(0, g["run_turn"](g["Session"](), "say ok", max_steps=4))
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])
        self.assertEqual("gemini-4-hydrogen", g["_result_context"]()["model"])
        buf = io.StringIO()
        g["print_session_status"](g["Session"](), buf)
        self.assertIn("Worker model  gemini-4-hydrogen", buf.getvalue())
        self.assertNotIn("from --model", buf.getvalue())
        g["set_provider"]("asksage")
        g["set_provider"]("genai")
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])

    def test_digits_only_from_cli_and_env_ignored_with_warning(self):
        os.environ["GENAI_MODEL"] = "6"
        os.environ["ACT_PLAN_MODEL"] = "7"
        os.environ["ACT_WORKER_MODEL"] = "8"
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "model": "saved-good",
        }})
        g = self.load()
        self.assertEqual("saved-good", g["MODEL"])
        self.assertEqual("", g["PLAN_MODEL"])
        self.assertEqual("", g["WORKER_MODEL"])
        real_agent_loop = g["agent_loop"]
        g["agent_loop"] = mock.Mock(return_value=0)
        with mock.patch.object(sys, "argv", ["act", "--model", "9", "--worker-model", "10",
                                             "--plan-model", "11", "check"]), \
                mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch("builtins.input", side_effect=AssertionError("must not prompt")):
            self.assertEqual(0, g["main"]())
        g["agent_loop"] = real_agent_loop
        self.assertEqual("saved-good", g["MODEL"])
        self.assertEqual("", g["WORKER_MODEL"])
        self.assertEqual("", g["PLAN_MODEL"])
        warn = self.err.getvalue()
        self.assertIn("Ignored invalid saved model setting", warn)
        for token in ("GENAI_MODEL='6'", "ACT_PLAN_MODEL='7'", "ACT_WORKER_MODEL='8'",
                      "--model='9'", "--worker-model='10'", "--plan-model='11'"):
            self.assertIn(token, warn)

        seen = []
        g["complete"] = lambda msgs, timeout=None: (
            seen.append(g["current_worker"]().model),
            '{"action":"ask","message":"done"}',
        )[1]
        action = {"action": "delegate", "task": "subtask", "mode": "read",
                  "context": "", "model": "", "max_steps": 2}
        g["delegate_tasks"](action, g["DelegateGroup"](), os.getcwd(), 5, 4,
                            __import__("time").monotonic() + 30)
        self.assertEqual(["saved-good"], seen)

    def test_live_list_drops_digits_only_before_numbering(self):
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
        }})
        g = self.load()
        g["get_provider_models"].return_value = ["6", "gemini-4-neon"]
        g["read_secret"] = mock.Mock(return_value="placeholder-key")
        g["read_tty"] = mock.Mock(side_effect=["", "", "1", "1", "n"])
        self.assertTrue(g["invoke_setup"]())
        saved = json.loads(self.cfg.read_text())["providers"]["genai"]
        self.assertEqual("gemini-4-neon", saved["model"])
        self.assertEqual("gemini-4-neon", saved["plan_model"])
        self.assertEqual("gemini-4-neon", saved["worker_model"])

    def test_piped_analysis_saved_roles_refusal_prints_clear_error(self):
        os.environ["GENAI_MODEL"] = "gemini-3.7-flash"
        self.write_cfg({"genai": {
            "key": "placeholder-key",
            "url": "https://api.example.invalid/v1/chat/completions",
            "plan_model": "gemini-4-neon",
            "worker_model": "gemini-4-hydrogen",
        }})
        g = self.load()
        g["api_urlopen"] = lambda req, timeout: (_ for _ in ()).throw(
            _http_err(req.full_url, 403, "Your team does not have access to this model"))
        rc = g["analyze_once"]("summarize", "sample log line")
        self.assertEqual(3, rc)
        out = self.out.getvalue()
        self.assertIn("gemini-3.7-flash", out)
        self.assertIn("GENAI_MODEL in your environment", out)
        self.assertIn(":model", out)


class SecondReviewTests(Act0702Base):
    URL = "https://api.example.invalid/v1/chat/completions"

    def roles(self, **kw):
        rec = {"key": "placeholder-key", "url": self.URL,
               "plan_model": "gemini-4-neon", "worker_model": "gemini-4-hydrogen"}
        rec.update(kw)
        self.write_cfg({"genai": rec})

    def test_ask_backend_pick_survives_a_bashrc_that_exports_the_model(self):
        (self.home / ".bashrc").write_text(
            'export GENAI_MODEL=old-model\nask() { printf "%s" "$GENAI_MODEL"; }\n')
        self.roles()
        g = self.load()
        g["_save_role"]("worker_model", "gemini-4-helium")
        out = g["call_ask_backend"]([{"role": "user", "content": "hi"}], timeout=20)
        self.assertEqual("gemini-4-helium", out)

    def test_ask_backend_keeps_its_own_default_when_nothing_was_chosen(self):
        (self.home / ".bashrc").write_text(
            'ask() { printf "%s" "${GENAI_MODEL:-own-default}"; }\n')
        g = self.load()
        out = g["call_ask_backend"]([{"role": "user", "content": "hi"}], timeout=20)
        self.assertEqual("own-default", out)

    def test_ask_backend_planning_turn_uses_the_planner_given_at_the_start(self):
        (self.home / ".bashrc").write_text(
            'ask() { printf "%s" "${GENAI_MODEL:-own-default}"; }\n')
        g = self.load()
        self.assertEqual("default", g["_step_model_source"]()[0])
        g["PLAN_MODEL"] = g["MODEL"] = "gemini-4-neon"         # as run_task does while planning
        out = g["call_ask_backend"]([{"role": "user", "content": "hi"}], timeout=20)
        self.assertEqual("gemini-4-neon", out)

    def test_ask_backend_never_gets_a_digits_only_model(self):
        for value, rc in (("6", ""), (" 6 ", ""), ("6", "export GENAI_MODEL=2\n"),
                          ("6", "unset GENAI_MODEL\nset -u\n")):
            os.environ["GENAI_MODEL"] = value
            (self.home / ".bashrc").write_text(
                rc + 'ask() { printf "%s" "${GENAI_MODEL:-own-default}"; }\n')
            g = self.load()
            out = g["call_ask_backend"]([{"role": "user", "content": "hi"}], timeout=20)
            self.assertEqual("own-default", out)

    def test_setup_with_a_new_key_retries_a_refused_model(self):
        self.roles()
        g = self.load()
        g["get_provider_models"].return_value = ["gemini-4-neon", "gemini-4-hydrogen"]
        g["_REFUSED_MODELS"].update({("genai", "gemini-4-hydrogen"), ("genai", "other"),
                                     ("asksage", "gemini-4-hydrogen")})
        g["_sync_models"]("genai")
        self.assertNotEqual("gemini-4-hydrogen", g["MODEL"])
        g["read_secret"] = mock.Mock(return_value="placeholder-new-key")
        g["read_tty"] = mock.Mock(side_effect=["", "", "gemini-4-neon", "gemini-4-hydrogen", "n"])
        self.assertTrue(g["invoke_setup"]())
        self.assertEqual("gemini-4-hydrogen", g["MODEL"])
        self.assertEqual({("asksage", "gemini-4-hydrogen")}, g["_REFUSED_MODELS"])

    def test_explicit_worker_pick_retries_a_refused_model(self):
        self.roles()
        g = self.load()
        g["_REFUSED_MODELS"].update({("genai", "gemini-4-helium"), ("genai", "other")})
        g["_save_role"]("worker_model", "gemini-4-helium")
        self.assertEqual("gemini-4-helium", g["MODEL"])
        self.assertEqual({("genai", "other")}, g["_REFUSED_MODELS"])

    def test_menu_and_status_name_the_delegate_model_when_it_differs(self):
        os.environ["ACT_WORKER_MODEL"] = "delegate-b"
        self.roles()
        g = self.load()
        self.assertEqual(("gemini-4-hydrogen", "delegate-b"), (g["MODEL"], g["WORKER_MODEL"]))
        g["read_tty"] = mock.Mock(return_value="q")
        g["model_menu"]()
        note = "Delegated tasks run on delegate-b  (from --worker-model or ACT_WORKER_MODEL)"
        self.assertIn(note, self.out.getvalue())
        g["_save_role"]("worker_model", "gemini-4-helium")
        self.assertEqual("", g["_delegate_model_note"]())

    def test_numeric_plan_flag_keeps_the_environment_planner(self):
        os.environ["ACT_PLAN_MODEL"] = "gemini-4-neon"
        self.roles(plan_model="gemini-4-helium")
        g = self.load()
        self.run_repl(g, [":quit"], ("act", "--plan-model", "6"))
        self.assertIn("--plan-model='6'", self.err.getvalue())
        self.assertEqual("gemini-4-neon", g["PLAN_MODEL"])

    def test_switching_provider_and_back_keeps_the_fallback_of_that_provider(self):
        self.write_cfg({
            "genai": {"key": "placeholder-key", "url": self.URL,
                      "plan_model": "planner-b", "worker_model": "worker-a"},
            "asksage": {"key": "placeholder-key", "url": self.URL,
                        "plan_model": "planner-c", "worker_model": "worker-c"}})
        g = self.load()
        g["_REFUSED_MODELS"].add(("genai", "worker-a"))
        g["_SESSION_MODEL_PICKS"]["genai"] = "planner-b"      # what the refusal path stores
        g["set_provider"]("genai")
        g["set_provider"]("asksage")
        self.assertEqual("worker-c", g["MODEL"])
        g["set_provider"]("genai")
        self.assertEqual("planner-b", g["MODEL"])


if __name__ == "__main__":
    unittest.main()
