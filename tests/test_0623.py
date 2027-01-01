"""ACT 0.6.23: ACT_MAX_TOKENS=auto and a :probe that judges by
content, retries a cut-off reply with a higher limit, says what came back, retries one
transient error, dumps bodies under ACT_DEBUG, and takes several model names.

Loopback mock gateway only (from test_0622); ACT_CONFIG always points at a temp file."""
import contextlib
import io
import json
import os
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_0622 import (ACT_PATH, FINISH, Base, Gateway, _guard_config,  # noqa: E402
                       completion, finish_call)


def reasoning_usage(reasoning, output):
    return {"prompt_tokens": 50, "completion_tokens": output, "total_tokens": 50 + output,
            "completion_tokens_details": {"reasoning_tokens": reasoning}}


class ProbeBase(Base):
    def probe(self, m, g, models):
        out, err = io.StringIO(), io.StringIO()
        g["_PROBE_RETRY_PAUSE"] = 0.0
        with mock.patch.dict(g, {"_USE_COLOR": False}), \
                mock.patch.dict(os.environ, {"ACT_CONFIG": self.cfg}), \
                contextlib.redirect_stderr(err):
            chosen = m["probe_models"](models, out=out)
        return chosen, out.getvalue().splitlines(), err.getvalue()

    def write_config(self, features=None):
        record = {"key": "saved-key", "url": self.gw.url, "model": "gpt-4.1"}
        if features is not None:
            record["features"] = features
        with open(self.cfg, "w") as f:
            json.dump({"version": 1, "provider": "genai", "providers": {"genai": record}}, f)

    def saved(self):
        with open(self.cfg) as f:
            return json.load(f)["providers"]["genai"]

    @staticmethod
    def thinking_gateway(needs=16384, reasoning=True, prose=None, served=("openai",)):
        """A model whose thinking eats any output limit below `needs`: under it, an empty
        reply with finish_reason length. `prose`: answer the full test with this text."""
        def write(handler, body):
            fmt = "anthropic" if handler.path.endswith("/messages") else "openai"
            if fmt not in served:
                return Gateway.json({"error": {"message": "Requested model is not available"}},
                                    400)(handler, body)
            limit = body.get("max_tokens") or body.get("max_completion_tokens") or 0
            msgs = body.get("messages") or []
            if body.get("stream"):
                return Gateway.sse([{"choices": [{"delta": {"content": "OK"},
                                                  "finish_reason": "stop"}]}])(handler, body)
            if limit <= 64:                                   # the basic request
                return Gateway.json(completion("", "length"))(handler, body)
            if limit < needs:
                usage = reasoning_usage(limit, limit) if reasoning else None
                return Gateway.json(completion("", "length", usage=usage))(handler, body)
            if any(x.get("role") == "tool" for x in msgs):
                return Gateway.json(completion(tool_calls=[finish_call()]))(handler, body)
            if body.get("tools"):
                if prose is not None:
                    return Gateway.json(completion(prose, "stop"))(handler, body)
                if any("call the run tool" in (x.get("content") or "") for x in msgs):
                    return Gateway.json(completion(None, "tool_calls", tool_calls=[
                        {"id": "c1", "type": "function", "function": {
                            "name": "run", "arguments": json.dumps({"command": "echo ok"})}}])
                    )(handler, body)
                return Gateway.json(completion(tool_calls=[finish_call()]))(handler, body)
            return Gateway.json(completion(FINISH))(handler, body)
        return write


# --------------------------------------------------------------------------- #
# 1. ACT_MAX_TOKENS=auto
# --------------------------------------------------------------------------- #
class OutputLimitTests(Base):
    def limit(self, m, model, fmt="openai"):
        _u, _h, payload = m["build_model_request"]([{"role": "user", "content": "x"}], model,
                                                   fmt, False, False, False)
        return payload.get("max_tokens") or payload.get("max_completion_tokens")

    def test_auto_limit_per_family(self):
        m, g = self.fresh("act_0623_auto")
        for model in ("gemini-2.5-pro", "gemini-2.5-flash", "gemini-3.1-pro-preview",
                      "gemini-3.8-flash", "google-gemini-2.5-pro", "gemini-10-ultra",
                      "gpt-5", "gpt-5.6-sol-gov", "aws-bedrock-gpt-5-6-luna-gov", "o3-mini",
                      "gemini-2.0-flash", "gemini-1.5-pro", "gpt-4.1", "gpt-4.1-gov",
                      "claude-sonnet-4-5", "google-claude-45-sonnet", "llama3"):
            with self.subTest(model):
                self.assertEqual(65536, self.limit(m, model))
        self.assertEqual(65536, self.limit(m, "gemini-3-pro", "anthropic"))
        self.assertEqual("65536 (auto)", m["max_tokens_label"]("gemini-2.5-pro"))
        self.assertEqual("65536 (auto)", m["max_tokens_label"]("gpt-4.1"))

    def test_numeric_override_and_probe_learned_limit(self):
        m, g = self.fresh("act_0623_fixed", ACT_MAX_TOKENS="8000")
        self.assertEqual(8000, self.limit(m, "gemini-3.1-pro-preview"))
        self.assertEqual(8000, self.limit(m, "gpt-4.1"))
        self.assertEqual("8000 (ACT_MAX_TOKENS)", m["max_tokens_label"]("gpt-4.1"))
        g["_PROVIDER_STATE"]["genai"]["features"] = {"gpt-4.1": {"max_tokens": 32000}}
        self.assertEqual(8000, self.limit(m, "gpt-4.1"))          # a number wins
        m, g = self.fresh("act_0623_learned")
        g["_PROVIDER_STATE"]["genai"]["features"] = {"gpt-4.1": {"max_tokens": 32000}}
        self.assertEqual(32000, self.limit(m, "gpt-4.1"))
        self.assertEqual("32000 (learned by :probe)", m["max_tokens_label"]("gpt-4.1"))
        for value, mode, limit in (("", "auto", 65536), ("auto", "auto", 65536),
                                   ("8000", "fixed", 8000)):
            with mock.patch.dict(os.environ, {"ACT_MAX_TOKENS": value}):
                mod = runpy.run_path(ACT_PATH, run_name="mt")
            self.assertEqual((mode, limit), (mod["MAX_TOKENS_MODE"], mod["MAX_TOKENS"]))
            self.assertEqual([], mod["_CONFIG_ERRORS"])
        for value in ("lots", "0", "2000000"):
            with mock.patch.dict(os.environ, {"ACT_MAX_TOKENS": value}):
                self.assertTrue(runpy.run_path(ACT_PATH, run_name="mt")["_CONFIG_ERRORS"], value)

    def test_turns_use_the_learned_limit_and_a_cut_off_escalates(self):
        m, g = self.fresh("act_0623_turn", model="gemini-2.5-pro")
        g["_PROVIDER_STATE"]["genai"]["features"] = {"gemini-2.5-pro": {"max_tokens": 16384}}
        self.gw.script = [Gateway.json(completion("", "length"))]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        m["call_llm"](self.user())
        self.assertEqual([16384, 65536], [b["max_tokens"] for b in self.gw.bodies()])
        self.assertEqual("65536 (raised this session after a cut-off reply)",
                         m["max_tokens_label"]("gemini-2.5-pro"))

    def test_status_and_version_show_the_output_limit(self):
        m, g = self.fresh("act_0623_status", model="gemini-3.1-pro-preview")
        out = io.StringIO()
        with mock.patch.dict(g, {"_USE_COLOR": False}):
            m["print_session_status"](m["Session"](), out)
        self.assertIn("  output limit      65536 (auto)", out.getvalue())
        env = dict(os.environ, ACT_CONFIG=self.cfg, HOME=self.tmp, GENAI_MODEL="gemini-2.5-pro",
                   ACT_MAX_TOKENS="", NO_COLOR="1")
        _guard_config(env["ACT_CONFIG"])
        text = subprocess.run([sys.executable, ACT_PATH, "--version"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              universal_newlines=True, timeout=30).stdout
        self.assertIn("max_tokens=auto", text)
        self.assertIn("  output limit 65536 (auto)", text)


# --------------------------------------------------------------------------- #
# 2. :probe judges by content
# --------------------------------------------------------------------------- #
class ProbeContentTests(ProbeBase):
    def test_cut_off_full_reply_is_retried_with_a_higher_limit_and_recorded(self):
        m, g = self.fresh("act_0623_probe_raise", ACT_MAX_TOKENS="4096")
        self.write_config()
        self.gw.default = self.thinking_gateway(needs=16384)
        chosen, lines, _err = self.probe(m, g, ["gpt-4.1"])
        self.assertEqual({"gpt-4.1": "openai"}, chosen)
        self.assertIn("  OpenAI     basic OK   full OK (needed a higher output limit: 16384)",
                      lines)
        self.assertIn("             structured output OK (strict) (needed a higher output "
                      "limit: 16384)", lines)
        self.assertIn("             tool results OK (needed a higher output limit: 16384)", lines)
        self.assertIn("             output limit 4096 (ACT_MAX_TOKENS)", lines)
        saved = self.saved()
        self.assertEqual(16384, saved["features"]["gpt-4.1"]["max_tokens"])
        self.assertEqual("saved-key", saved["key"])
        with mock.patch.dict(os.environ, {"ACT_CONFIG": self.cfg, "ACT_MAX_TOKENS": ""}):
            reloaded = runpy.run_path(ACT_PATH, run_name="act_0623_reload")
        self.assertEqual((16384, "learned by :probe"), reloaded["max_tokens_for"]("gpt-4.1"))
        reloaded["save_user_config"](self.cfg)                    # :setup keeps it
        self.assertEqual(16384, self.saved()["features"]["gpt-4.1"]["max_tokens"])

    def test_thinking_model_passes_at_the_auto_limit(self):
        m, g = self.fresh("act_0623_probe_auto", model="gemini-2.5-pro")
        self.write_config()
        self.gw.default = self.thinking_gateway(needs=16384)
        _chosen, lines, _err = self.probe(m, g, ["gemini-2.5-pro"])
        self.assertIn("  OpenAI     basic OK   full OK", lines)
        self.assertIn("             tool results OK", lines)
        self.assertIn("             output limit 65536 (auto)", lines)
        self.assertNotIn("max_tokens", self.saved()["features"]["gemini-2.5-pro"])

    def test_still_empty_says_what_came_back_with_reasoning_tokens(self):
        m, g = self.fresh("act_0623_probe_empty")
        self.write_config()
        self.gw.default = self.thinking_gateway(needs=10 ** 6)       # never enough
        _chosen, lines, _err = self.probe(m, g, ["gpt-4.1"])
        self.assertIn("  OpenAI     basic OK   full empty (finish_reason=length, reasoning "
                      "65536 of 65536 output tokens)", lines)
        self.assertIn("             structured output not supported (the reply was not a JSON "
                      "object: finish_reason=length, empty reply, reasoning 65536 of 65536 "
                      "output tokens) - nothing to do: ACT uses the '{' prefill", lines)
        self.assertIn("             tool results not supported (the model did not answer with "
                      "a tool call: finish_reason=length, empty reply, reasoning 65536 of 65536 "
                      "output tokens) - nothing to do: ACT sends command results as user "
                      "messages", lines)
        self.assertIn("  -> OpenAI endpoint (only the basic request worked; ACT's full request "
                      "did not)", lines)

    def test_prose_reply_shows_how_it_starts(self):
        m, g = self.fresh("act_0623_probe_prose")
        self.write_config()
        prose = "I am a helpful assistant\nand I cannot run commands on your host, sorry."
        self.gw.default = self.thinking_gateway(needs=0, reasoning=False, prose=prose)
        _chosen, lines, _err = self.probe(m, g, ["gpt-4.1"])
        self.assertIn('  OpenAI     basic OK   full no action (finish_reason=stop, reply starts: '
                      '"I am a helpful assistant and I cannot run commands on your h")', lines)
        self.assertIn('             tool results not supported (the model did not answer with a '
                      'tool call: finish_reason=stop, reply starts: "I am a helpful assistant '
                      'and I cannot run commands on your h") - nothing to do: ACT sends command '
                      'results as user messages', lines)

    def test_debug_dumps_the_body_of_a_failed_200(self):
        m, g = self.fresh("act_0623_probe_debug")
        g["DEBUG"] = True
        self.write_config()
        self.gw.default = self.thinking_gateway(needs=10 ** 6)
        _chosen, _lines, err = self.probe(m, g, ["gpt-4.1"])
        dumps = [l for l in err.splitlines() if l.startswith("[debug] :probe ")]
        self.assertTrue(any(l.startswith("[debug] :probe full gpt-4.1 (OpenAI): HTTP 200 body: {")
                            for l in dumps), dumps)
        self.assertTrue(any(l.startswith("[debug] :probe structured output (strict) gpt-4.1 "
                                         "(OpenAI): HTTP 200 body: ") for l in dumps))
        self.assertTrue(any(l.startswith("[debug] :probe tool results gpt-4.1") for l in dumps))
        body = dumps[0].split("HTTP 200 body: ", 1)[1]
        self.assertLessEqual(len(body), 600)
        self.assertIn('"finish_reason": "length"', body)
        self.assertNotIn("gw-test-key", err)
        g["DEBUG"] = False
        _chosen, _lines, err = self.probe(m, g, ["gpt-4.1"])
        self.assertNotIn("[debug]", err)

    def test_a_transient_failure_is_retried_once(self):
        m, g = self.fresh("act_0623_probe_transient")
        self.write_config()

        def hang_up(handler, _body):
            handler.close_connection = True              # no response at all: reset / EOF
        real = self.thinking_gateway(needs=0, reasoning=False)
        self.gw.script = [hang_up]                       # the OpenAI basic request
        self.gw.default = real
        _chosen, lines, _err = self.probe(m, g, ["gpt-4.1"])
        self.assertIn("  OpenAI     basic OK   full OK", lines)
        self.gw.requests[:] = []
        self.gw.script = [hang_up, hang_up]              # twice: reported
        _chosen, lines, _err = self.probe(m, g, ["gpt-4.1"])
        self.assertTrue(lines[4].startswith("  OpenAI     basic could not connect: "), lines[4])
        self.gw.requests[:] = []
        self.gw.script = [Gateway.json({"error": {"message": "bad gateway"}}, 502)]
        _chosen, lines, _err = self.probe(m, g, ["gpt-4.1"])
        self.assertIn("  OpenAI     basic OK   full OK", lines)

    def test_a_learned_limit_is_kept_when_the_model_is_unreachable(self):
        m, g = self.fresh("act_0623_probe_keep")
        self.write_config({"gpt-4.1": {"max_tokens": 16384}})
        g["_PROVIDER_STATE"]["genai"]["features"] = {"gpt-4.1": {"max_tokens": 16384}}
        self.gw.default = Gateway.json({"error": {"message": "Requested model is not "
                                                             "available"}}, 400)
        self.probe(m, g, ["gpt-4.1"])
        self.assertEqual(16384, g["model_features"]("gpt-4.1")["max_tokens"])
        self.assertEqual({"gpt-4.1": {"max_tokens": 16384}}, self.saved()["features"])
        # reachable and no longer needing it: dropped
        self.gw.default = self.thinking_gateway(needs=0, reasoning=False)
        self.probe(m, g, ["gpt-4.1"])
        self.assertNotIn("max_tokens", self.saved()["features"]["gpt-4.1"])


class ProbeArgumentTests(ProbeBase):
    def test_several_names_separated_by_spaces_and_commas(self):
        m = runpy.run_path(ACT_PATH, run_name="act_0623_args")
        parse = m["parse_probe_models"]
        self.assertEqual(["aws-bedrock-gpt-5-6-luna-gov", "google-gemini-3-pro-image",
                          "gpt-5.6-sol-gov", "gpt-5.6-terra-gov"],
                         parse("aws-bedrock-gpt-5-6-luna-gov google-gemini-3-pro-image, "
                               "gpt-5.6-sol-gov,gpt-5.6-terra-gov  gpt-5.6-sol-gov"))
        self.assertEqual("all", parse(" ALL "))
        self.assertEqual([], parse("  "))
        self.assertEqual(["all-hands-model", "x"], parse("all-hands-model x"))

    def test_unlisted_and_refused_models_are_never_recorded(self):
        m, g = self.fresh("act_0623_unlisted")
        self.write_config()
        with open(self.cfg) as f:
            before = f.read()
        state = g["_PROVIDER_STATE"]["genai"]
        state["models"], state["models_live"] = ["gpt-4.1"], True

        def write(handler, body):
            if body.get("model") == "gpt-4.1":
                return self.thinking_gateway(needs=0, reasoning=False)(handler, body)
            return Gateway.json({"error": {"message": "Requested model is not available"}},
                                400)(handler, body)
        self.gw.default = write
        chosen, lines, _err = self.probe(m, g, ["gpt-5.6-terra-gov"])
        self.assertEqual({"gpt-5.6-terra-gov": None}, chosen)
        self.assertIn("gpt-5.6-terra-gov  (not in the provider's model list)", lines)
        self.assertFalse(any("remembered in" in l for l in lines), lines)
        with open(self.cfg) as f:
            self.assertEqual(before, f.read())                       # untouched
        self.assertNotIn("gpt-5.6-terra-gov", state.get("formats", {}))
        self.assertNotIn("gpt-5.6-terra-gov", state.get("features", {}))
        chosen, lines, _err = self.probe(m, g, ["gpt-4.1", "gpt-5.6-terra-gov"])
        self.assertEqual("Testing 2 model(s) on GenAI, both endpoints:", lines[0])
        self.assertIn("gpt-4.1", lines)                               # listed: no note
        saved = self.saved()
        self.assertEqual(["gpt-4.1"], sorted(saved["formats"]))
        self.assertEqual(["gpt-4.1"], sorted(saved["features"]))


if __name__ == "__main__":
    unittest.main()
