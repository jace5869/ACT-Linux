"""Automatic output limits with a scripted in-memory endpoint and one turn clock."""
import io
import json
import os
import runpy
import unittest
import socket
import urllib.error
from unittest import mock

from test_0700 import ACT, ActTest


MODEL = "gpt-5"
OK = '{"action":"finish","message":"done"}'
MESSAGES = [{"role": "user", "content": "Hello"}]
URL = "https://api.example.mil/v1/chat/completions"
REFUSALS = (
    ("max_tokens is too large", 32768),
    ("max_completion_tokens must be less than or equal to 12000", 12000),
    ("Invalid model parameter max_tokens: must be <= 8192", 8192),
    ("Invalid value for key 'max_tokens': must be <= 8192", 8192),
    ("max_tokens exceeds model limit (16384)", 16384),
    ("#/max_tokens: 65536 is not less or equal to 8192", 8192),
    ("This model's maximum context length is 65536 tokens. However, you requested "
     "66536 tokens (1000 in the messages, 65536 in the completion).", 32768),
    ("max_output_tokens: 65536 exceeds the maximum of 16000", 16000),
    ("max_tokens exceeds the maximum", 32768),
    ("max_output_tokens must be less than or equal to 49152", 49152),
    ("max_output_tokens must be between 1 and 24576", 24576),
    ("max_tokens exceeds the maximum allowed value of 16,384", 16384),
    ("max_tokens is too large: 65536. This model supports at most 16384 "
     "completion tokens.", 16384),
    # The wording of real endpoints (0.7.6: every model starts at 65536, so each must step down).
    ("max_tokens: 65536 > 64000, which is the maximum allowed number of output tokens for "
     "the-model", 64000),
    ("Unable to submit request because it has a maxOutputTokens value of 65536 but the supported "
     "range is from 1 (inclusive) to 8193 (exclusive). Update the value and try again.", 8192),
    ("Invalid value at 'generation_config.max_output_tokens' (TYPE_INT32), 65536 is out of "
     "supported range", 32768),
    ("The maximum tokens you requested exceeds the model limit of 8192. Try again with a maximum "
     "tokens value that is lower than 8192.", 8192),
    ("Invalid 'max_output_tokens': integer above maximum value. Expected a value <= 32768, but "
     "got 65536 instead.", 32768),
    ("'max_tokens' or 'max_completion_tokens' is too large: 65536. This model's maximum context "
     "length is 32768 tokens and your request has 4464 input tokens (65536 > 32768 - 4464). "
     "None", 28304),
    ("`inputs` tokens + `max_new_tokens` must be <= 32768. Given: 4464 `inputs` tokens and "
     "65536 `max_new_tokens`", 32768),
    ("Invalid max_tokens value, the valid range of max_tokens is [1, 8192]", 8192),
)


class OutputLimitTests(ActTest):
    def load(self):
        os.environ.update(GENAI_MODEL=MODEL, ACT_STREAM="0")
        g = runpy.run_path(ACT, run_name="act_tokens")["main"].__globals__
        g.update(api_urlopen=self.request, TOOLS_MODE=False, run_command=mock.Mock(
            side_effect=AssertionError("unexpected command")))
        return g

    def setUp(self):
        super().setUp()
        self.now = 0
        self.requests = []
        self.answers = []
        clock = mock.patch("time.monotonic", side_effect=lambda: self.now)
        clock.start()
        self.addCleanup(clock.stop)

    def request(self, req, timeout):
        data = json.loads(req.data.decode("utf-8"))
        field = "max_tokens" if "max_tokens" in data else "max_completion_tokens"
        self.requests.append((field, data[field], timeout))
        seconds, status, text = self.answers.pop(0)
        if isinstance(text, Exception):
            raise text
        self.now += min(seconds, timeout)
        if seconds > timeout:
            raise TimeoutError("deadline")
        if status != 200:
            error = json.dumps({"error": {"message": text}}).encode("utf-8")
            raise urllib.error.HTTPError(req.full_url, status, "refused " + text,
                                         {"detail": text}, io.BytesIO(error))
        if isinstance(text, bytes):
            return io.BytesIO(text)
        choice = {"message": {"content": text}, "finish_reason": "stop" if text else "length"}
        return io.BytesIO(json.dumps({"choices": [choice]}).encode("utf-8"))

    def turn(self, *answers):
        self.answers = list(answers)
        self.g["complete"](MESSAGES)
        self.assertFalse(self.answers)

    def test_auto_and_overrides(self):
        for model in (MODEL, "llama3"):
            self.assertEqual((65536, "auto"), self.g["max_tokens_for"](model))
        self.g["_PROVIDER_STATE"]["genai"]["features"] = {MODEL: {"max_tokens": 20000}}
        self.assertEqual((20000, "learned by :probe"), self.g["max_tokens_for"](MODEL))
        self.g.update(MAX_TOKENS_MODE="fixed", MAX_TOKENS=7000)
        self.assertEqual((7000, "ACT_MAX_TOKENS"), self.g["max_tokens_for"](MODEL))

    def test_refusals_retry_and_remember(self):
        for message, lower in REFUSALS:
            with self.subTest(message=message):
                self.g = self.load()
                self.requests.clear()
                self.err.seek(0)
                self.err.truncate()
                self.turn((8, 400, message), (1, 200, OK))
                self.turn((1, 200, OK))
                if "context length" in message or "inputs" in message:
                    self.assertEqual([65536, lower, 65536], [r[1] for r in self.requests])
                    self.assertEqual("", self.err.getvalue())
                    continue
                self.assertEqual([("max_tokens", 65536, 300), ("max_tokens", lower, 292),
                                  ("max_tokens", lower, 300)], self.requests)
                self.assertEqual("(model gpt-5 takes at most %d output tokens; using that)" % lower,
                                 self.err.getvalue().strip())
                self.assertEqual(65536, self.g["max_tokens_for"]("other")[0])
                self.g["PROVIDER"] = "asksage"
                self.assertEqual(65536, self.g["max_tokens_for"](MODEL)[0])

    def test_halves_to_floor_and_only_notes_accepted_limit(self):
        self.turn(*([(1, 422, REFUSALS[0][0])] * 4 + [(1, 200, OK)]))
        self.turn((1, 200, OK))
        self.assertEqual([65536, 32768, 16384, 8192, 4096, 4096],
                         [r[1] for r in self.requests])
        self.assertEqual("(model gpt-5 takes at most 4096 output tokens; using that)",
                         self.err.getvalue().strip())
        with self.assertRaises(RuntimeError):
            self.turn((1, 422, REFUSALS[0][0]))
        self.assertEqual(7, len(self.requests))

    def test_a_stated_limit_that_does_not_help_is_halved(self):
        tgi = REFUSALS[-2][0]         # the stated 32768 is prompt + reply: asking 32768 is refused again
        self.turn((1, 400, tgi), (1, 400, tgi.replace("65536", "32768")), (1, 200, OK))
        self.assertEqual([65536, 32768, 16384], [r[1] for r in self.requests])

    def test_unread_refusal_tries_the_older_limits(self):
        for message in ("invalid max_tokens", "Bad Request", "INVALID_ARGUMENT"):
            with self.subTest(message=message):
                self.g = self.load()
                self.requests.clear()
                self.err.seek(0)
                self.err.truncate()
                self.turn((1, 400, message), (1, 200, OK))
                self.turn((1, 200, OK))
                self.assertEqual([65536, 16384, 16384], [r[1] for r in self.requests])
                self.assertEqual("(model gpt-5 takes at most 16384 output tokens; using that)",
                                 self.err.getvalue().strip())
        self.g = self.load()
        self.requests.clear()
        self.turn((1, 400, "Bad Request"), (1, 400, "Bad Request"), (1, 200, OK))
        self.assertEqual([65536, 16384, 4096], [r[1] for r in self.requests])

    def direct(self, limit, *answers, url=URL, refused=0):
        """One request through _model_urlopen alone (no retries of the caller around it)."""
        self.answers = list(answers)
        self.requests.clear()
        payload = {"model": MODEL, "max_tokens": limit}
        req = urllib.request.Request(url,
                                     data=json.dumps(payload).encode("utf-8"))
        try:
            with self.g["_model_urlopen"](req, payload, 300) as (resp, accept):
                if json.load(resp).get("choices"):
                    accept()
            refusal = None
        except urllib.error.HTTPError as error:
            with error:
                refusal = error.read().decode("utf-8")
            want = answers[refused]
            self.assertEqual((url, want[1], "refused " + want[2], {"detail": want[2]}),
                             (error.url, error.code, error.reason, error.headers))
            self.assertEqual(want[2], json.loads(refusal)["error"]["message"])
        self.assertFalse(self.answers)
        self.assertEqual(limit, payload["max_tokens"])
        self.assertEqual(payload, json.loads(req.data.decode("utf-8")))
        return refusal, [r[1] for r in self.requests]

    def test_unread_refusal_keeps_its_own_error_when_lower_limits_fail_too(self):
        refusal, sent = self.direct(65536, (1, 400, "the first refusal"), (1, 400, "second"),
                                    (1, 400, "third"))
        self.assertIn("the first refusal", refusal)
        self.assertEqual([65536, 16384, 4096], sent)
        self.assertEqual("", self.err.getvalue())                 # nothing was learned
        self.assertEqual((65536, "auto"), self.g["max_tokens_for"](MODEL))
        refusal, sent = self.direct(65536, (1, 400, "the first refusal"))
        self.assertEqual([65536], sent)                            # tried once for a model, not on every request
        with self.assertRaises(RuntimeError) as caught:            # the caller's own retries go on at 65536
            self.g = self.load()
            self.requests.clear()
            self.answers = [(1, 400, "Bad Request")] * 60
            self.g["complete"](MESSAGES)
        self.assertIn("Bad Request", str(caught.exception))
        sent = [r[1] for r in self.requests]
        self.assertEqual([65536, 16384, 4096], sent[:3])
        # A switch to the other URL gets its own pair of tries.
        self.assertEqual([16384, 4096] * 2, [n for n in sent if n != 65536])
        self.assertEqual(2, len(self.g["_OUTPUT_BLIND_DONE"]))

    def test_no_blind_step_down_for_other_errors(self):
        for message in ("Incorrect API key provided", "You exceeded your current quota",
                        "content blocked by the safety filter", "rate limit reached",
                        "temperature must be 1 for this model", "tools are not supported",
                        "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens'."):
            with self.subTest(message=message):
                self.g = self.load()
                refusal, sent = self.direct(65536, (1, 400, message))
                self.assertIn(message, refusal)
                self.assertEqual([65536], sent)
        self.g = self.load()                          # the endpoint has answered at 65536 before
        self.assertEqual((None, [65536]), self.direct(65536, (1, 200, OK)))
        self.assertEqual([65536], self.direct(65536, (1, 400, "Bad Request"))[1])
        self.g = self.load()                          # a fixed ACT_MAX_TOKENS is never lowered blind
        self.g.update(MAX_TOKENS_MODE="fixed", MAX_TOKENS=30000)
        self.assertEqual([30000], self.direct(30000, (1, 400, "Bad Request"))[1])
        self.g = self.load()                          # 16384 and lower were the limits before 0.7.6
        self.assertEqual([16384, 4096], self.direct(16384, (1, 400, "Bad Request"), (1, 200, OK))[1])
        self.assertEqual([4096], self.direct(4096, (1, 400, "Bad Request"))[1])
        self.g = self.load()                          # a limit learned in an earlier run is not the fault
        self.g["_PROVIDER_STATE"]["genai"]["features"] = {MODEL: {"max_tokens": 16384}}
        self.assertEqual([16384], self.direct(16384, (1, 400, "Bad Request"))[1])

    def test_refusal_is_process_only_and_no_ndjson_note(self):
        self.g.update(NDJSON_MODE=True, save_model_features=mock.Mock())
        self.turn((1, 422, REFUSALS[1][0]), (1, 200, OK))
        self.assertEqual("", self.err.getvalue())
        self.g["save_model_features"].assert_not_called()
        self.assertEqual(12000, self.g["max_tokens_for"]()[0])
        self.assertNotIn("max_tokens", self.g["model_features"]())

    def test_context_room_is_request_local(self):
        for reason, room in (
                ("maximum context length is 32768 tokens and your request has 30000 input tokens", 2768),
                ("maximum context length is 32768 tokens and your request has 28000 input tokens", 4768),
                ("input length and `max_tokens` exceed context limit: 150000 + 65536 > 200000, "
                 "decrease input length or `max_tokens` and try again", 50000)):
            with self.subTest(reason=reason):
                self.turn((1, 400, reason), (1, 200, OK))
                self.assertEqual(room, self.requests[-1][1])
                self.assertEqual((65536, "auto"), self.g["max_tokens_for"]())

    def test_no_learning_from_200_error(self):
        for raw in (b'{"error":{"message":"invalid model"}}', b'{"error":{"message":"backend failure"}}',
                    b'{"statusCode":500,"message":"Internal Server Error"}',
                    b'{"status":400,"response":"Token is invalid"}', b'<html>error</html>'):
            for probe in (False, True):
                for refusal in ("Bad Request", "max_tokens too large"):
                    with self.subTest(raw=raw, probe=probe, refusal=refusal):
                        self.g = self.load()
                        self.answers = [(1, 400, refusal), (1, 200, raw)]
                        if probe:
                            payload = {"model": MODEL, "max_tokens": 65536}
                            ok, status, detail, _ = self.g["_probe_post_once"](URL, {}, payload, 30)
                            self.assertFalse(ok)
                            self.assertEqual(65536, payload["max_tokens"])
                        elif refusal == "Bad Request":
                            _, _, status, detail = self.g["_one_llm_call_key"](MESSAGES, 30, False, False)
                        else:
                            with self.assertRaises(RuntimeError):
                                self.g["_one_llm_call_key"](MESSAGES, 30, False, False)
                        if refusal == "Bad Request":
                            self.assertEqual(400, status)
                            self.assertIn(refusal, detail)
                        self.assertFalse(self.answers)
                        self.assertFalse(self.g["_OUTPUT_LIMIT_TAKEN"])
                        self.assertEqual((65536, "auto"), self.g["max_tokens_for"]())

    def test_probe_answer_shapes(self):
        # The probe takes the same answer shapes as before this release.
        probe = lambda: self.g["_probe_post_once"](URL, {}, {"model": MODEL, "max_tokens": 65536}, 30)
        for raw, want in ((b'{"type":"message","choices":[],"content":[{"type":"text","text":"ok"}],'
                           b'"stop_reason":"end_turn"}', True),
                          (b'{"type":"message","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}', True),
                          (b'{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}', True),
                          (b'{"choices":[]}', False), (b'{"message":"hello"}', False)):
            with self.subTest(raw=raw):
                self.g = self.load()
                self.answers = [(1, 200, raw)]
                self.assertEqual(want, probe()[0])
                self.assertEqual((65536, "auto"), self.g["max_tokens_for"]())

    def test_no_learning_from_empty_reply(self):
        for probe in (False, True):
            for raw in (b'{"choices":[{}]}', b'{"choices":[{"finish_reason":"length"}]}'):
                with self.subTest(probe=probe, raw=raw):
                    self.g = self.load()
                    self.answers = [(1, 400, "Bad Request"), (1, 200, raw)]
                    if probe:
                        ok, status, _, _ = self.g["_probe_post_once"](
                            URL, {}, {"model": MODEL, "max_tokens": 65536}, 30)
                        self.assertFalse(ok)
                    else:
                        _, _, status, _ = self.g["_one_llm_call_key"](MESSAGES, 30, False, False)
                    self.assertEqual(400, status)
                    self.assertFalse(self.answers)
                    self.assertFalse(self.g["_OUTPUT_LIMIT_TAKEN"])
                    self.assertFalse(self.g["_OUTPUT_LIMITS"])

    def test_probe_transient_restarts_with_original_payload(self):
        self.answers = [(1, 422, REFUSALS[1][0]), (1, None, OSError("reset")), (1, 200, OK)]
        payload = {"model": MODEL, "max_tokens": 65536}
        with mock.patch("time.sleep"):
            self.assertTrue(self.g["_probe_post"](URL, {}, payload, 30)[0])
        self.assertEqual([65536, 12000, 65536], [r[1] for r in self.requests])
        self.assertEqual(65536, payload["max_tokens"])
        self.assertEqual((65536, "auto"), self.g["max_tokens_for"]())

    def test_quota_auth_and_model_errors_keep_their_own_handling(self):
        for mode in ("fixed", "auto"):
            self.g["MAX_TOKENS_MODE"] = mode
            for reason in ("max_tokens: quota exceeded, limit of 8192",
                           "output tokens limit of 8192 per hour", "output tokens limit of 8192 per day",
                           "model_not_found", "safety: max_tokens limit of 8192",
                           "Rate limit exceeded: output tokens limit of 10000 per minute",
                           "Monthly output token limit of 50000 exceeded",
                           "daily max_tokens limit of 8192", "billing: max_tokens limit of 8192",
                           "invalid API key: max_tokens limit of 8192", "permission denied: max_tokens too large",
                           "unknown model", "The model 'gpt-99' does not exist"):
                with self.subTest(mode=mode, reason=reason):
                    self.assertEqual([65536], self.direct(65536, (1, 400, reason))[1])

    def test_unknown_model_does_not_consume_the_following_503(self):
        self.answers = [(1, 400, "unknown model"), (1, 503, "busy")]
        _, _, status, detail = self.g["_one_llm_call_key"](MESSAGES, 30, False, False)
        self.assertEqual(400, status)
        self.assertIn("unknown model", detail)
        self.assertEqual([(1, 503, "busy")], self.answers)

    def test_blind_failure_restores_first_http_error(self):
        for status in (403, 429, 503, 500, 400):
            with self.subTest(status=status):
                self.g = self.load()
                first = (1, 422 if status == 400 else 400, "first")
                _, sent = self.direct(65536, first, (1, status, "unknown model"))
                self.assertEqual([65536, 16384], sent)
                self.assertEqual(status in (403, 400), bool(self.g["_OUTPUT_BLIND_DONE"]))
                if status in (429, 503, 500):
                    self.assertEqual([65536, 16384], self.direct(65536, first, (1, 200, OK))[1])

    def test_first_refusal_precedes_blind_retries(self):
        first = (1, 422, "max_tokens too large")
        _, sent = self.direct(65536, first, (1, 400, "Bad Request"), (1, 403, "forbidden"))
        self.assertEqual([65536, 32768, 16384], sent)
        # After a stated limit was applied, the endpoint's next answer is the real one.
        for later in ((1, 503, "busy"), (1, 429, "rate limited"), (1, 400, "tools are not supported")):
            with self.subTest(later=later):
                self.assertEqual([65536, 32768], self.direct(65536, first, later, refused=1)[1])

    def test_stated_limit_after_a_blind_try_returns_the_next_answer(self):
        blind, stated = (1, 400, "Bad Request"), (1, 400, "max_tokens must be <= 8192")
        for later in ((1, 503, "busy"), (1, 429, "rate limited"), (1, 400, "tools are not supported")):
            with self.subTest(later=later):
                self.setUp()
                self.assertEqual([65536, 16384, 8192], self.direct(65536, blind, stated, later, refused=2)[1])

    def test_timeout_is_never_swallowed(self):
        for error in (TimeoutError("deadline"), socket.timeout("deadline"),
                      urllib.error.URLError(TimeoutError("timed out")), urllib.error.URLError(socket.timeout("timed out"))):
            with self.subTest(error=error), self.assertRaises(type(error)):
                self.setUp()
                self.direct(65536, (1, 400, "Bad Request"), (1, None, error))

    def test_refusal_naming_the_output_field_steps_down(self):
        for text in ("The model's max_tokens value of 65536 is invalid; must be <= 8192",
                     "max_tokens for this model is invalid: must be <= 8192"):
            with self.subTest(text=text):
                self.assertEqual(8192, self.g["_lower_output_limit"](text, 65536))

    def test_error_status_as_text(self):
        f = self.g["_error_status"]
        self.assertTrue(f({"statusCode": "500", "message": "Internal Server Error"}))
        self.assertTrue(f({"status": 503}))
        for body in ({"status": "ok"}, {"statusCode": "200"}, {"status": True}, {}, {"status": "\u00b2"},
                     {"status": "\u0665\u0660\u0660"}, {"status": "5000"}):
            self.assertFalse(f(body))

    def test_blind_control_exceptions_propagate(self):
        for name in ("ModelCallCancelled", "ModelTurnTimeout", "_StreamFallback"):
            error = self.g[name]("stop")
            with self.subTest(name=name), self.assertRaises(type(error)) as caught:
                self.direct(65536, (1, 400, "Bad Request"), (1, None, error))
            self.assertIs(error, caught.exception)
            self.assertFalse(self.g["_OUTPUT_BLIND_DONE"])

    def test_blind_transient_does_not_exhaust_retries(self):
        for error in (self.g["TransientError"](), urllib.error.URLError("reset"),
                      OSError("reset"), self.g["http_client_errors"]()()):
            with self.subTest(error=error):
                _, sent = self.direct(65536, (1, 400, "Bad Request"), (1, None, error))
                self.assertEqual([65536, 16384], sent)
                self.assertFalse(self.g["_OUTPUT_BLIND_DONE"])

    def test_blind_parser_failure_and_reset_per_url(self):
        first = (1, 400, "Bad Request")
        fail = (1, 400, "prompt too long")
        self.assertEqual([65536, 16384], self.direct(65536, first, fail)[1])
        self.assertEqual([65536], self.direct(65536, first)[1])
        other = "https://api.example.mil/v1/messages"
        self.assertEqual([65536, 16384], self.direct(65536, first, fail, url=other)[1])
        self.g["_forget_request_shape"](MODEL)
        self.assertEqual([65536, 16384], self.direct(65536, first, (1, 200, OK))[1])

    def test_wrong_field_then_wrong_value(self):
        self.turn((1, 400, "Unsupported parameter: 'max_tokens'. Use 'max_completion_tokens'."),
                  (1, 422, REFUSALS[1][0]), (1, 200, OK))
        self.assertEqual([("max_tokens", 65536, 300), ("max_completion_tokens", 65536, 299),
                          ("max_completion_tokens", 12000, 298)], self.requests)

    def test_input_and_quota_do_not_step_down(self):
        for reason in ("prompt too long: input token limit exceeded", "monthly token limit exceeded",
                       "Your prompt is too long: insufficient context window",
                       "Your prompt has 130000 tokens, which exceeds the maximum tokens of 128000",
                       "Your input has 130000 tokens, which exceeds the maximum tokens of 128000",
                       "input length and `max_tokens` exceed context limit: 200000 + 65536 > 200000",
                       "maximum context length is 8192 tokens. You requested 74536 tokens "
                       "(9000 in the messages, 65536 in the completion).",
                       "maximum context length is 8192 tokens. You requested 9000 tokens "
                       "(9000 in the messages, 0 in the completion)."):
            with self.subTest(reason=reason), self.assertRaises(self.g["TokenLimitError"]):
                self.turn((1, 400, reason))
        self.assertEqual([("max_tokens", 65536, 300)] * 8, self.requests)

    def test_probe_keeps_lower_value_through_feature_checks(self):
        self.cfg.write_text(json.dumps({"version": 1, "providers": {"genai": {"key": "saved"}}}))
        self.g["_probe_basic"] = lambda fmt, *a: (fmt == "openai", "basic")
        self.g["_probe_stream"] = lambda *a: (False, "off")
        self.answers = [(1, 422, REFUSALS[1][0]), (1, 200, OK), (1, 200, OK)]
        out = io.StringIO()
        self.g["probe_models"]([MODEL], out=out)
        self.assertIn("output limit 12000 (learned from endpoint)", out.getvalue())
        self.assertEqual([65536, 12000, 12000], [r[1] for r in self.requests])
        self.assertEqual((12000, "learned from endpoint"), self.g["max_tokens_for"]())
        self.assertEqual((65536, "auto"), self.load()["max_tokens_for"]())
        self.g["run_command"].assert_not_called()

    def test_fixed_probe_reports_once_and_retains_previous_limit(self):
        self.g.update(MAX_TOKENS_MODE="fixed", MAX_TOKENS=40000)
        self.g["_PROVIDER_STATE"]["genai"]["features"] = {MODEL: {"max_tokens": 8192}}
        self.g["_probe_basic"] = lambda *a: (True, "basic")
        self.answers = [(1, 422, REFUSALS[1][0])] * 2
        out = io.StringIO()
        self.g["probe_models"]([MODEL], out=out)
        self.assertEqual([40000, 40000], [r[1] for r in self.requests])
        self.assertEqual(1, out.getvalue().count("ACT-TOKENS:"))
        self.assertIn("output limit 40000 (ACT_MAX_TOKENS)", out.getvalue())
        self.assertEqual(8192, self.g["model_features"]()["max_tokens"])

    def test_read_respects_endpoint_ceiling_and_restores_scope(self):
        cut = b'{"choices":[{"message":{"content":"{"},"finish_reason":"length"}]}'
        self.answers = [(10, 422, REFUSALS[1][0]), (1, 200, cut), (1, 200, OK)]
        self.g["_read_runbook_turn"](MESSAGES)
        self.assertFalse(self.g["_reading_runbook"]())
        self.assertEqual({}, self.g["_MAX_TOKENS_BOOST"])
        self.turn((1, 200, OK))
        self.assertEqual([("max_tokens", 65536, 1800), ("max_tokens", 12000, 1790),
                          ("max_tokens", 12000, 1789), ("max_tokens", 12000, 300)], self.requests)

    def test_only_one_note_even_if_limit_changes(self):
        self.turn((1, 400, REFUSALS[0][0]), (1, 200, OK))
        self.turn((1, 400, REFUSALS[1][0]), (1, 200, OK))
        self.assertEqual(12000, self.g["max_tokens_for"]()[0])
        self.assertEqual(1, self.err.getvalue().count("takes at most"))
        self.assertFalse(self.cfg.exists())

    def test_stream_gets_only_remaining_time(self):
        self.g["STREAM_SETTING"] = "on"
        response = io.BytesIO()
        response.headers = {"Content-Type": "text/event-stream"}
        original = self.request
        self.answers = [(290, 422, REFUSALS[1][0])]
        self.g["api_urlopen"] = lambda req, timeout: (
            original(req, timeout) if self.answers else response)
        read = mock.Mock(return_value={"choices": [{"message": {"content": OK}}]})
        self.g["read_sse_stream"] = read
        self.g["complete"](MESSAGES)
        self.assertEqual(10, read.call_args[0][1])

    def test_numeric_refusal(self):
        os.environ["ACT_MAX_TOKENS"] = "40000"
        self.g = self.load()
        with self.assertRaises(RuntimeError) as caught:
            self.turn((1, 422, REFUSALS[1][0]))
        self.assertEqual("ACT-TOKENS: the endpoint refuses ACT_MAX_TOKENS=40000 "
                         "- set it lower or to auto.", str(caught.exception))
        self.assertEqual([("max_tokens", 40000, 300)], self.requests)
        self.assertEqual("", self.err.getvalue())

    def test_refused_cut_off_retry_does_not_blame_accepted_setting(self):
        self.g.update(MAX_TOKENS_MODE="fixed", MAX_TOKENS=8000)
        with self.assertRaises(RuntimeError) as caught:
            self.turn((1, 200, ""), (1, 422, REFUSALS[1][0]))
        self.assertEqual(self.g["_LENGTH_FAILED"], str(caught.exception))
        self.assertEqual(8000, self.g["max_tokens_for"]()[0])

    def test_one_deadline(self):
        with self.assertRaises(self.g["ModelTurnTimeout"]):
            self.turn((285, 400, REFUSALS[0][0]), (13, 422, REFUSALS[0][0]), (5, 200, OK))
        self.assertEqual([300, 15, 2], [r[2] for r in self.requests])
        self.assertEqual(300, self.now)
        self.assertEqual(65536, self.g["max_tokens_for"]()[0])

    def test_cut_off_at_ceiling(self):
        with self.assertRaises(RuntimeError) as caught:
            self.turn((1, 200, ""))
        self.assertEqual(self.g["_LENGTH_FAILED"], str(caught.exception))
        self.assertEqual([("max_tokens", 65536, 300)], self.requests)


if __name__ == "__main__":
    unittest.main()
