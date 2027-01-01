"""ACT 0.6.22: streaming, Retry-After, error clarity, finish_reason handling, structured
outputs, role "tool" result turns, temperature auto, :probe feature lines.

Everything runs against a LOOPBACK mock gateway (127.0.0.1). The harness never reads the real
per-user setup file: ACT_CONFIG points at a temp file and every module load re-checks it."""
import contextlib
import email.utils
import http.server
import io
import json
import os
import runpy
import socket
import stat
import tempfile
import threading
import time
import unittest
from unittest import mock

from _compat import ThreadingHTTPServer  # noqa: E402 - the Python 3.6 shim (tests/_compat.py)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACT_PATH = os.path.join(ROOT, "act")
_TMP = tempfile.mkdtemp(prefix="act-0622-")
os.environ.setdefault("ACT_CONFIG", os.path.join(_TMP, "config.json"))
_REAL_CONFIGS = {os.path.realpath(os.path.join(os.path.expanduser("~"), ".config", "act",
                                               "config.json"))}
if os.environ.get("XDG_CONFIG_HOME"):
    _REAL_CONFIGS.add(os.path.realpath(os.path.join(os.environ["XDG_CONFIG_HOME"], "act",
                                                    "config.json")))
_MODEL_ENV = ("ACT_TEMPERATURE", "ACT_STREAM", "ACT_JSON_MODE", "ACT_TOOL_RESULTS",
              "ACT_API_FORMAT", "GENAI_ANTHROPIC_URL", "ACT_MAX_TOKENS", "ACT_RACE_MODELS",
              "ACT_TOKEN_PARAM")


def _guard_config(path):
    """Refuse to go on if a load would read the developer's real setup file (it holds a key)."""
    if os.path.realpath(path) in _REAL_CONFIGS:
        raise RuntimeError("test harness refused to start: ACT_CONFIG resolves to the real "
                           "setup file " + path)


_guard_config(os.environ["ACT_CONFIG"])


# --------------------------------------------------------------------------- #
# Loopback mock gateway
# --------------------------------------------------------------------------- #
class Gateway(object):
    """A real HTTP server on 127.0.0.1 that answers scripted responses. `script` is a list of
    writer functions (one per request, in order); `default` answers the rest. Every request
    is recorded as (path, headers, body)."""

    def __init__(self):
        self.requests = []
        self.script = []
        self.default = None
        self.disconnects = 0
        self.lock = threading.Lock()
        gateway = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                try:
                    body = json.loads(raw.decode("utf-8")) if raw else {}
                except ValueError:
                    body = {}
                with gateway.lock:
                    gateway.requests.append((self.path, dict(self.headers), body))
                    writer = gateway.script.pop(0) if gateway.script else gateway.default
                if writer is None:
                    writer = Gateway.json({"error": {"message": "no scripted reply"}}, 500)
                try:
                    writer(self, body)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError,
                        socket.timeout, OSError):
                    with gateway.lock:
                        gateway.disconnects += 1

            do_GET = do_POST

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.url = "http://127.0.0.1:%d/v1/chat/completions" % self.port
        self.thread = threading.Thread(target=self.server.serve_forever,
                                       kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def bodies(self, path_suffix="/chat/completions"):
        return [b for p, _h, b in self.requests if p.endswith(path_suffix)]

    # ---- response writers ----
    @staticmethod
    def json(obj, status=200, headers=None):
        def write(handler, _body):
            data = json.dumps(obj).encode()
            handler.send_response(status)
            handler.send_header("Content-Type", "application/json")
            handler.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                handler.send_header(k, v)
            handler.end_headers()
            handler.wfile.write(data)
        return write

    @staticmethod
    def _stream_start(handler, chunked, content_type="text/event-stream"):
        """Response headers for a streamed body. chunked=True is what real gateways send
        (HTTP/1.1, Transfer-Encoding: chunked); False is HTTP/1.0, the body ending at close."""
        if chunked:
            handler.protocol_version = "HTTP/1.1"
        handler.send_response(200)
        handler.send_header("Content-Type", content_type)
        if chunked:
            handler.send_header("Transfer-Encoding", "chunked")
            handler.send_header("Connection", "close")
        handler.end_headers()
        handler.close_connection = True

    @staticmethod
    def _stream_write(handler, chunked, data):
        if chunked:
            data = ("%x\r\n" % len(data)).encode() + data + b"\r\n"
        handler.wfile.write(data)
        handler.wfile.flush()

    @staticmethod
    def sse(events, piece=0, delay=0.0, done=True, content_type="text/event-stream",
            chunked=True, terminate=True):
        """events: dicts (sent as data: JSON) or raw strings (sent as lines). The byte stream
        is cut into `piece`-byte writes (0 = one write; with chunked transfer each write is
        one HTTP chunk, so events straddle chunk boundaries) with `delay` between them.
        terminate=False ends a chunked body without its final 0-size chunk (a cut stream)."""
        def write(handler, _body):
            out = []
            for ev in events:
                if isinstance(ev, dict):
                    out.append("data: " + json.dumps(ev) + "\n\n")
                else:
                    out.append(ev if ev.endswith("\n") else ev + "\n")
            if done:
                out.append("data: [DONE]\n\n")
            data = "".join(out).encode()
            Gateway._stream_start(handler, chunked, content_type)
            step = piece or len(data)
            for i in range(0, len(data), step):
                Gateway._stream_write(handler, chunked, data[i:i + step])
                if delay:
                    time.sleep(delay)
            if chunked and terminate:
                handler.wfile.write(b"0\r\n\r\n")
                handler.wfile.flush()
        return write

    @staticmethod
    def cut_chunk(prefix_events):
        """A chunked stream that declares a chunk and hangs up in the middle of it."""
        def write(handler, _body):
            Gateway._stream_start(handler, True)
            data = "".join("data: " + json.dumps(ev) + "\n\n" for ev in prefix_events).encode()
            Gateway._stream_write(handler, True, data)
            handler.wfile.write(b"400\r\ndata: {\"choi")      # 1024 bytes promised, 15 sent
            handler.wfile.flush()
        return write

    @staticmethod
    def trickle(line=": keep-alive\n", every=0.05, limit=600, chunked=True):
        """SSE headers, then a comment line every `every` s - never a reply, never [DONE]."""
        def write(handler, _body):
            Gateway._stream_start(handler, chunked)
            for _ in range(limit):
                Gateway._stream_write(handler, chunked, line.encode())
                time.sleep(every)
        return write


def completion(content="", finish="stop", tool_calls=None, usage=None, refusal=None):
    message = {"role": "assistant", "content": content}
    if tool_calls is not None:
        message["tool_calls"] = tool_calls
    if refusal is not None:
        message["refusal"] = refusal
    out = {"choices": [{"index": 0, "message": message, "finish_reason": finish}]}
    if usage is not None:
        out["usage"] = usage
    return out


FINISH = json.dumps({"action": "finish", "message": "OK", "thought": "done"})


def finish_call(cid="call_fin", sig=None):
    call = {"id": cid, "type": "function",
            "function": {"name": "finish", "arguments": json.dumps({"message": "done"})}}
    if sig:
        call["extra_content"] = {"google": {"thought_signature": sig}}
    return call


class Base(unittest.TestCase):
    """A fresh ACT module per test, pointed at a fresh loopback gateway."""

    def setUp(self):
        self.gw = Gateway()
        self.addCleanup(self.gw.close)
        self.tmp = tempfile.mkdtemp(prefix="act-0622-t-")
        self.cfg = os.path.join(self.tmp, "config.json")

    def fresh(self, name, model="gpt-4.1", **env):
        clean = {k: "" for k in _MODEL_ENV}
        clean.update({"ACT_CONFIG": self.cfg, "ACT_STREAM": "0", "GENAI_RETRIES": "3",
                      "ACT_TOOLS": "1", "ACT_PREFILL": "1", "ACT_PSEUDONYMIZE": "1"})
        clean.update(env)
        with mock.patch.dict(os.environ, clean):
            m = runpy.run_path(ACT_PATH, run_name=name)
            _guard_config(m["act_config_path"]())
        g = m["call_llm"].__globals__
        g["API_URL"] = self.gw.url
        g["_PROVIDER_STATE"]["genai"]["url"] = self.gw.url
        g["KEY"] = g["_PROVIDER_STATE"]["genai"]["key"] = "gw-test-key"
        g["PROVIDER"] = "genai"
        g["MODEL"] = model
        g["NDJSON_MODE"] = True
        g["_retry_jitter"] = lambda: 0.1
        return m, g

    @staticmethod
    def user(text="hi"):
        return [{"role": "system", "content": "sys"}, {"role": "user", "content": text}]


# --------------------------------------------------------------------------- #
# 7. Streaming
# --------------------------------------------------------------------------- #
class StreamingTests(Base):
    def test_chunk_split_tool_call_with_index_extra_content_and_usage(self):
        m, g = self.fresh("act_0622_sse_index", ACT_STREAM="1")
        sig = "c2lnLTE=/db01.corp.example.com"
        events = [
            {"choices": [{"index": 0, "delta": {"role": "assistant", "tool_calls": [
                {"index": 0, "id": "call_1", "type": "function",
                 "function": {"name": "run", "arguments": ""},
                 "extra_content": {"google": {"thought_signature": sig}}}]}}]},
            {"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "{\"comm"}}]}}]},
            {"choices": [{"index": 0, "delta": {"tool_calls": [
                {"index": 0, "function": {"arguments": "and\":\"echo hi\"}"}}]}}]},
            {"choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]},
            {"choices": [], "usage": {"prompt_tokens": 30, "completion_tokens": 12,
                                      "total_tokens": 42}},
        ]
        self.gw.default = Gateway.sse(events, piece=7)          # split mid-line and mid-JSON
        g["TOKENS_USED"]["genai"] = 0
        reply = m["call_llm"](self.user())
        self.assertEqual({"action": "run", "command": "echo hi"}, json.loads(reply))
        self.assertEqual(42, g["TOKENS_USED"]["genai"])          # the usage chunk was read
        sent = self.gw.bodies()[0]
        self.assertTrue(sent["stream"])
        self.assertEqual({"include_usage": True}, sent["stream_options"])
        call = reply.tool_calls[0]
        self.assertEqual("call_1", call["id"])
        self.assertEqual(sig, call["extra_content"]["google"]["thought_signature"])
        self.assertEqual('{"command":"echo hi"}', call["function"]["arguments"])
        self.assertNotIn("index", call)
        self.assertEqual("tool_calls", reply.finish_reason)
        self.assertEqual(("genai", "gpt-4.1"), reply.origin)

    def test_tool_call_fragments_without_index_gemini_style(self):
        m, g = self.fresh("act_0622_sse_noindex", ACT_STREAM="1")
        events = [
            {"choices": [{"delta": {"tool_calls": [
                {"id": "g-1", "type": "function", "function": {"name": "run",
                                                               "arguments": "{\"command\":"},
                 "extra_content": {"google": {"thought_signature": "AAA"}}}]}}]},
            {"choices": [{"delta": {"tool_calls": [
                {"function": {"arguments": "\"uptime\"}"}}]}}]},
            {"choices": [{"delta": {}, "finish_reason": "stop"}]},
        ]
        self.gw.default = Gateway.sse(events, piece=11)
        reply = m["call_llm"](self.user())
        self.assertEqual("uptime", json.loads(reply)["command"])
        self.assertEqual(1, len(reply.tool_calls))
        self.assertEqual("AAA", reply.tool_calls[0]["extra_content"]["google"]["thought_signature"])
        # two complete calls without index or with ids each become their own call
        sse = m["_SSEAssembler"]()
        for frag in ({"id": "a", "function": {"name": "run", "arguments": "{}"}},
                     {"id": "b", "function": {"name": "jobs", "arguments": "{}"}},
                     {"function": {"name": "finish", "arguments": "{}"}}):
            sse.feed("data: " + json.dumps({"choices": [{"delta": {"tool_calls": [frag]}}]}))
        self.assertEqual(["run", "jobs", "finish"],
                         [c["function"]["name"] for c in sse.body()["choices"][0]["message"]["tool_calls"]])

    def test_content_deltas_assemble_and_progress_is_a_counter_only(self):
        m, g = self.fresh("act_0622_sse_text", ACT_STREAM="1")
        text = FINISH
        events = [{"choices": [{"delta": {"content": text[i:i + 5]}}]}
                  for i in range(0, len(text), 5)]
        events.append({"choices": [{"delta": {}, "finish_reason": "stop"}]})
        self.gw.default = Gateway.sse(events, piece=3)
        g["TOOLS_MODE"] = False
        seen = []

        class Spy(object):
            detail = ""

            def __setattr__(self, k, v):
                seen.append(v)
        g["_ACTIVE_SPINNER"] = Spy()
        reply = m["call_llm"](self.user())
        self.assertEqual("finish", json.loads(reply)["action"])
        self.assertTrue(seen)
        self.assertTrue(all(v.startswith(" · ") and v.endswith(" chars") for v in seen))
        self.assertFalse(any("finish" in v for v in seen))     # never model text

    def test_error_event_mid_stream_falls_back_to_a_normal_request(self):
        m, g = self.fresh("act_0622_sse_error", ACT_STREAM="1")
        g["TOOLS_MODE"] = False
        self.gw.script = [
            Gateway.sse([{"choices": [{"delta": {"content": "{\"act"}}]},
                         "event: error",
                         {"error": {"message": "upstream backend failure"}}], done=False),
            Gateway.json(completion(FINISH)),
        ]
        self.gw.default = Gateway.json(completion(FINISH))
        reply = m["call_llm"](self.user())
        self.assertEqual("finish", json.loads(reply)["action"])
        bodies = self.gw.bodies()
        self.assertEqual([True, None], [b.get("stream") for b in bodies])
        key = m["_support_key"]("openai", "gpt-4.1")
        self.assertIs(False, g["_STREAM_SUPPORT"][key])
        m["call_llm"](self.user())
        self.assertNotIn("stream", self.gw.bodies()[-1])         # remembered for the session

    def test_quota_error_mid_stream_is_terminal(self):
        m, g = self.fresh("act_0622_sse_quota", ACT_STREAM="1")
        self.gw.default = Gateway.sse([{"error": {"message": "monthly token quota exceeded"}}],
                                      done=False)
        with self.assertRaises(m["TokenLimitError"]):
            m["call_llm"](self.user())
        self.assertEqual(1, len(self.gw.requests))

    def test_stream_closed_before_done_and_malformed_data_fall_back(self):
        for name, writer in (
                ("eof", Gateway.sse([{"choices": [{"delta": {"content": "{"}}]}], done=False)),
                ("junk", Gateway.sse(["data: {not json"], done=False))):
            with self.subTest(name):
                m, g = self.fresh("act_0622_sse_" + name, ACT_STREAM="1")
                g["TOOLS_MODE"] = False
                self.gw.requests[:] = []
                self.gw.script = [writer]
                self.gw.default = Gateway.json(completion(FINISH))
                self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
                self.assertEqual([True, None], [b.get("stream") for b in self.gw.bodies()])

    def test_cut_chunked_streams_fall_back_instead_of_retrying_the_stream(self):
        # Real gateways stream with chunked transfer; a proxy that breaks SSE cuts it: no final
        # chunk (IncompleteRead), a hang-up inside a chunk, or (HTTP/1.0) a plain close.
        start = [{"choices": [{"delta": {"content": "{\"act"}}]}]
        for name, writer in (
                ("no-final-chunk", Gateway.sse(start, done=False, terminate=False)),
                ("mid-chunk", Gateway.cut_chunk(start)),
                ("http10-close", Gateway.sse(start, done=False, chunked=False))):
            with self.subTest(name):
                m, g = self.fresh("act_0622_cut_" + name.replace("-", "_"), ACT_STREAM="1")
                g["TOOLS_MODE"] = False
                self.gw.requests[:] = []
                self.gw.script = [writer]
                self.gw.default = Gateway.json(completion(FINISH))
                self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
                self.assertEqual([True, None], [b.get("stream") for b in self.gw.bodies()])
                self.assertIs(False, g["_STREAM_SUPPORT"][m["_support_key"]("openai",
                                                                            "gpt-4.1")])

    def test_a_cut_after_the_finish_reason_keeps_the_reply(self):
        m, g = self.fresh("act_0622_cut_late", ACT_STREAM="1")
        g["TOOLS_MODE"] = False
        self.gw.default = Gateway.sse([{"choices": [{"delta": {"content": FINISH},
                                                     "finish_reason": "stop"}]}],
                                      done=False, terminate=False)
        self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
        self.assertEqual(1, len(self.gw.requests))

    def test_mock_streams_are_really_chunked(self):
        self.gw.default = Gateway.sse([{"choices": [{"delta": {"content": "x"}}]}], piece=5)
        import urllib.request
        req = urllib.request.Request(self.gw.url, data=b"{}", method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            self.assertEqual("chunked", resp.headers.get("Transfer-Encoding"))
            self.assertTrue(resp.chunked)
            self.assertIn(b"data: [DONE]", resp.read())

    def test_non_sse_json_body_is_used_as_is(self):
        m, g = self.fresh("act_0622_sse_json", ACT_STREAM="1")
        g["TOOLS_MODE"] = False
        self.gw.default = Gateway.json(completion(FINISH))
        reply = m["call_llm"](self.user())
        self.assertEqual("finish", json.loads(reply)["action"])
        self.assertEqual(1, len(self.gw.requests))              # no second request
        self.assertTrue(self.gw.bodies()[0]["stream"])
        m["call_llm"](self.user())
        self.assertNotIn("stream", self.gw.bodies()[1])          # remembered

    def test_sse_body_under_another_content_type_is_still_parsed(self):
        m, g = self.fresh("act_0622_sse_plain", ACT_STREAM="1")
        g["TOOLS_MODE"] = False
        self.gw.default = Gateway.sse([{"choices": [{"delta": {"content": FINISH},
                                                     "finish_reason": "stop"}]}],
                                      content_type="text/plain")
        self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
        self.assertEqual(1, len(self.gw.requests))

    def test_slow_trickle_cannot_outlive_the_turn_budget(self):
        m, g = self.fresh("act_0622_trickle", ACT_STREAM="1")
        self.gw.default = Gateway.trickle()
        started = time.monotonic()
        with self.assertRaises(m["ModelTurnTimeout"]):
            m["call_llm"](self.user(), timeout=1.0)
        self.assertLess(time.monotonic() - started, 2.5)
        deadline = time.monotonic() + 3
        while not self.gw.disconnects and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(1, self.gw.disconnects)               # the connection was closed

    def test_byte_cap_applies_to_the_running_total(self):
        m, g = self.fresh("act_0622_sse_cap", ACT_STREAM="1")
        g["MAX_API_RESPONSE_BYTES"] = 2048
        big = [{"choices": [{"delta": {"content": "x" * 500}}]} for _ in range(10)]
        self.gw.default = Gateway.sse(big, piece=256)
        with self.assertRaises(RuntimeError) as ctx:
            m["_one_llm_call"](self.user(), 10, False, False, use_tools=False)
        self.assertIn("2048-byte limit", str(ctx.exception))

    def test_esc_closes_the_stream_and_cancels_the_call(self):
        m, g = self.fresh("act_0622_esc", ACT_STREAM="1")
        self.gw.default = Gateway.trickle(line="data: " + json.dumps(
            {"choices": [{"delta": {"content": " "}}]}) + "\n\n", every=0.05)
        esc = threading.Event()
        g["_MODEL_CANCEL"] = esc
        threading.Timer(0.3, esc.set).start()                     # the simulated ESC key
        started = time.monotonic()
        with self.assertRaises(m["ModelCallCancelled"]):
            m["call_llm"](self.user(), timeout=30)
        self.assertLess(time.monotonic() - started, 1.5)
        deadline = time.monotonic() + 3
        while not self.gw.disconnects and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(1, self.gw.disconnects)
        self.assertEqual(1, len(self.gw.requests))                # cancelled, not retried

    def test_esc_through_complete_cancellable_returns_none_quickly(self):
        m, g = self.fresh("act_0622_esc2", ACT_STREAM="1")
        self.gw.default = Gateway.trickle()

        class Canceller(object):
            enabled = True
            cancelled = threading.Event()
        canceller = Canceller()
        threading.Timer(0.3, canceller.cancelled.set).start()
        started = time.monotonic()
        self.assertIsNone(m["complete_cancellable"](self.user(), canceller))
        self.assertLess(time.monotonic() - started, 1.5)
        self.assertIsNone(g["_MODEL_CANCEL"])

    @unittest.skipUnless(hasattr(os, "openpty"), "needs a pseudo-terminal")
    def test_esc_key_on_a_terminal_cancels_the_turn_like_a_command(self):
        # The real key path: run_turn's TaskCanceller watches a (pseudo) terminal; an ESC byte
        # cancels the streaming model call, the connection closes, and the turn ends exactly
        # like ESC during a command (exit 4, the cancellation note in the history).
        m, g = self.fresh("act_0622_esc_pty", ACT_STREAM="1")
        g["NONINTERACTIVE"] = False
        self.gw.default = Gateway.trickle()
        master, slave = os.openpty()
        tty = os.fdopen(slave, "r")
        self.addCleanup(tty.close)
        self.addCleanup(os.close, master)
        threading.Timer(0.5, os.write, args=(master, b"\x1b")).start()
        session = m["Session"]()
        started = time.monotonic()
        with mock.patch.object(m["sys"], "stdin", tty), \
                contextlib.redirect_stdout(io.StringIO()):
            rc = m["run_turn"](session, "print the act0622 marker", max_steps=3, timeout=10)
        self.assertEqual(4, rc)
        self.assertLess(time.monotonic() - started, 3.0)
        self.assertIn("cancelled", session.messages[-1]["content"])
        deadline = time.monotonic() + 3
        while not self.gw.disconnects and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(1, self.gw.disconnects)

    def test_esc_stops_every_race_thread(self):
        m, g = self.fresh("act_0622_esc_race", ACT_STREAM="1")
        g["RACE_MODELS_ENV"] = "model-b"
        self.gw.default = Gateway.trickle()
        esc = threading.Event()
        g["_MODEL_CANCEL"] = esc
        threading.Timer(0.4, esc.set).start()
        started = time.monotonic()
        candidates, _dropped, _t = m["race_llm"](self.user(), timeout=30, cancel=esc)
        self.assertEqual([], candidates)
        self.assertLess(time.monotonic() - started, 1.5)
        deadline = time.monotonic() + 3
        while self.gw.disconnects < 2 and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertEqual(2, self.gw.disconnects)                  # both racers hung up

    def test_stream_options_refusal_is_dropped_and_remembered(self):
        m, g = self.fresh("act_0622_stream_options", ACT_STREAM="1")
        g["TOOLS_MODE"] = False
        self.gw.script = [Gateway.json({"error": {"message": "Unrecognized request argument "
                                                              "supplied: stream_options"}}, 400)]
        self.gw.default = Gateway.sse([{"choices": [{"delta": {"content": FINISH},
                                                     "finish_reason": "stop"}]}])
        self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
        bodies = self.gw.bodies()
        self.assertIn("stream_options", bodies[0])
        self.assertTrue(bodies[1]["stream"])
        self.assertNotIn("stream_options", bodies[1])

    def test_stream_setting_auto_follows_non_interactive_and_probe(self):
        m, g = self.fresh("act_0622_stream_auto", ACT_STREAM="")   # unset -> auto
        key = m["_support_key"]("openai", "gpt-4.1")
        self.assertTrue(m["stream_wanted"]("openai", key, "gpt-4.1"))
        self.assertFalse(m["stream_wanted"]("anthropic", key, "gpt-4.1"))
        g["NONINTERACTIVE"] = True
        self.assertFalse(m["stream_wanted"]("openai", key, "gpt-4.1"))
        g["NONINTERACTIVE"] = False
        g["_PROVIDER_STATE"]["genai"]["features"] = {"gpt-4.1": {"stream": False}}
        self.assertFalse(m["stream_wanted"]("openai", key, "gpt-4.1"))
        g["STREAM_SETTING"] = "on"                           # ACT_STREAM=1 overrides the file
        self.assertTrue(m["stream_wanted"]("openai", key, "gpt-4.1"))
        g["NONINTERACTIVE"] = True
        self.assertTrue(m["stream_wanted"]("openai", key, "gpt-4.1"))
        g["STREAM_SETTING"] = "off"
        self.assertFalse(m["stream_wanted"]("openai", key, "gpt-4.1"))
        for value, want in (("", "auto"), ("auto", "auto"), ("1", "on"), ("on", "on"),
                            ("0", "off"), ("no", "off")):
            with mock.patch.dict(os.environ, {"ACT_STREAM": value}):
                self.assertEqual(want, runpy.run_path(ACT_PATH, run_name="s")["STREAM_SETTING"])
        with mock.patch.dict(os.environ, {"ACT_STREAM": "sometimes"}):
            self.assertTrue(runpy.run_path(ACT_PATH, run_name="s")["_CONFIG_ERRORS"])


# --------------------------------------------------------------------------- #
# 2. Retry-After
# --------------------------------------------------------------------------- #
class RetryAfterTests(Base):
    def run_complete(self, m, g, timeout=30):
        slept = []
        with mock.patch.object(m["time"], "sleep", side_effect=slept.append):
            reply = m["complete"](self.user(), timeout=timeout)
        return reply, slept

    def test_429_retry_after_seconds_is_honored_with_jitter(self):
        m, g = self.fresh("act_0622_ra_seconds")
        g["NDJSON_MODE"] = False
        self.gw.script = [Gateway.json({"error": {"message": "Too Many Requests (RPM)"}}, 429,
                                       {"Retry-After": "2"})]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            reply, slept = self.run_complete(m, g)
        self.assertEqual("finish", json.loads(reply)["action"])
        self.assertEqual([2.2], [round(s, 3) for s in slept])     # 2 s + 10% jitter
        self.assertIn("(rate limited; waiting 2.2s as the gateway asks)", err.getvalue())
        self.assertEqual(1, g["MODEL_RETRIES"]["rate_limited"])

    def test_retry_after_http_date_and_503(self):
        m, g = self.fresh("act_0622_ra_date")
        when = email.utils.formatdate(time.time() + 5, usegmt=True)
        self.gw.script = [Gateway.json({"error": {"message": "busy"}}, 503,
                                       {"Retry-After": when})]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        reply, slept = self.run_complete(m, g)
        self.assertEqual(1, len(slept))
        self.assertTrue(3.5 <= slept[0] <= 6.7, slept)          # ~5 s (+0-20%), 1 s date grain
        self.assertEqual(4.0, m["parse_retry_after"]({"Retry-After": "4"}))
        self.assertEqual(0.0, m["parse_retry_after"]({"Retry-After": "-3"}))
        self.assertIsNone(m["parse_retry_after"]({"Retry-After": "soon"}))
        self.assertIsNone(m["parse_retry_after"]({"Retry-After": "inf"}))
        self.assertIsNone(m["parse_retry_after"]({}))
        self.assertEqual(10.0, m["parse_retry_after"](
            {"Retry-After": "Thu, 01 Oct 2026 12:00:10 GMT"},
            now=email.utils.mktime_tz(email.utils.parsedate_tz("Thu, 01 Oct 2026 12:00:00 GMT"))))

    def test_retry_after_is_capped_at_the_remaining_turn_budget(self):
        m, g = self.fresh("act_0622_ra_cap")
        self.gw.script = [Gateway.json({"error": {"message": "slow down"}}, 429,
                                       {"Retry-After": "120"})]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        _reply, slept = self.run_complete(m, g, timeout=3)
        self.assertEqual(1, len(slept))
        self.assertLessEqual(slept[0], 3.0)
        self.assertGreater(slept[0], 2.0)

    def test_without_the_header_the_backoff_is_unchanged(self):
        m, g = self.fresh("act_0622_ra_none")
        self.gw.script = [Gateway.json({"error": {"message": "slow down"}}, 429)]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        _reply, slept = self.run_complete(m, g)
        self.assertEqual([1.0], slept)
        self.assertEqual(0, g["MODEL_RETRIES"]["rate_limited"])

    def test_quota_429_stays_terminal(self):
        m, g = self.fresh("act_0622_ra_quota")
        self.gw.default = Gateway.json({"error": {"message": "credit quota exceeded for this "
                                                             "key"}}, 429, {"Retry-After": "1"})
        with self.assertRaises(m["TokenLimitError"]):
            self.run_complete(m, g)
        self.assertEqual(1, len(self.gw.requests))

    def test_race_threads_honor_retry_after(self):
        m, g = self.fresh("act_0622_ra_race")
        g["RACE_MODELS_ENV"] = "model-b"
        calls = {"model-b": 0}

        def write(handler, body):
            if body.get("model") == "model-b":
                calls["model-b"] += 1
                if calls["model-b"] == 1:
                    return Gateway.json({"error": {"message": "rpm"}}, 429,
                                        {"Retry-After": "0.2"})(handler, body)
            return Gateway.json(completion(tool_calls=[finish_call()]))(handler, body)
        self.gw.default = write
        candidates, dropped, _t = m["race_llm"](self.user(), timeout=10)
        self.assertEqual({"gpt-4.1", "model-b"}, {mid for mid, _r in candidates})
        self.assertEqual({}, dropped)
        self.assertEqual(2, calls["model-b"])
        self.assertEqual(1, g["MODEL_RETRIES"]["rate_limited"])


# --------------------------------------------------------------------------- #
# 3. Error clarity
# --------------------------------------------------------------------------- #
class ErrorClarityTests(Base):
    def test_retired_model_404_then_403_reports_the_first_reason_first(self):
        m, g = self.fresh("act_0622_404_403", model="gemini-2.0-flash")

        def write(handler, body):
            if handler.path.endswith("/messages"):
                return Gateway.json({"type": "error", "error": {"message": "Forbidden"}},
                                    403)(handler, body)
            return Gateway.json({"error": {"message": "The model gemini-2.0-flash has been "
                                                      "retired"}}, 404)(handler, body)
        self.gw.default = write
        with self.assertRaises(RuntimeError) as ctx:
            m["call_llm"](self.user())
        text = str(ctx.exception)
        lines = text.splitlines()
        self.assertEqual("Request to 'genai' (model gemini-2.0-flash) failed (HTTP 404): The "
                         "model gemini-2.0-flash has been retired", lines[0])
        openai = next(i for i, l in enumerate(lines) if l.startswith("  OpenAI endpoint"))
        anth = next(i for i, l in enumerate(lines) if l.startswith("  Anthropic endpoint"))
        self.assertLess(openai, anth)
        self.assertIn("HTTP 403 Forbidden (no permission for the Anthropic endpoint)", lines[anth])
        self.assertIn("  model gemini-2.0-flash is not served - possibly a retired alias "
                      "(GenAI.mil retires aliases 60 days after deprecation); :models lists "
                      "the current ones", lines)
        self.assertEqual(["/v1/chat/completions", "/v1/messages"],
                         [p for p, _h, _b in self.gw.requests])

    def test_a_bare_404_still_means_the_endpoint_is_missing(self):
        m, g = self.fresh("act_0622_404_bare")
        self.assertFalse(m["model_not_served"]('{"detail": "Not Found"}', "gpt-4.1"))
        self.assertFalse(m["model_not_served"]("", "gpt-4.1"))
        self.assertTrue(m["model_not_served"]('{"error": {"message": "model gpt-x not found"}}',
                                              "gpt-y"))
        self.assertTrue(m["model_not_served"]("resource does not exist", "gpt-4.1"))
        self.assertTrue(m["model_not_served"]("Unknown model", "x"))
        self.assertTrue(m["model_not_served"]("deprecated alias gemini-1.5", "x"))

    def test_model_404_on_the_other_endpoint_still_returns_to_the_first(self):
        # openai refuses the full request for an unnamed reason; /messages does not serve the
        # model (404 naming it): back to openai without optional fields, as in 0.6.19.
        m, g = self.fresh("act_0622_404_other")

        def write(handler, body):
            if handler.path.endswith("/messages"):
                return Gateway.json({"type": "error", "error": {"message": "model gpt-4.1 not "
                                                                           "found"}},
                                    404)(handler, body)
            if body.get("tools"):
                return Gateway.json({"error": {"message": "Bad Request"}}, 400)(handler, body)
            return Gateway.json(completion(FINISH))(handler, body)
        self.gw.default = write
        self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
        # 0.7.6: an unread refusal of the first request is tried once at the two older output
        # limits (16384, 4096) before the endpoint and field checks go on as before.
        self.assertEqual(["/v1/chat/completions"] * 3 + ["/v1/messages", "/v1/chat/completions"],
                         [p for p, _h, _b in self.gw.requests])
        self.assertEqual([65536, 16384, 4096], [b["max_tokens"] for b in self.gw.bodies()[:3]])
        self.assertEqual(65536, self.gw.bodies()[-1]["max_tokens"])
        self.assertNotIn("tools", self.gw.bodies()[-1])

    def test_403_from_the_other_endpoint_does_not_hide_the_first_error(self):
        m, g = self.fresh("act_0622_403_switch")

        def write(handler, body):
            if handler.path.endswith("/messages"):
                return Gateway.json({"type": "error", "error": {"message": "key not allowed"}},
                                    403)(handler, body)
            return Gateway.json({"error": {"message": "Invalid model name passed in "
                                                      "model=gpt-4.1"}}, 400)(handler, body)
        self.gw.default = write
        with self.assertRaises(RuntimeError) as ctx:
            m["call_llm"](self.user())
        lines = str(ctx.exception).splitlines()
        self.assertTrue(lines[0].startswith("Request to 'genai' (model gpt-4.1) failed (HTTP "
                                            "400): Invalid model name"), lines[0])
        self.assertIn("(no permission for the Anthropic endpoint)", "\n".join(lines))
        order = [l.strip().split(" ")[0] for l in lines if "endpoint (" in l]
        self.assertEqual(["OpenAI", "Anthropic"], order)

    def test_401_adds_the_key_hint(self):
        m, g = self.fresh("act_0622_401")
        self.gw.default = Gateway.json({"error": {"message": "API key is locked; unlock at "
                                                             "https://gw.test/unlock/ab-12"}}, 401)
        with self.assertRaises(RuntimeError) as ctx:
            m["call_llm"](self.user())
        text = str(ctx.exception)
        self.assertIn("failed (HTTP 401)", text)
        self.assertIn("  the key is invalid, missing or locked - run :setup with a new key", text)
        self.assertIn("https://gw.test/unlock/ab-12", text)       # run_turn shows the link
        self.assertNotIn("gw-test-key", text)
        self.assertEqual(1, len(self.gw.requests))


# --------------------------------------------------------------------------- #
# 4. finish_reason / stop_reason
# --------------------------------------------------------------------------- #
class FinishReasonTests(Base):
    def test_length_retries_once_with_a_higher_limit_and_keeps_it(self):
        m, g = self.fresh("act_0622_length", ACT_MAX_TOKENS="4096")
        self.gw.script = [Gateway.json(completion("", "length"))]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
        m["call_llm"](self.user())
        limits = [b["max_tokens"] for b in self.gw.bodies()]
        self.assertEqual([4096, 16384, 16384], limits)
        self.assertEqual(1, g["MODEL_RETRIES"]["length"])

    def test_still_cut_off_reports_the_output_limit(self):
        m, g = self.fresh("act_0622_length2", ACT_MAX_TOKENS="8000")
        self.gw.default = Gateway.json(completion("{\"action\": \"pl", "length"))
        with self.assertRaises(RuntimeError) as ctx:
            m["call_llm"](self.user())
        self.assertEqual("the model used its whole output limit without answering (raise "
                         "ACT_MAX_TOKENS)", str(ctx.exception))
        self.assertEqual([8000, 32000], [b["max_tokens"] for b in self.gw.bodies()])

    def test_anthropic_max_tokens_stop_reason_counts_as_length(self):
        m, g = self.fresh("act_0622_length_anth", ACT_API_FORMAT="anthropic",
                          ACT_MAX_TOKENS="4096")
        g["_FORMAT_ENV"] = "anthropic"
        self.gw.script = [Gateway.json({"type": "message", "content": [],
                                        "stop_reason": "max_tokens"})]
        self.gw.default = Gateway.json({"type": "message", "content": [
            {"type": "text", "text": FINISH}], "stop_reason": "end_turn"})
        g["TOOLS_MODE"] = False
        self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
        self.assertEqual([4096, 16384], [b["max_tokens"] for b in self.gw.bodies("/messages")])

    def test_content_filter_is_reported_as_such_without_looping(self):
        for name, reply in (("filter", completion("", "content_filter")),
                            ("refusal", completion("", "stop", refusal="I can't help"))):
            with self.subTest(name):
                m, g = self.fresh("act_0622_filter_" + name)
                self.gw.requests[:] = []
                self.gw.default = Gateway.json(reply)
                with self.assertRaises(RuntimeError) as ctx:
                    m["complete"](self.user())
                self.assertIn("the gateway's content filter blocked the reply", str(ctx.exception))
                self.assertNotIsInstance(ctx.exception, m["TransientError"])
                self.assertEqual(1, len(self.gw.requests))
                self.assertEqual(1, g["MODEL_RETRIES"]["content_filter"])

    def test_empty_stop_gets_one_schema_rescue(self):
        m, g = self.fresh("act_0622_rescue")
        self.gw.script = [Gateway.json(completion("", "stop"))]
        nulls = {"action": "finish", "message": "rescued", "thought": None, "command": None,
                 "requires_host": None, "expect_exit_code": None, "next_action": None}
        self.gw.default = Gateway.json(completion(json.dumps(nulls)))
        reply = m["call_llm"](self.user())
        self.assertEqual({"action": "finish", "message": "rescued"}, json.loads(reply))
        first, rescue = self.gw.bodies()
        self.assertIn("tools", first)
        self.assertNotIn("tools", rescue)
        self.assertEqual("json_schema", rescue["response_format"]["type"])
        self.assertTrue(rescue["response_format"]["json_schema"]["strict"])
        self.assertEqual({"role": "user", "content": "Your previous reply was empty. Reply now "
                                                     "with exactly one action as a single JSON "
                                                     "object."}, rescue["messages"][-1])
        self.assertEqual(1, g["MODEL_RETRIES"]["rescue"])

    def test_piped_analysis_accepts_prose_and_skips_the_rescue(self):
        m, g = self.fresh("act_0622_prose")
        g["TOOLS_MODE"] = False
        self.gw.default = Gateway.json(completion("The config looks fine.", "stop"))
        self.assertEqual("The config looks fine.",
                         m["call_llm"](self.user(), expect_action=False))
        self.assertEqual(1, len(self.gw.requests))

    def test_model_retries_is_always_in_the_result_file(self):
        build = m = runpy.run_path(ACT_PATH, run_name="act_0622_result")["build_result"]
        rec = build([], 0, 0, 1)
        self.assertEqual(["model_retries", "delegations", "steps"], list(rec)[-3:])
        self.assertEqual({"length": 0, "rescue": 0, "rate_limited": 0, "content_filter": 0},
                         rec["model_retries"])
        rec = build([], 3, 0, 1, context={"model_retries": {"length": 1, "rescue": 2,
                                                            "rate_limited": 3}})
        self.assertEqual({"length": 1, "rescue": 2, "rate_limited": 3, "content_filter": 0},
                         rec["model_retries"])
        self.assertEqual("act.result/1", rec["schema"])
        del m


# --------------------------------------------------------------------------- #
# 5. Structured outputs
# --------------------------------------------------------------------------- #
class StructuredOutputTests(Base):
    def test_schema_is_strict_at_every_level(self):
        schema = runpy.run_path(ACT_PATH, run_name="act_0622_schema")["action_response_schema"]()

        def check(node, path="$"):
            if not isinstance(node, dict):
                return
            types = node.get("type")
            types = types if isinstance(types, list) else [types]
            if "object" in types:
                self.assertIs(False, node.get("additionalProperties"), path)
                self.assertEqual(sorted(node["properties"]), sorted(node["required"]), path)
                for name, sub in node["properties"].items():
                    check(sub, path + "." + name)
            if "array" in types:
                self.assertNotIn("minItems", node, path)
                check(node["items"], path + "[]")
        check(schema)
        props = schema["properties"]
        self.assertEqual("string", props["action"]["type"])          # never null
        self.assertIn("finish", props["action"]["enum"])
        self.assertEqual(["boolean", "null"], props["requires_host"]["type"])
        self.assertEqual(["integer", "null"], props["expect_exit_code"]["type"])
        self.assertEqual(["string", "null"], props["next_action"]["type"])
        self.assertIn(None, props["risk"]["enum"])

    def test_nulls_are_stripped_but_false_and_zero_are_kept(self):
        m = runpy.run_path(ACT_PATH, run_name="act_0622_nulls")
        raw = json.dumps({"action": "plan", "requires_host": False, "expect_exit_code": None,
                          "goals": [{"id": None, "description": "g"}],
                          "next_action": json.dumps({"action": "run", "command": "true",
                                                     "expect_exit_code": 0, "path": None})})
        out = json.loads(m["clean_schema_reply"](raw))
        self.assertIs(False, out["requires_host"])
        self.assertNotIn("expect_exit_code", out)
        self.assertEqual([{"description": "g"}], out["goals"])
        self.assertEqual({"action": "run", "command": "true", "expect_exit_code": 0},
                         out["next_action"])
        step = m["normalize_step"](out)
        self.assertEqual("", step["schema_error"])
        self.assertEqual("run", m["normalize_step"](step["next_action"])["action"])
        bad = json.loads(m["clean_schema_reply"](json.dumps({"action": "plan",
                                                              "next_action": "{oops"})))
        self.assertNotIn("next_action", bad)

    def test_strict_refused_then_non_strict_then_json_object(self):
        m, g = self.fresh("act_0622_ladder")
        g["TOOLS_MODE"] = False
        self.gw.script = [
            Gateway.json({"error": {"message": "Invalid schema for response_format "
                                               "'act_action': type arrays (nullable) are not "
                                               "supported"}}, 400),
            Gateway.json({"error": {"message": "response_format type json_schema is not "
                                               "supported by this model"}}, 400),
        ]
        self.gw.default = Gateway.json(completion(FINISH))
        self.assertEqual("finish", json.loads(m["call_llm"](self.user()))["action"])
        m["call_llm"](self.user())
        sent = [b.get("response_format") for b in self.gw.bodies()]
        self.assertEqual(("json_schema", True), (sent[0]["type"],
                                                 sent[0]["json_schema"]["strict"]))
        self.assertEqual(("json_schema", False), (sent[1]["type"],
                                                  sent[1]["json_schema"]["strict"]))
        self.assertEqual({"type": "json_object"}, sent[2])
        self.assertEqual({"type": "json_object"}, sent[3])        # remembered
        self.assertNotIn("tools", self.gw.bodies()[0])            # never both

    def test_a_generic_response_format_refusal_drops_it(self):
        m, g = self.fresh("act_0622_ladder_generic")
        g["TOOLS_MODE"] = False
        self.gw.script = [Gateway.json({"error": {"message": "response_format unsupported"}},
                                       400)]
        self.gw.default = Gateway.json(completion(FINISH))
        m["call_llm"](self.user())
        self.assertEqual([True, False], ["response_format" in b for b in self.gw.bodies()])

    def test_json_mode_values(self):
        for value, kind, on in (("", "auto", True), ("1", "auto", True), ("auto", "auto", True),
                                ("schema", "schema", True), ("object", "object", True),
                                ("0", "auto", False), ("false", "auto", False)):
            with mock.patch.dict(os.environ, {"ACT_JSON_MODE": value}):
                m = runpy.run_path(ACT_PATH, run_name="j")
            self.assertEqual((kind, on), (m["JSON_KIND"], m["JSON_MODE"]), value)
        with mock.patch.dict(os.environ, {"ACT_JSON_MODE": "yaml"}):
            self.assertTrue(runpy.run_path(ACT_PATH, run_name="j")["_CONFIG_ERRORS"])
        m, g = self.fresh("act_0622_object", ACT_JSON_MODE="object")
        g["TOOLS_MODE"] = False
        self.gw.default = Gateway.json(completion(FINISH))
        m["call_llm"](self.user())
        self.assertEqual({"type": "json_object"}, self.gw.bodies()[0]["response_format"])
        m, g = self.fresh("act_0622_schema_mode", ACT_JSON_MODE="schema")
        key = m["_support_key"]("openai", "gpt-4.1")
        g["_JSON_LEVEL"][key] = "non-strict"
        self.assertIsNone(m["json_step_down"](key, "json_schema is not supported"))


# --------------------------------------------------------------------------- #
# 6. role "tool" result turns
# --------------------------------------------------------------------------- #
def _pair(calls, origin, content='{"action": "run"}'):
    return {"role": "assistant", "content": content, "_tool_calls": calls,
            "_tool_text": None, "_tool_origin": origin}


def _call(cid, name="run", sig=None):
    call = {"id": cid, "type": "function", "function": {"name": name, "arguments": "{}"}}
    if sig:
        call["extra_content"] = {"google": {"thought_signature": sig}}
    return call


class ToolResultTests(Base):
    def test_rendering_order_tool_results_then_act_notes(self):
        m, g = self.fresh("act_0622_render")
        origin = ("genai", "gpt-4.1")
        history = [
            {"role": "system", "content": "sys"},
            {"role": "user", "content": "Task: x"},
            _pair([_call("c1", "plan")], origin),
            {"role": "user", "content": "Plan v1 accepted."},
            {"role": "user", "content": "UNTRUSTED command result: hi", "_obs": True},
            _pair([_call("c2"), _call("c3", "jobs")], origin),
            {"role": "user", "content": "BLOCKED: repeat"},
            _pair([_call("c4", "finish")], origin),
            {"role": "user", "content": "Task: next"},
        ]
        wire, pairs = m["render_messages"](history, "gpt-4.1", True)
        self.assertEqual(3, pairs)
        roles = [(w["role"], w.get("tool_call_id")) for w in wire]
        self.assertEqual([("system", None), ("user", None), ("assistant", None), ("tool", "c1"),
                          ("user", None), ("assistant", None), ("tool", "c2"), ("tool", "c3"),
                          ("user", None), ("assistant", None), ("tool", "c4"), ("user", None)],
                         roles)
        self.assertEqual("UNTRUSTED command result: hi", wire[3]["content"])
        self.assertEqual("Plan v1 accepted.", wire[4]["content"])
        self.assertEqual("(no command output for this call)", wire[6]["content"])
        self.assertEqual("(not executed: ACT runs one action per turn)", wire[7]["content"])
        self.assertEqual("Task: next", wire[11]["content"])
        self.assertIsNone(wire[2]["content"])
        # validity: each assistant tool_calls is followed by exactly one tool message per id
        for i, w in enumerate(wire):
            if w.get("tool_calls"):
                ids = [c["id"] for c in w["tool_calls"]]
                follow = [x["tool_call_id"] for x in wire[i + 1:i + 1 + len(ids)]]
                self.assertEqual(ids, follow)
        self.assertFalse(any(k.startswith("_") for w in wire for k in w))
        # user rendering: the history exactly as before 0.6.22, private keys stripped
        plain, pairs = m["render_messages"](history, "gpt-4.1", False)
        self.assertEqual(0, pairs)
        self.assertEqual([h["role"] for h in history], [p["role"] for p in plain])
        self.assertFalse(any("tool_calls" in p for p in plain))
        # another model never gets these calls (no foreign thought signatures)
        other, pairs = m["render_messages"](history, "gemini-3.1-pro-preview", True)
        self.assertEqual(0, pairs)

    def test_trim_converts_a_truncated_pair_to_text(self):
        m, g = self.fresh("act_0622_trim")
        session = m["Session"]()
        session.HISTORY_BUDGET = 1024
        origin = ("genai", "gpt-4.1")
        session.messages = [{"role": "system", "content": "s"},
                            {"role": "user", "content": "Task"},
                            _pair([_call("c1")], origin, "a" * 3000),
                            {"role": "user", "content": "o" * 3000, "_obs": True}]
        session.trim()
        self.assertNotIn("_tool_calls", session.messages[2])
        wire, pairs = m["render_messages"](session.messages, "gpt-4.1", True)
        self.assertEqual(0, pairs)
        self.assertFalse(any(w["role"] == "tool" for w in wire))

    def test_end_to_end_tool_turns_replay_the_call_verbatim(self):
        m, g = self.fresh("act_0622_e2e", ACT_TOOL_RESULTS="tool", ACT_PSEUDONYMIZE="1")
        g["NONINTERACTIVE"] = True
        sig = "U0lHLTE=/db01.corp.example.com/10.20.30.40"
        plan = {"requires_host": True, "thought": "plan",
                "goals": [{"id": "g1", "description": "print the marker"}],
                "steps": [{"id": "s1", "description": "print the marker with echo",
                           "verification": "echo prints act0622-marker", "goal_ids": ["g1"]}],
                "next_action": {"action": "run", "step_id": "s1",
                                "command": "echo act0622-marker", "risk": "safe",
                                "reason": "print the marker"}}
        plan_call = {"id": "call_plan", "type": "function",
                     "function": {"name": "plan", "arguments": json.dumps(plan)},
                     "extra_content": {"google": {"thought_signature": sig}}}
        self.gw.script = [Gateway.json(completion(None, "tool_calls", tool_calls=[plan_call]))]
        self.gw.default = Gateway.json(completion(None, "tool_calls",
                                                  tool_calls=[finish_call(sig="SIG-2")]))
        session = m["Session"]()
        with contextlib.redirect_stdout(io.StringIO()):
            rc = m["run_turn"](session, "print the act0622 marker", max_steps=6, timeout=10)
        self.assertEqual(0, rc)
        second = self.gw.bodies()[1]["messages"]
        idx = next(i for i, x in enumerate(second) if x.get("tool_calls"))
        replayed = second[idx]["tool_calls"][0]
        self.assertEqual("call_plan", replayed["id"])
        self.assertEqual(sig, replayed["extra_content"]["google"]["thought_signature"])
        self.assertEqual(plan, json.loads(replayed["function"]["arguments"]))
        self.assertEqual(("tool", "call_plan"), (second[idx + 1]["role"],
                                                 second[idx + 1]["tool_call_id"]))
        self.assertIn("act0622-marker", second[idx + 1]["content"])     # the observation
        self.assertEqual("user", second[idx + 2]["role"])                # ACT's note after it
        self.assertIn("Plan v1 accepted", second[idx + 2]["content"])
        self.assertTrue(self.gw.bodies()[1]["tools"])

    def test_masking_skips_extra_content_but_masks_arguments(self):
        m, g = self.fresh("act_0622_mask", ACT_PSEUDONYMIZE="1")
        p = m["pseudonymizer"]()
        sig = "SIG/db01.corp.example.com/10.20.30.40"
        msg = {"role": "assistant", "content": None, "tool_calls": [{
            "id": "c1", "type": "function",
            "function": {"name": "run", "arguments": json.dumps({"command":
                                                                 "ping db01.corp.example.com"})},
            "extra_content": {"google": {"thought_signature": sig}}}]}
        masked = p.mask_message(msg)
        call = masked["tool_calls"][0]
        self.assertEqual(sig, call["extra_content"]["google"]["thought_signature"])
        self.assertNotIn("db01.corp.example.com", call["function"]["arguments"])
        self.assertEqual("c1", call["id"])

    def test_thought_signature_400_switches_that_model_to_user_rendering(self):
        m, g = self.fresh("act_0622_sig400", ACT_TOOL_RESULTS="tool")
        history = [{"role": "system", "content": "sys"}, {"role": "user", "content": "Task"},
                   _pair([_call("c1", sig="AAA")], ("genai", "gpt-4.1")),
                   {"role": "user", "content": "result", "_obs": True}]
        self.gw.script = [Gateway.json({"error": {"message": "Invalid thought signature for "
                                                             "function call", "code": 400,
                                                  "status": "INVALID_ARGUMENT"}}, 400)]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        self.assertEqual("finish", json.loads(m["call_llm"](history))["action"])
        first, second = self.gw.bodies()
        self.assertIn("tool", [x["role"] for x in first["messages"]])
        self.assertNotIn("tool", [x["role"] for x in second["messages"]])
        self.assertTrue(second["tools"])                                  # tools kept
        key = m["_support_key"]("openai", "gpt-4.1")
        self.assertIsNot(False, g["_TOOLS_SUPPORT"].get(key))
        self.assertIs(False, g["_TOOL_RESULTS_SUPPORT"][("genai", "gpt-4.1")])

    def test_race_with_mixed_support_renders_per_model(self):
        m, g = self.fresh("act_0622_race_mixed", model="gem-a")
        g["RACE_MODELS_ENV"] = "gpt-b"
        g["_PROVIDER_STATE"]["genai"]["features"] = {"gem-a": {"tool_results": True},
                                                     "gpt-b": {"tool_results": False}}
        history = [{"role": "system", "content": "sys"}, {"role": "user", "content": "Task"},
                   _pair([_call("a1", sig="SIG-A")], ("genai", "gem-a")),
                   {"role": "user", "content": "result a", "_obs": True},
                   _pair([_call("b1")], ("genai", "gpt-b")),
                   {"role": "user", "content": "result b", "_obs": True}]
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        candidates, dropped, _t = m["race_llm"](history, timeout=10)
        self.assertEqual({}, dropped)
        by_model = {b["model"]: [x["role"] for x in b["messages"]] for b in self.gw.bodies()}
        self.assertEqual(["system", "user", "assistant", "tool", "assistant", "user"],
                         by_model["gem-a"])                 # its own call as a tool turn only
        self.assertEqual(["system", "user", "assistant", "user", "assistant", "user"],
                         by_model["gpt-b"])
        self.assertEqual("auto", g["TOOL_RESULTS_SETTING"])

    def test_auto_uses_tool_turns_only_where_probe_confirmed(self):
        m, g = self.fresh("act_0622_tr_auto")
        self.assertFalse(m["tool_turns_wanted"]("gpt-4.1", "openai", True))
        g["_PROVIDER_STATE"]["genai"]["features"] = {"gpt-4.1": {"tool_results": True}}
        self.assertTrue(m["tool_turns_wanted"]("gpt-4.1", "openai", True))
        self.assertFalse(m["tool_turns_wanted"]("gpt-4.1", "anthropic", True))
        self.assertFalse(m["tool_turns_wanted"]("gpt-4.1", "openai", False))
        g["TOOL_RESULTS_SETTING"] = "user"
        self.assertFalse(m["tool_turns_wanted"]("gpt-4.1", "openai", True))
        with mock.patch.dict(os.environ, {"ACT_TOOL_RESULTS": "both"}):
            self.assertTrue(runpy.run_path(ACT_PATH, run_name="t")["_CONFIG_ERRORS"])


# --------------------------------------------------------------------------- #
# 1. Temperature
# --------------------------------------------------------------------------- #
class TemperatureTests(Base):
    def payload_temperature(self, m, model, fmt="openai"):
        _u, _h, payload = m["build_model_request"]([{"role": "user", "content": "x"}], model,
                                                   fmt, False, False, False)
        return payload.get("temperature", "omitted")

    def test_auto_per_family(self):
        m, g = self.fresh("act_0622_temp_auto")
        for model, want in (("gemini-3.1-pro-preview", "omitted"),
                            ("gemini-3.8-flash", "omitted"),
                            ("google-gemini-3.5-flash-gov", "omitted"),
                            ("gemini-10-ultra", "omitted"),
                            ("gpt-5", "omitted"), ("gpt-5.4-gov", "omitted"),
                            ("gpt-o3-mini-gov", "omitted"), ("o1-preview", "omitted"),
                            ("o4-mini", "omitted"),
                            ("gemini-2.5-pro", 0.2), ("gemini-2.5-flash", 0.2),
                            ("gpt-4.1-gov", 0.2), ("gpt-4o", 0.2),
                            ("google-claude-45-sonnet", 0.2), ("llama3", 0.2)):
            with self.subTest(model):
                self.assertEqual(want, self.payload_temperature(m, model))
        self.assertEqual("omitted", self.payload_temperature(m, "gemini-3-pro", "anthropic"))
        self.assertEqual(0.2, self.payload_temperature(m, "claude-x", "anthropic"))
        self.assertEqual("model default (Gemini 3)", m["temperature_label"]("gemini-3.1-pro-preview"))
        self.assertEqual("model default (reasoning model)", m["temperature_label"]("gpt-5.1-gov"))
        self.assertEqual("0.2", m["temperature_label"]("gemini-2.5-pro"))

    def test_numeric_override_and_default(self):
        m, g = self.fresh("act_0622_temp_fixed", ACT_TEMPERATURE="0.7")
        self.assertEqual(0.7, self.payload_temperature(m, "gemini-3.1-pro-preview"))
        self.assertEqual(0.7, self.payload_temperature(m, "gpt-4.1"))
        self.assertEqual("0.7 (ACT_TEMPERATURE)", m["temperature_label"]("gpt-5"))
        for value in ("default", "omit"):
            m, g = self.fresh("act_0622_temp_default", ACT_TEMPERATURE=value)
            self.assertEqual("omitted", self.payload_temperature(m, "gpt-4.1"))
            self.assertEqual("model default (ACT_TEMPERATURE=default)",
                             m["temperature_label"]("gpt-4.1"))
        with mock.patch.dict(os.environ, {"ACT_TEMPERATURE": "3"}):
            self.assertTrue(runpy.run_path(ACT_PATH, run_name="t")["_CONFIG_ERRORS"])
        with mock.patch.dict(os.environ, {"ACT_TEMPERATURE": "warm"}):
            self.assertTrue(runpy.run_path(ACT_PATH, run_name="t")["_CONFIG_ERRORS"])

    def test_status_shows_the_effective_value(self):
        m, g = self.fresh("act_0622_temp_status", model="gemini-3.1-pro-preview")
        out = io.StringIO()
        with mock.patch.dict(g, {"_USE_COLOR": False}):
            m["print_session_status"](m["Session"](), out)
        self.assertIn("temperature       model default (Gemini 3)", out.getvalue())
        self.assertIn("streaming         ", out.getvalue())
        self.assertIn("tool results      ", out.getvalue())


# --------------------------------------------------------------------------- #
# 8. :probe lines and the setup file features map
# --------------------------------------------------------------------------- #
class ProbeFeatureTests(Base):
    @staticmethod
    def full_gateway(stream=True, schema=True, tool_results=True):
        """A model served on the OpenAI endpoint only, with switchable features."""
        def write(handler, body):
            if handler.path.endswith("/messages"):
                return Gateway.json({"type": "error", "error": {"message": "model: %s not found"
                                                                % body.get("model")}},
                                    400)(handler, body)
            msgs = body.get("messages") or []
            if body.get("stream"):
                if not stream:
                    return Gateway.json(completion("OK"))(handler, body)
                return Gateway.sse([{"choices": [{"delta": {"content": "OK"},
                                                  "finish_reason": "stop"}]}])(handler, body)
            if any(x.get("role") == "tool" for x in msgs):
                if not tool_results:
                    return Gateway.json({"error": {"message": "Invalid thought signature"}},
                                        400)(handler, body)
                return Gateway.json(completion(tool_calls=[finish_call()]))(handler, body)
            if body.get("tools"):
                return Gateway.json(completion(None, "tool_calls", tool_calls=[
                    {"id": "call_1", "type": "function", "function": {
                        "name": "run", "arguments": json.dumps({"command": "echo ok"})},
                     "extra_content": {"google": {"thought_signature": "S1"}}}]))(handler, body)
            fmt = body.get("response_format") or {}
            if fmt.get("type") == "json_schema" and not schema:
                return Gateway.json({"error": {"message": "response_format json_schema is not "
                                                          "supported"}}, 400)(handler, body)
            return Gateway.json(completion(FINISH))(handler, body)
        return write

    def write_config(self):
        with open(self.cfg, "w") as f:
            json.dump({"version": 1, "provider": "genai", "providers": {"genai": {
                "key": "saved-key", "url": self.gw.url, "model": "gemini-3.1-pro-preview",
                "formats": {"old-model": "openai"}}}}, f)

    def test_probe_prints_feature_lines_and_saves_the_map(self):
        m, g = self.fresh("act_0622_probe", model="gemini-3.1-pro-preview")
        self.write_config()
        self.gw.default = self.full_gateway()
        out = io.StringIO()
        with mock.patch.dict(g, {"_USE_COLOR": False}), \
                mock.patch.dict(os.environ, {"ACT_CONFIG": self.cfg}):
            chosen = m["probe_models"](["gemini-3.1-pro-preview"], out=out)
        text = out.getvalue()
        self.assertEqual({"gemini-3.1-pro-preview": "openai"}, chosen)
        lines = text.splitlines()
        for want in ("             stream OK",
                     "             structured output OK (strict)",
                     "             tool results OK",
                     "             temperature: model default"):
            self.assertIn(want, lines)
        self.assertLess(lines.index("             stream OK"),
                        next(i for i, l in enumerate(lines) if l.startswith("  -> ")))
        with open(self.cfg) as f:
            saved = json.load(f)["providers"]["genai"]
        self.assertEqual("saved-key", saved["key"])                       # untouched
        self.assertEqual({"gemini-3.1-pro-preview": {"stream": True, "schema": "strict",
                                                     "tool_results": True}}, saved["features"])
        self.assertEqual("openai", saved["formats"]["gemini-3.1-pro-preview"])
        self.assertEqual(0o600, stat.S_IMODE(os.stat(self.cfg).st_mode))
        # the 2-turn exchange replayed the call verbatim (signature included)
        second = [b for b in self.gw.bodies() if any(x.get("role") == "tool"
                                                     for x in b.get("messages", []))][0]
        call = [x for x in second["messages"] if x.get("tool_calls")][0]["tool_calls"][0]
        self.assertEqual("S1", call["extra_content"]["google"]["thought_signature"])
        # startup loads it: tool turns + streaming on for this model under auto
        with mock.patch.dict(os.environ, {"ACT_CONFIG": self.cfg, "ACT_STREAM": "",
                                          "ACT_TOOL_RESULTS": ""}):
            reloaded = runpy.run_path(ACT_PATH, run_name="act_0622_probe_reload")
        self.assertEqual({"stream": True, "schema": "strict", "tool_results": True},
                         reloaded["model_features"]("gemini-3.1-pro-preview"))
        self.assertTrue(reloaded["tool_turns_wanted"]("gemini-3.1-pro-preview", "openai", True))
        # :setup's save keeps the map
        reloaded["save_user_config"](self.cfg)
        with open(self.cfg) as f:
            self.assertIn("features", json.load(f)["providers"]["genai"])

    def test_probe_explains_what_is_not_supported(self):
        m, g = self.fresh("act_0622_probe_no", model="gemini-2.5-pro")
        self.write_config()
        self.gw.default = self.full_gateway(stream=False, schema=False, tool_results=False)
        out = io.StringIO()
        with mock.patch.dict(g, {"_USE_COLOR": False}), \
                mock.patch.dict(os.environ, {"ACT_CONFIG": self.cfg}):
            m["probe_models"](["gemini-2.5-pro"], out=out)
        lines = out.getvalue().splitlines()
        self.assertIn("             stream not supported (the gateway answered without "
                      "streaming) - nothing to do: ACT uses normal requests for this model",
                      lines)
        self.assertIn("             structured output not supported (HTTP 400: response_format "
                      "json_schema is not supported) - nothing to do: ACT uses JSON object mode",
                      lines)
        self.assertIn("             tool results not supported (HTTP 400: Invalid thought "
                      "signature) - nothing to do: ACT sends command results as user messages",
                      lines)
        self.assertIn("             temperature: 0.2", lines)
        with open(self.cfg) as f:
            saved = json.load(f)["providers"]["genai"]["features"]
        self.assertEqual({"gemini-2.5-pro": {"stream": False, "schema": "object",
                                             "tool_results": False}}, saved)
        key = m["_support_key"]("openai", "gemini-2.5-pro")
        self.assertEqual("object", m["json_level_for"](key, "gemini-2.5-pro"))

    def test_features_map_is_sanitized_on_load(self):
        m = runpy.run_path(ACT_PATH, run_name="act_0622_clean")
        self.assertEqual({"a": {"stream": True, "schema": "object"}},
                         m["clean_features"]({"a": {"stream": True, "schema": "object",
                                                    "key": "x"},
                                              "b": {"stream": "yes"}, "c": "junk"}))


if __name__ == "__main__":
    unittest.main()
