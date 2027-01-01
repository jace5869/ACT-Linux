"""ACT 0.6.25: a reply whose body is cut off mid-transfer (a chunked body without its end -
http.client's IncompleteRead - or fewer bytes than its Content-Length) is a transient failure
that is retried, not a crash.

Loopback mock gateway only (from test_0622); ACT_CONFIG always points at a temp file."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_0622 import FINISH, Base, Gateway, completion  # noqa: E402


def cut_json(chunked):
    """A non-stream JSON reply that ends partway through its body."""
    def write(handler, _body):
        data = json.dumps(completion(FINISH)).encode()
        part = data[:len(data) // 2]
        handler.protocol_version = "HTTP/1.1"
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json")
        if chunked:
            handler.send_header("Transfer-Encoding", "chunked")
        else:
            handler.send_header("Content-Length", str(len(data)))
        handler.send_header("Connection", "close")
        handler.end_headers()
        handler.close_connection = True
        if chunked:
            # one whole chunk, then a chunk promised and only partly sent
            handler.wfile.write(("%x\r\n" % len(part)).encode() + part + b"\r\n")
            handler.wfile.write(("%x\r\n" % len(data)).encode() + data[len(part):][:5])
        else:
            handler.wfile.write(part)
        handler.wfile.flush()
    return write


CUTS = (("chunked", cut_json(True)), ("content-length", cut_json(False)))


class CutReplyTests(Base):
    def fresh_cut(self, name):
        m, g = self.fresh("act_0625_" + name.replace("-", "_"))
        g["TOOLS_MODE"] = False
        g["_wait_for_retry"] = lambda *_a, **_k: None
        return m, g

    def test_a_cut_reply_is_retried(self):
        for name, writer in CUTS:
            with self.subTest(name):
                m, _g = self.fresh_cut(name)
                self.gw.requests[:] = []
                self.gw.script = [writer]
                self.gw.default = Gateway.json(completion(FINISH))
                self.assertEqual("finish", json.loads(m["complete"](self.user(), 30))["action"])
                self.assertEqual(2, len(self.gw.bodies()))

    def test_one_call_raises_transient_and_says_the_reply_was_cut(self):
        for name, writer in CUTS:
            with self.subTest(name):
                m, _g = self.fresh_cut(name)
                self.gw.script = [writer]
                with self.assertRaises(m["TransientError"]) as ctx:
                    m["_one_llm_call"](self.user(), 10, False, False, use_tools=False)
                self.assertIn("cut off", str(ctx.exception))
                self.assertIn("bytes", str(ctx.exception))

    def test_every_attempt_cut_ends_as_a_clear_error_not_a_crash(self):
        for name, writer in CUTS:
            with self.subTest(name):
                m, _g = self.fresh_cut(name)
                self.gw.requests[:] = []
                self.gw.default = writer
                with self.assertRaises(RuntimeError) as ctx:
                    m["complete"](self.user(), 30)
                self.assertNotIn("IncompleteRead", type(ctx.exception).__name__)
                self.assertIn("cut off", str(ctx.exception))
                self.assertIn("after 4 attempts", str(ctx.exception))
                self.assertEqual(4, len(self.gw.bodies()))


if __name__ == "__main__":
    unittest.main()
