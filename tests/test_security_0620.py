"""0.6.20 hardening: https-only API URLs, no credential-forwarding redirects, undo journal trust."""
import http.server
import os
import runpy
import stat
import tempfile
import threading
import unittest
import urllib.request
from unittest import mock

_REAL_URLOPEN = urllib.request.urlopen     # other test modules replace it and never restore it

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("ACT_CONFIG", os.path.join(tempfile.mkdtemp(prefix="act-test-"), "config.json"))


def load(name):
    return runpy.run_path(os.path.join(ROOT, "act"), run_name=name)


class ApiUrlTests(unittest.TestCase):
    def setUp(self):
        self.m = load("act_0620_url")

    def test_scheme_rules(self):
        ok = self.m["_api_url_allowed"]
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ACT_ALLOW_HTTP", None)
            for url in ("https://api.example.com/v1", "http://127.0.0.1:8080/v1",
                        "http://localhost/v1", "http://[::1]:9/v1"):
                self.assertTrue(ok(url), url)
            for url in ("http://api.example.com/v1", "ftp://x/y", "file:///etc/passwd", "", "//x/y",
                        "http://127.0.0.1.nip.io/v1", "http://127.evil.example/v1"):
                self.assertFalse(ok(url), url)
            os.environ["ACT_ALLOW_HTTP"] = "1"
            self.assertTrue(ok("http://api.example.com/v1"))
            self.assertFalse(ok("file:///etc/passwd"))

    def test_plain_http_is_refused_before_any_request(self):
        req = self.m["urllib"].request.Request("http://api.example.com/v1/chat", data=b"{}",
                                               headers={"Authorization": "Bearer secret"})
        with mock.patch.object(self.m["urllib"].request, "urlopen") as fake, \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("ACT_ALLOW_HTTP", None)
            with self.assertRaises(RuntimeError) as cm:
                self.m["api_urlopen"](req, 5)
            fake.assert_not_called()
        self.assertIn("https", str(cm.exception))
        self.assertNotIn("secret", str(cm.exception))


class _Capture(http.server.BaseHTTPRequestHandler):
    seen = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        _Capture.seen.append(self.headers.get("Authorization"))
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")


def _redirector(target):
    class R(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.send_response(307)
            self.send_header("Location", target)
            self.send_header("Content-Length", "0")
            self.end_headers()
    return R


class RedirectTests(unittest.TestCase):
    def test_redirect_never_forwards_the_key(self):
        m = load("act_0620_redirect")
        _Capture.seen = []
        sink = http.server.HTTPServer(("127.0.0.1", 0), _Capture)
        hop = http.server.HTTPServer(
            ("127.0.0.1", 0), _redirector("http://127.0.0.1:%d/steal" % sink.server_port))
        for srv in (sink, hop):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            req = m["urllib"].request.Request(
                "http://127.0.0.1:%d/v1" % hop.server_port, data=b"{}", method="POST",
                headers={"Authorization": "Bearer secret"})
            with mock.patch.object(urllib.request, "urlopen", _REAL_URLOPEN), \
                    self.assertRaises(m["urllib"].error.HTTPError) as cm:
                m["api_urlopen"](req, 5)
            self.assertEqual(307, cm.exception.code)
            self.assertEqual([], _Capture.seen, "the redirect target must never be contacted")
        finally:
            for srv in (sink, hop):
                srv.shutdown()
                srv.server_close()


class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="act-jt-")
        self.patch = mock.patch.dict(os.environ, {"XDG_STATE_HOME": self.tmp})
        self.patch.start()
        self.addCleanup(self.patch.stop)
        self.m = load("act_0620_journal")
        os.mkdir(os.path.join(self.tmp, "act"), 0o700)

    def _dir(self):
        return os.path.join(self.tmp, "act", "journal")

    def test_journal_dir_is_per_user_and_private(self):
        root = self.m["_journal_root"]()
        self.assertEqual(self._dir(), root)
        self.assertEqual(0o700, stat.S_IMODE(os.stat(root).st_mode))

    def test_loose_or_symlinked_journal_dir_is_untrusted(self):
        os.mkdir(self._dir(), 0o755)
        os.chmod(self._dir(), 0o755)
        self.assertIsNone(self.m["_journal_root"]())
        reverted, msgs = self.m["perform_undo"]()
        self.assertEqual(0, reverted)
        self.assertTrue(any("refusing" in x for x in msgs), msgs)
        os.rmdir(self._dir())
        elsewhere = tempfile.mkdtemp(dir=self.tmp)
        os.symlink(elsewhere, self._dir())
        self.assertIsNone(self.m["_journal_root"]())

    def test_undo_refuses_a_group_writable_journal_and_untrusted_backup(self):
        root = self.m["_journal_root"]()
        target = os.path.join(self.tmp, "victim.txt")
        with open(target, "w") as f:
            f.write("old")
        ok, note, _ = self.m["apply_file_edit"](
            {"action": "write", "path": target, "content": "current"}, self.tmp)
        self.assertTrue(ok, note)
        backup = self.m["_MUTATION_JOURNAL"][0]["backup"]
        journal = os.path.join(root, self.m["_session_id"]() + ".jsonl")
        os.chmod(journal, 0o666)
        reverted, msgs = self.m["perform_undo"]()
        self.assertEqual(0, reverted)
        self.assertEqual("current", open(target).read())
        os.chmod(journal, 0o600)
        os.chmod(backup, 0o666)
        reverted, msgs = self.m["perform_undo"]()
        self.assertEqual(0, reverted, msgs)
        self.assertEqual("current", open(target).read())
        os.chmod(backup, 0o600)
        reverted, msgs = self.m["perform_undo"]()
        self.assertEqual(1, reverted, msgs)
        self.assertEqual("old", open(target).read())

    def test_edit_preserves_mode_and_undo_restores_it(self):
        target = os.path.join(self.tmp, "conf")
        with open(target, "w") as f:
            f.write("a=1\n")
        os.chmod(target, 0o640)
        ok, note, _ = self.m["apply_file_edit"](
            {"action": "edit", "path": target, "find": "a=1", "replace": "a=2"}, self.tmp)
        self.assertTrue(ok, note)
        self.assertEqual(0o640, stat.S_IMODE(os.stat(target).st_mode))
        os.chmod(target, 0o600)
        reverted, msgs = self.m["perform_undo"]()
        self.assertEqual(1, reverted, msgs)
        self.assertEqual("a=1\n", open(target).read())
        self.assertEqual(0o640, stat.S_IMODE(os.stat(target).st_mode))

    def test_later_process_undo_restores_a_group_writable_file(self):
        # umask 002 (the RHEL user default) makes 0664 files; their backup must still pass
        # the private-backup check a later `act --undo` applies.
        target = os.path.join(self.tmp, "shared.conf")
        with open(target, "w") as f:
            f.write("a=1\n")
        os.chmod(target, 0o664)
        ok, note, _ = self.m["apply_file_edit"](
            {"action": "edit", "path": target, "find": "a=1", "replace": "a=2"}, self.tmp)
        self.assertTrue(ok, note)
        self.m["_MUTATION_JOURNAL"].clear()          # a later process has only the disk journal
        reverted, msgs = self.m["perform_undo"]()
        self.assertEqual(1, reverted, msgs)
        self.assertEqual("a=1\n", open(target).read())
        self.assertEqual(0o664, stat.S_IMODE(os.stat(target).st_mode))

    def test_new_file_mode_follows_umask(self):
        target = os.path.join(self.tmp, "new.txt")
        old = os.umask(0o027)
        try:
            ok, note, _ = self.m["apply_file_edit"](
                {"action": "write", "path": target, "content": "hi\n"}, self.tmp)
        finally:
            os.umask(old)
        self.assertTrue(ok, note)
        self.assertEqual(0o640, stat.S_IMODE(os.stat(target).st_mode))


if __name__ == "__main__":
    unittest.main()
