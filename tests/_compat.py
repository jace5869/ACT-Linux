"""Test helpers for the Python versions ACT supports (3.6 and newer).

http.server.ThreadingHTTPServer arrived in Python 3.7. On 3.6 the same class is a ThreadingMixIn and an HTTPServer with
daemon threads, which is all ThreadingHTTPServer is. The tests import it from here and never from http.server.
"""
import http.server
import os
import socketserver
import tempfile

# Keep default audit records, backups and undo away from the real user state.
os.environ["XDG_STATE_HOME"] = tempfile.mkdtemp(prefix="act-test-state-")
os.environ.pop("ACT_AUDIT_LOG", None)

try:
    ThreadingHTTPServer = http.server.ThreadingHTTPServer
except AttributeError:                          # Python 3.6
    class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
