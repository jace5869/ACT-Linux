"""Small failing HTTP service in the SSH server container. Only the server knows why."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import time

log = Path("/var/log/watch-test.log")


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with log.open("a") as out:
            out.write(stamp + " denied role-" + self.path.strip("/") + " password=hidden-watch-secret\n")
        if self.path == "/client":
            log.rename(str(log) + ".1")
            log.write_text("rotation-reopened\n")
        self.send_error(403)


if __name__ == "__main__":
    log.write_text("watch-before-mark\n")
    server = HTTPServer(("0.0.0.0", 18090), Handler)
    Path("/tmp/watch-ready").touch()
    server.serve_forever()
