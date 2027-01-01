#!/usr/bin/env python3
"""Minimal Python 3.6+ fake OpenAI chat-completions server for ACT pair-mode tests.

Runs inside the client container on 127.0.0.1:0 (no fixed ports), serves a scripted
sequence of actions (plan -> peer_read calls -> finish), and records every incoming
request (including offered tools and returned tool/observation messages).
"""
import argparse
import http.server
import json
import os
import socketserver
import sys
import threading
import time


class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def _tool_names(body):
    out = []
    for item in body.get("tools") or []:
        if not isinstance(item, dict):
            continue
        fn = item.get("function")
        if isinstance(fn, dict) and fn.get("name"):
            out.append(fn["name"])
        elif item.get("name"):
            out.append(item["name"])
    return out


def _make_completion(action, use_tools, call_id):
    name = action["action"]
    if use_tools:
        args = dict((k, v) for k, v in action.items() if k != "action")
        message = {
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "id": call_id,
                "type": "function",
                "function": {
                    "name": name,
                    "arguments": json.dumps(args),
                },
            }],
        }
        finish_reason = "tool_calls"
    else:
        message = {
            "role": "assistant",
            "content": json.dumps(action),
        }
        finish_reason = "stop"
    return {
        "id": "fake-" + call_id,
        "object": "chat.completion",
        "created": int(time.time()),
        "model": "fake-model",
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": finish_reason,
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }


def _extract_last_obs(messages):
    """Best-effort extraction of the latest tool/observation message text."""
    for msg in reversed(messages or []):
        role = msg.get("role")
        if role in ("tool", "user"):
            content = msg.get("content")
            return content if isinstance(content, str) else json.dumps(content)
    return ""


def _wait_for_file(path, timeout):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return True
        time.sleep(0.1)
    return False


class State(object):
    def __init__(self, script, record_path):
        self.steps = list(script.get("steps") or [])
        self.record_path = record_path
        self.lock = threading.Lock()
        self.index = 0
        self.records = []
        self.last_action_sent = None

    def flush(self):
        tmp = self.record_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.records, fh, indent=2)
        os.replace(tmp, self.record_path)


def make_handler(state):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):
            sys.stderr.write("fake_model: " + (fmt % args) + "\n")
            sys.stderr.flush()

        def _send_json(self, obj, status=200):
            data = json.dumps(obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path.endswith("/models"):
                self._send_json({"object": "list", "data": [{"id": "fake-model", "object": "model"}]})
                return
            self._send_json({"ok": True})

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8"))
            except ValueError:
                body = {}
            messages = body.get("messages") or []
            tools = _tool_names(body)
            use_tools = bool(tools)

            with state.lock:
                prev = state.last_action_sent
                rec = {
                    "turn": state.index,
                    "path": self.path,
                    "tools": tools,
                    "prev_tag": prev.get("tag") if prev else None,
                    "prev_action": prev.get("action") if prev else None,
                    "last_obs": _extract_last_obs(messages),
                }
                state.records.append(rec)
                if state.index < len(state.steps):
                    step = state.steps[state.index]
                    state.index += 1
                else:
                    step = {
                        "tag": "auto-finish",
                        "action": {"action": "finish", "message": "Done."},
                    }
                state.last_action_sent = step
                state.flush()
                turn_no = state.index

            # Optional synchronization hooks for kill-in-the-middle test.
            touch_before = step.get("touch_before")
            if touch_before:
                with open(touch_before, "w", encoding="utf-8") as fh:
                    fh.write("ready\n")
            wait_for = step.get("wait_for")
            if wait_for:
                _wait_for_file(wait_for, float(step.get("wait_timeout", 30)))

            payload = _make_completion(step["action"], use_tools, "call_%d" % turn_no)
            self._send_json(payload, 200)

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--script", required=True, help="JSON script of scripted model turns")
    ap.add_argument("--record", required=True, help="Output JSON file recording turns and observations")
    ap.add_argument("--ready", required=True, help="Write bound URL here once listening")
    args = ap.parse_args()

    with open(args.script, "r", encoding="utf-8") as fh:
        script = json.load(fh)

    state = State(script, args.record)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    port = server.server_address[1]
    url = "http://127.0.0.1:%d/v1/chat/completions" % port

    tmp_ready = args.ready + ".tmp"
    with open(tmp_ready, "w", encoding="utf-8") as fh:
        fh.write(url + "\n")
    os.replace(tmp_ready, args.ready)

    try:
        server.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
