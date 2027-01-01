#!/usr/bin/env python3
"""Minimal Python 3.6+ PTY driver for interactive SSH and sudo password prompts.

Reads its JSON configuration (including passwords) from stdin so secrets never
appear in argv, environment variables, or files on disk.
"""
import errno
import fcntl
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time

SUDO_PROMPT_RE = re.compile(r"sudo\s+password\s+for\s+[^:\r\n]+:\s*$", re.IGNORECASE)
SSH_PROMPT_RE = re.compile(r"(?:password|passphrase)[^:\r\n]*:\s*$", re.IGNORECASE)
HOSTKEY_RE = re.compile(r"Are you sure you want to continue connecting", re.IGNORECASE)
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def _set_winsize(fd, rows=40, cols=160):
    winsize = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, winsize)


def _write_all(fd, data):
    view = memoryview(data)
    while view:
        try:
            written = os.write(fd, view)
            view = view[written:]
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EINTR):
                time.sleep(0.01)
                continue
            return False
    return True


def _strip_ansi(text):
    return ANSI_RE.sub("", text)


def _redact(text, secrets):
    out = text
    for sec in secrets:
        if sec:
            out = out.replace(sec, "[REDACTED]")
    return out


def main():
    raw_cfg = sys.stdin.read()
    cfg = json.loads(raw_cfg)
    del raw_cfg

    cmd = cfg["cmd"]
    ssh_password = cfg.get("ssh_password") or ""
    sudo_passwords = list(cfg.get("sudo_passwords") or [])
    reviews = list(cfg.get("reviews") or [])
    watch = cfg.get("watch")
    if watch:
        client, server = watch
        commands = [":watch curl -fsS http://%s:18090/client" % server, ":watch",
                    ":compare stig", ":compare save /tmp/watch.csv", ":exit"]
    timeout = float(cfg.get("timeout", 90))
    log_path = cfg.get("log_path")
    summary_path = cfg.get("summary_path")
    max_sudo_replies = int(cfg.get("max_sudo_replies", max(len(sudo_passwords), 3)))

    all_secrets = [s for s in ([ssh_password] + sudo_passwords) if s]

    master_fd, slave_fd = pty.openpty()
    _set_winsize(slave_fd, 40, 160)

    proc = subprocess.Popen(
        cmd,
        stdin=slave_fd,
        stdout=slave_fd,
        stderr=slave_fd,
        close_fds=True,
        preexec_fn=os.setsid,
    )
    os.close(slave_fd)

    output = bytearray()
    tail = ""
    ssh_prompts = 0
    sudo_prompts = 0
    hostkey_prompts = 0
    sudo_index = 0
    timed_out = False
    started = time.monotonic()

    try:
        while True:
            remaining = timeout - (time.monotonic() - started)
            if remaining <= 0:
                timed_out = True
                try:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                except OSError:
                    pass
                break

            try:
                rlist, _w, _x = select.select([master_fd], [], [], min(0.2, remaining))
            except (select.error, OSError):
                break

            if rlist:
                try:
                    chunk = os.read(master_fd, 8192)
                except OSError as exc:
                    if exc.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                output.extend(chunk)
                decoded = _strip_ansi(chunk.decode("utf-8", errors="replace"))
                tail = (tail + decoded)[-512:]

                if watch:
                    if tail.rstrip().endswith("agent>") and commands:
                        _write_all(master_fd, (commands.pop(0) + "\n").encode())
                    elif tail.rstrip().endswith("Do it now, then press Enter."):
                        subprocess.check_call(["podman", "exec", client, "curl", "-s", "-o", "/dev/null",
                                               "http://%s:18090/manual" % server], timeout=10)
                        _write_all(master_fd, b"\n")
                    elif tail.rstrip().endswith("topic / n"):
                        _write_all(master_fd, b"n\n")
                    elif tail.rstrip().endswith("[q]uit >"):
                        _write_all(master_fd, b"y\n")
                    if tail.rstrip().endswith(("agent>", "Do it now, then press Enter.", "topic / n", "[q]uit >")):
                        tail = ""
                        continue

                # Check host-key confirmation first.
                if HOSTKEY_RE.search(tail) and "?" in tail:
                    hostkey_prompts += 1
                    time.sleep(0.05)
                    _write_all(master_fd, b"yes\n")
                    tail = ""
                    continue

                # Check ACT's sudo prompt BEFORE the generic ssh password prompt,
                # because "sudo password for U on H:" also contains "password:".
                if SUDO_PROMPT_RE.search(tail):
                    sudo_prompts += 1
                    time.sleep(0.05)
                    if sudo_index < len(sudo_passwords):
                        pw = sudo_passwords[sudo_index]
                        sudo_index += 1
                    else:
                        pw = ""
                    if sudo_prompts <= max_sudo_replies:
                        _write_all(master_fd, (pw + "\n").encode("utf-8"))
                    else:
                        _write_all(master_fd, b"\n")
                    tail = ""
                    continue

                if SSH_PROMPT_RE.search(tail) and ssh_prompts < cfg.get("max_ssh_prompts", 1):
                    ssh_prompts += 1
                    time.sleep(0.05)
                    _write_all(master_fd, (ssh_password + "\n").encode("utf-8"))
                    tail = ""
                    continue
                if reviews and tail.rstrip().endswith(("[e]dit", "new command >")):
                    time.sleep(0.05)  # ACT flushes typeahead just after displaying each question.
                    _write_all(master_fd, (reviews.pop(0) + "\n").encode("utf-8"))
                    tail = ""
                    continue

            if proc.poll() is not None:
                # Drain any remaining bytes.
                while True:
                    try:
                        r2, _w, _x = select.select([master_fd], [], [], 0.1)
                    except (select.error, OSError):
                        break
                    if not r2:
                        break
                    try:
                        chunk = os.read(master_fd, 8192)
                    except OSError:
                        break
                    if not chunk:
                        break
                    output.extend(chunk)
                break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass

    exit_code = proc.wait() if not timed_out else -9
    text = output.decode("utf-8", errors="replace")
    elapsed = round(time.monotonic() - started, 3)

    # Check raw output for leaked secrets BEFORE writing any log file.
    leaked = any(sec in text for sec in all_secrets)

    if log_path:
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(_redact(text, all_secrets) if leaked else text)

    summary = {
        "exit_code": exit_code,
        "timed_out": timed_out,
        "elapsed": elapsed,
        "ssh_prompts": ssh_prompts,
        "sudo_prompts": sudo_prompts,
        "unused_reviews": len(reviews),
        "hostkey_prompts": hostkey_prompts,
        "secret_in_transcript": leaked,
    }
    if summary_path:
        with open(summary_path, "w", encoding="utf-8") as fh:
            json.dump(summary, fh, indent=2)
    else:
        print(json.dumps(summary))

    return 0


if __name__ == "__main__":
    sys.exit(main())
