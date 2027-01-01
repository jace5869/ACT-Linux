"""End-to-end change cases for test_080_peer's SSH stand-in and ACT helper."""
import hashlib
import json
import os
import select
import socket
import sys
import termios
import time
from unittest import mock


def change(command, sid="s0"):
    return dict(action="peer_change", command=command, why="Apply the fix", step_id=sid)


def check(sid="s0"):
    return dict(action="peer_read", kind="file", path="/var/log/messages", step_id=sid)


def finish():
    return dict(action="finish", message="Checked the result.")


class ChangeCases:
    def interactive(self):
        self.g.update(NONINTERACTIVE=False, AUTO=True, DELEGATE_AUTO=True,
                      _peer_review_terminal=lambda: True,
                      _peer_review_size=lambda: (200, 60),
                      PREAPPROVED=self.g["compile_preapproved"](["touch .*"])[0])
        return self.connect(True)

    def turn(self, actions, answers, count=1, max_steps=12, run_command=None):
        steps = [dict(id="s%d" % i, description="Update peer log %d" % i,
                      verification="Read peer log", expected_mutation=True) for i in range(count)]
        actions = iter([dict(action="plan", steps=steps, requires_host=True, next_action=actions[0])] + actions[1:])
        self.session = self.g["Session"]()
        self.prompt = mock.Mock(side_effect=answers)
        def complete(messages):
            reply = next(actions)
            return reply if isinstance(reply, str) else json.dumps(reply)
        self.g.update(complete=complete, read_tty=self.prompt,
                      run_command=run_command or mock.Mock(side_effect=AssertionError))
        return self.g["run_turn"](self.session, "Update the peer log", max_steps=max_steps)

    def test_change_reason_danger_and_whole_wrapped_command_before_question(self):
        cmd = "rm -f '/tmp/" + "a  b " * 30 + "end'  "
        reason = "  Remove\t the\n " + "x" * 250
        with mock.patch.dict(self.g, read_tty=lambda prompt: "n", _peer_review_terminal=lambda: True,
                             _peer_review_size=lambda: (40, 24)):
            self.assertEqual((cmd, False), self.g["_review_peer_change"]("idm01", cmd, reason))
        lines = self.out.getvalue().splitlines()
        self.assertEqual("Reason: " + ("Remove the " + "x" * 250)[:200], lines[0])
        self.assertIn("DANGER", lines[1])
        self.assertEqual("[idm01] CHANGE  (%d characters)" % len(cmd), lines[2])
        self.assertTrue(all(line.startswith("| ") and len(line) <= 40 for line in lines[3:-1]))
        self.assertEqual(cmd, "".join(line[2:] for line in lines[3:-1]))
        self.assertTrue(lines[-1].startswith("Run it on idm01?"))

    def test_change_review_must_fit_before_asking(self):
        peer = self.interactive()
        ask = self.g["read_tty"] = mock.Mock(return_value="n")
        reason = "a" * 80  # wraps onto a second row
        for cmd, why, size in (("echo " + "x" * 1995, reason, (80, 24)),
                               ("echo " + "ü" * 300, reason, (80, 24)),
                               ("true", reason, (80, 4)), ("reboot", reason, (80, 5)),
                               ("true", "界" * 37, (41, 5))):
            with self.subTest(cmd=cmd[:10], size=size), mock.patch.dict(self.g, _peer_review_size=lambda size=size: size):
                with self.assertRaisesRegex(ValueError, "too long to read here: make the window larger "
                                                        "or do it by hand on idm01"):
                    peer.change(cmd, why, "s0")
        ask.assert_not_called()
        self.assertNotIn("Run it on", self.out.getvalue())
        with mock.patch.dict(self.g, _peer_review_size=lambda: (80, 5)):
            self.assertEqual(("true", None), peer.change("true", reason, "s0"))
        ask.assert_called_once()

    def test_change_uses_the_size_of_the_real_window(self):
        import fcntl
        import struct
        import termios
        size = self.g["_peer_review_size"]
        master, slave = os.openpty()
        try:
            with os.fdopen(slave, "w") as out, mock.patch.dict(os.environ, COLUMNS="500", LINES="500"), \
                    mock.patch.object(sys, "stdout", out):
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 7, 33, 0, 0))
                self.assertEqual((33, 7), tuple(size()))
                fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 0, 0, 0, 0))
                with self.assertRaisesRegex(ValueError, "cannot tell how large"):
                    size()
        finally:
            os.close(master)

    def test_change_prose_about_it_is_an_answer(self):
        self.interactive()
        text = 'The "peer_change" feature could restart it on idm01, but none is needed: httpd runs.'
        step = dict(id="s0", description="Look at the log", verification="Read it", expected_mutation=False)
        replies = iter([json.dumps(dict(action="plan", steps=[step], requires_host=True, next_action=check())), text])
        with mock.patch.dict(self.g, complete=lambda messages: next(replies)):
            self.assertEqual(0, self.g["run_turn"](self.g["Session"](), "Look at the log", max_steps=6))
        self.assertIn("none is needed", self.out.getvalue())

    def test_change_requires_input_and_output_on_the_same_terminal(self):
        g = self.g
        g.update(NONINTERACTIVE=False, read_tty=mock.Mock(side_effect=AssertionError))
        master, slave = os.openpty()
        other_master, other_slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, other_master)
        with os.fdopen(slave) as tty, os.fdopen(other_slave, "w") as other, \
                mock.patch.object(sys, "stdin", tty):
            peer = self.connect(True)  # stdout is captured
            self.assertNotIn("--changes", peer.proc.args[-1])
            self.assertIn("no terminal to ask on", peer.status())
            g["_peer_close"]()
            with mock.patch.object(sys, "stdout", tty):
                peer = self.connect(True)
                self.assertIn("peer_change", g["_peer_prompt"](peer))
            for stdin, stdout in ((tty, self.out), (self.out, tty), (tty, other)):
                with mock.patch.object(sys, "stdin", stdin), mock.patch.object(sys, "stdout", stdout):
                    self.assertNotIn("peer_change", g["_peer_prompt"](peer))
                    self.assertNotIn("peer_change", str(g["action_tool_schema"]()))
                    with self.assertRaisesRegex(ValueError, "ACT-P10: .*no terminal to ask on"):
                        peer.change("true", "apply", "s0")
            g["read_tty"].assert_not_called()

    def test_change_clears_queued_input_after_showing_each_prompt(self):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        flush = termios.tcflush
        prompts = iter(["[idm01] CHANGE  true\nRun it on idm01? [y]es / [n]o / [e]dit ",
                        "  new command > ", "[idm01] CHANGE  false\nRun it on idm01? [y]es / [n]o / [e]dit "])
        answers = iter(["e", "false", "n"])
        def clear(fd, queue):
            self.assertTrue(self.out.getvalue().endswith(next(prompts)))
            self.assertEqual((slave, termios.TCIFLUSH), (fd, queue))
            flush(fd, queue)
            os.write(master, b"yes\n")  # also exercise the drain after tcflush
            self.assertTrue(select.select([fd], [], [], 1)[0])
        def read(prompt, raw=False):
            self.assertTrue(os.get_blocking(slave))
            self.assertFalse(select.select([slave], [], [], 0)[0])
            os.write(master, b"yes\n")
            return next(answers)
        os.write(master, b"yes\n")
        with os.fdopen(slave) as tty, mock.patch.object(sys, "stdin", tty), \
                mock.patch.object(termios, "tcflush", side_effect=clear) as cleared, \
                mock.patch.dict(self.g, read_tty=read, _peer_review_terminal=lambda: True, _peer_review_size=lambda: (200, 60)):
            self.assertEqual(("false", False), self.g["_review_peer_change"]("idm01", "true", "test"))
            self.assertEqual(3, cleared.call_count)
            self.assertEqual(2, self.out.getvalue().count("Reason: test"))

    def test_change_invisible_letters_refused_on_both_hosts(self):
        peer = self.interactive()
        for ch in "\u202e\u200b\u00a0\u0301\u2800\u3164\u115f\u1160":
            cmd = "echo a" + ch
            with self.subTest(ch=repr(ch)), self.assertRaisesRegex(ValueError, "write it in plain letters"):
                self.g["_review_peer_change"]("idm01", cmd, "test")
            reply = peer._exchange(dict(kind="change", command=cmd, why="test", leader="client",
                                        timeout=2, sha256=self.g["_peer_digest"](cmd)))
            self.assertIn("write it in plain letters", reply["why"])
        self.assertFalse(any("command" in row for row in self.audit()))

    def test_change_yes_exact_text_both_audits_and_remote_verification(self):
        peer = self.interactive()
        self.assertIn("peer_change", str(self.g["action_tool_schema"]()))
        self.assertIn("peer_change", str(self.g["action_response_schema"]()))
        self.assertEqual(300, peer.change_timeout)
        cmd = "  printf 'a  b;ü' > %s  " % (self.logs / "messages")
        wrong = [finish(), dict(check(), side="here"), dict(action="run", step_id="s0", command="pwd")]
        self.assertEqual(0, self.turn([change(cmd)] + wrong + [check(), finish()], ["y", "yes"]))
        self.assertEqual(2, self.prompt.call_count)
        shown = "[idm01] CHANGE  " + cmd.replace("ü", "<U+00FC>") + "\nRun it on idm01?"
        self.assertEqual(2, self.out.getvalue().count(shown))
        self.assertIn("Done on idm01\n  " + cmd + " — exit 0", self.out.getvalue())
        self.assertEqual("a  b;ü", (self.logs / "messages").read_text())
        self.assertIn("finish rejected", self.out.getvalue())
        events = self.g["_RESULT_EVENTS"]
        self.assertEqual([("peer_change", False), ("peer_read", True)],
                         [(e["evidence_kind"], e["verification"]) for e in events if e["event"] == "step_evidence"])
        leader = [json.loads(row) for row in (self.base / "leader.audit").read_text().splitlines()]
        for rows in (leader, self.audit()):
            start, end = [r for r in rows if r["event"].startswith("peer_change")]
            self.assertEqual("peer_change_start", start["event"])
            self.assertEqual(0, end["exit_code"])
            for row in (start, end):
                self.assertEqual(cmd, row["command"])
                self.assertEqual("Apply the fix", row["why"])
                self.assertEqual(socket.gethostname(), row["leader"])
                self.assertEqual(hashlib.sha256(cmd.encode()).hexdigest(), row["sha256"])
                self.assertTrue(row["sudo_user"])
        self.assertEqual("jane", self.audit()[-2]["sudo_user"])

    def test_change_edit_then_danger_needs_full_word(self):
        self.interactive()
        original = "touch " + str(self.base / "original")
        target = self.base / "disposable"
        target.touch()
        edited = "rm -f " + str(target)
        self.assertEqual(0, self.turn([change(original), check(), finish()], ["e", edited, "y", "yes"]))
        self.assertEqual(4, self.prompt.call_count)
        self.assertFalse(target.exists())
        self.assertFalse((self.base / "original").exists())
        self.assertIn("DANGER", self.out.getvalue())
        self.assertIn("[idm01] CHANGE  " + edited, self.out.getvalue())
        self.assertEqual([edited], [r["command"] for r in self.audit() if r["event"] == "peer_change"])

    def test_change_second_command_requires_another_yes_even_in_auto(self):
        self.interactive()
        first, second = [self.base / name for name in ("first", "second")]
        actions = [change("touch " + str(first)), check(), change("touch " + str(second), "s1"), dict(check("s1"), lines=5), finish()]
        self.assertEqual(0, self.turn(actions, ["yes", "n"], count=2))     # a no does not end the work
        self.assertEqual(2, self.prompt.call_count)
        self.assertTrue(first.exists())
        self.assertFalse(second.exists())
        self.assertIn("To do on idm01\n  touch " + str(second), self.out.getvalue())
        self.assertIn("The person said no to: touch " + str(second), str(self.session.messages))
        self.assertNotIn(str(second), str(self.audit()))

    def test_change_wrong_hash_replay_extra_fields_no_stdin(self):
        peer = self.interactive()
        cmd = "cat"
        fields = dict(kind="change", command=cmd, why="Check stdin", leader="client",
                      timeout=2, sha256=hashlib.sha256(cmd.encode()).hexdigest())
        def send(number, **delta):
            peer._send(self.g["_json_line"](dict(fields, id=number, **delta)), time.monotonic() + 2)
            return peer._receive(4)
        self.assertIn("sha256", send(4, command="cat ")["why"])
        self.assertFalse(send(5, commands=["true"])["ok"])
        self.assertFalse(send(6, sha256=None)["ok"])
        self.assertEqual("", send(7)["text"])
        self.assertFalse(send(7)["ok"])
        self.assertEqual(1, sum(r["event"] == "peer_change_start" for r in self.audit()))
        with self.assertRaises(self.g["PeerError"]):
            peer.read(fields)

    def test_change_output_cleaned(self):
        self.interactive()
        source = self.base / "data"
        source.write_text("status ready\npassword=hidden-value")
        self.assertEqual(0, self.turn([change("cat " + str(source)), check(), finish()], ["y"]))
        self.assertIn("status ready", str(self.session.messages))
        self.assertNotIn("hidden-value", str(self.session.messages) + self.out.getvalue() + str(self.audit()))

    def test_change_rejected_secret_never_leaves_proposal_or_edit(self):
        self.interactive()
        secret = "usermod -p hidden-value jane"
        for cmd, answers in ((secret, []), ("true", ["e", secret])):
            self.assertEqual(0, self.turn([change(cmd), finish()], answers))
            self.assertIn("do this one by hand on idm01", self.out.getvalue())
            self.assertNotIn("hidden-value", str(self.session.messages) + self.out.getvalue()
                             + (self.base / "leader.audit").read_text() + str(self.audit()))
        self.assertEqual(["ping"] * 3, [r["kind"] for r in self.audit()])

    def test_change_early_refusals_and_peer_only_credentials_are_withheld(self):
        peer = self.interactive()
        secret = "echo token=,hidden-value"
        self.assertFalse(self.g["_SECRET_CONTENT_CI_RE"].search(secret))
        self.assertTrue(self.g["_PEER_CREDENTIAL_RE"].search(secret))
        for available, action in ((True, dict(change(secret), extra=True)),
                                  (True, change(secret, "wrong")), (False, change(secret)),
                                  (True, change(secret)), (True, dict(change("true"), why=secret))):
            peer.changes = available
            # First a plan.next_action, then a standalone proposal.
            self.assertEqual(4, self.turn([action, action], [], max_steps=2))
            self.prompt.assert_not_called()
            self.assertNotIn("hidden-value", str(self.session.messages) + self.out.getvalue()
                             + (self.base / "leader.audit").read_text() + str(self.audit()))

    def test_change_malformed_json_withheld(self):
        self.interactive()
        plain = '{"action":"peer_change","command":"echo token=,hidden-value'
        inside = '{"action":"plan","next_action":"{' + '\\"action\\":\\"peer_change\\",\\"command\\":\\"echo token=,hidden-value'
        for broken in (plain, inside):
            with self.subTest(broken=broken):
                self.assertEqual(4, self.turn([check(), broken], [], max_steps=2))
                self.assertNotIn("hidden-value", str(self.session.messages))
                self.assertIn(dict(role="assistant", content="Peer change proposal withheld."), self.session.messages)

    def tool_reply(self, *actions):
        calls = []
        for i, action in enumerate(actions):
            args = dict(action)
            name = args.pop("action")
            calls.append(dict(id=str(i), type="function", function=dict(name=name, arguments=json.dumps(args))))
        body = {"choices": [{"message": {"tool_calls": calls}}]}
        g = self.g
        return g["ModelReply"](g["_extract_tool_action"](body), origin=(g["PROVIDER"], g["MODEL"]),
                               **g["_tool_call_meta"](body))

    def test_change_invalid_nested_tool_proposal_withheld(self):
        self.interactive()
        reply = self.tool_reply(dict(action="plan", next_action=json.dumps(change("echo token=,hidden-value"))))
        self.assertEqual(4, self.turn([check(), reply], [], max_steps=2))
        self.assertNotIn("hidden-value", str(self.session.messages))
        self.assertIn(dict(role="assistant", content="Peer change proposal withheld."), self.session.messages)

    def test_change_multiple_tool_calls_keep_only_processed_call_and_result(self):
        self.interactive()
        for first, extra, kept in ((check(), change("echo token=,hidden-value"), 1),
                                   (change("true"), check(), 1), (check(), check(), 2)):
            reply = self.tool_reply(first, extra)
            self.assertEqual(4, self.turn([check(), reply], ["yes"], max_steps=2))
            self.assertNotIn("hidden-value", str(self.session.messages))
            wire, pairs = self.g["render_messages"](self.session.messages, tool_turns=True)
            self.assertEqual(1, pairs)
            calls = next(m["tool_calls"] for m in wire if "tool_calls" in m)
            self.assertEqual(reply.tool_calls[:kept], calls)
            self.assertEqual([c["id"] for c in calls], [m["tool_call_id"] for m in wire if m["role"] == "tool"])

    def test_change_failed_and_timeout_go_on_with_a_look(self):
        peer = self.interactive()
        self.assertTrue(self.g["_peer_command"]("timeout 1"))
        self.assertFalse(self.g["_peer_command"]("timeout 0"))
        self.assertEqual(1, peer.change_timeout)
        for cmd, heading in (("false", "Failed on idm01\n  false — exit 1"), ("sleep 20", "State unknown on idm01\n  sleep 20")):
            self.assertEqual(0, self.turn([change(cmd), check(), finish()], ["y"]))
            self.assertIn("read the state on idm01 first", str(self.session.messages))
            self.assertIn(heading, self.out.getvalue())
            self.assertEqual(1, self.prompt.call_count)

    def test_change_three_times_no_ends_it(self):
        self.interactive()
        actions = [change("touch " + str(self.base / name)) for name in "abcd"]
        self.assertEqual(0, self.turn(actions, ["n", "", "no"]))
        self.assertEqual(3, self.prompt.call_count)
        self.assertEqual([], [r for r in self.audit() if r["event"].startswith("peer_change")])

    def test_change_validation_refusals_do_not_count_as_declines(self):
        self.interactive()
        actions = [change(cmd) for cmd in ("vi file", "passwd jane", "echo one", "echo two", "echo three")]
        self.assertEqual(0, self.turn(actions, ["n", "n", "no"]))
        self.assertEqual(3, self.prompt.call_count)
        self.assertIn("echo three — declined", self.out.getvalue())

    def test_change_timeout_is_audited(self):
        self.interactive()
        self.assertTrue(self.g["_peer_command"]("timeout 1"))
        for cmd in ("false", "sleep 20"):
            self.turn([change(cmd), check(), finish()], ["y"])
        self.assertEqual([1, None], [r["exit_code"] for r in self.audit() if r["event"] == "peer_change"])

    def test_change_lost_after_audit_is_not_retried(self):
        peer = self.interactive()
        def lose_link(timeout):
            deadline = time.monotonic() + 3
            while self.audit()[-1]["event"] != "peer_change_start":
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.02)
            children = "/proc/%d/task/%d/children" % (peer.proc.pid, peer.proc.pid)
            while True:
                with open(children) as f:
                    if f.read().strip():
                        break
                self.assertLess(time.monotonic(), deadline)
                time.sleep(.02)
            peer.proc.terminate()
            return receive(timeout)
        receive = peer._receive
        peer._receive = lose_link
        self.assertEqual(0, self.turn([change("sleep 10"), finish()], ["yes"]))
        self.assertIsNone(self.g["_PEER"])
        self.assertIn("state unknown", self.out.getvalue())
        self.assertEqual(1, self.prompt.call_count)
        self.assertEqual(1, sum(e["event"] == "peer_change" for e in self.g["_RESULT_EVENTS"]))

    def test_change_link_lost_during_verification_allows_finish_without_proof(self):
        peer = self.interactive()
        peer.read = mock.Mock(side_effect=self.g["PeerError"](8))
        self.assertEqual(0, self.turn([change("true"), check(), finish()], ["yes"]))
        note = "Done, not checked: true (connection lost)"
        self.assertEqual(1, self.out.getvalue().count(note))
        events = self.g["_RESULT_EVENTS"]
        self.assertIn(note, next(e["message"] for e in events if e["event"] == "finish"))
        self.assertFalse(any(e.get("verification") for e in events if e["event"] == "step_evidence"))

    def test_change_incomplete_finish_marks_model_claim_unproven(self):
        self.interactive()
        self.assertEqual(0, self.turn([change("true"), finish()], ["no"]))
        message = next(e["message"] for e in self.g["_RESULT_EVENTS"] if e["event"] == "finish")
        for text in (message, self.out.getvalue()):
            self.assertIn("Not proven: the plan was not completed.\nChecked the result.", text)
            self.assertIn("To do on idm01\n  true — declined", text)

    def test_change_stop_before_read_with_live_connection(self):
        self.interactive()
        self.assertEqual(4, self.turn([change("true")], ["yes"], max_steps=1))
        self.assertIn("Done, not checked: true\n", self.out.getvalue())
        self.assertNotIn("(connection lost)", self.out.getvalue())

    def test_change_report_on_stop_and_local_verification_still_required(self):
        self.interactive()
        local = dict(action="run", step_id="s0", command="touch /tmp/local", risk="mutating")
        for answer, heading in (("n", "To do"), ("yes", "Failed")):
            run = mock.Mock(return_value=self.g["CommandResult"](0))
            start = self.out.tell()
            self.assertEqual(4, self.turn([change("false"), local, finish()], [answer],
                                          max_steps=3, run_command=run))
            run.assert_called_once()
            output = self.out.getvalue()[start:]
            self.assertIn("finish rejected", output)
            self.assertEqual(1, output.count(heading + " on idm01\n  false"))

    def test_change_interrupted_exchange_reports_the_approved_edit(self):
        peer = self.interactive()
        peer._exchange = mock.Mock(side_effect=KeyboardInterrupt)
        with self.assertRaises(KeyboardInterrupt):
            self.turn([change("true")], ["e", "echo edited", "yes"])
        self.assertIn("State unknown on idm01\n  echo edited — interrupted", self.out.getvalue())

    def test_change_read_only_sudo_fallback(self):
        self.mode.write_text("readonly")
        with mock.patch("getpass.getpass", return_value="example") as ask:
            peer = self.interactive()
        self.assertEqual(2, ask.call_count)
        self.assertIn("ACT-P10", peer.status())
        self.assertNotIn("peer_change", str(self.g["action_tool_schema"]()))
        self.assertTrue(peer.read(dict(kind="ping"))["ok"])
        self.assertIn("ACT-P10", peer._exchange(dict(kind="change"))["why"])
        calls = [json.loads(line)[0][-1] for line in (self.base / "calls").read_text().splitlines()]
        self.assertTrue(calls[0].endswith("--peer-serve --changes"))
        self.assertTrue(calls[1].endswith("--peer-serve"))

    def test_change_sudo_refusal_with_tty_in_user_and_host_names(self):
        self.mode.write_text("tty-name")
        peer = self.interactive()
        self.assertIn("ACT-P10", peer.status())
        self.assertFalse(peer.changes)
        self.assertTrue(peer.read(dict(kind="ping"))["ok"])

    def test_change_fallback_has_shared_password_limit(self):
        self.mode.write_text("fallback-limit")
        with mock.patch("getpass.getpass", return_value="example") as ask, self.assertRaises(self.g["PeerError"]):
            self.interactive()
        self.assertEqual(2, ask.call_count)

    def test_change_password_optional_when_read_only_is_passwordless(self):
        for mode, answer in (("nopass-read", EOFError()), ("nopass-read", ""),
                             ("nopass-read", "example"), ("nopass-read-retry", "wrong"),
                             ("nopass-read-allowed", "example")):
            self.mode.write_text(mode)
            with self.subTest(mode=mode, answer=answer), mock.patch("getpass.getpass", side_effect=[answer]) as ask:
                peer = self.interactive()
                ask.assert_called_once()
                self.assertIn("for changes; Enter = read only", ask.call_args[0][0])
                self.assertEqual(mode == "nopass-read-allowed", peer.changes)
                self.assertEqual(not peer.changes, "ACT-P10" in peer.status())
                self.assertTrue(peer.read(dict(kind="ping"))["ok"])
                self.g["_peer_close"]()

    def test_change_noninteractive_never(self):
        peer = self.connect()
        self.assertFalse(peer.changes)
        self.assertNotIn("--changes", peer.proc.args[-1])
        self.assertNotIn("peer_change", str(self.g["action_response_schema"]()))
        self.assertNotIn("peer_change", self.g["_peer_prompt"](peer))
        self.assertEqual(4, self.turn([change("true")] * 12, []))
        self.prompt.assert_not_called()
        self.assertEqual(["ping"] * 3, [r["kind"] for r in self.audit()])
