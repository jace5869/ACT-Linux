"""Protocol 2 and leader integration. Real ACT helpers, no SSH server or root needed."""
import json
import os
import signal
import stat
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

import test_080_peer as old
from peer.change_cases import check, finish


class WatchTests(unittest.TestCase):
    setUp = old.PairTests.setUp
    connect = old.PairTests.connect
    interactive = old.PairTests.interactive
    turn = old.PairTests.turn
    audit = old.PairTests.audit
    enable_here = old.PairTests.enable_here

    def test_names_and_reconnect(self):
        g = self.g
        command = g["_peer_command"]
        for invalid in ("save Here web", "save x user:pw@web", "save ../x web", "save here web",
                        "save a web --key", "save " + "x" * 33 + " host"):
            self.assertFalse(command(invalid))
        self.assertTrue(command("save web jane@idm01.example.com"))
        path = self.base / "peers"
        self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
        self.assertTrue(command("list"))
        self.assertTrue(command("web"))
        first = g["_PEER"]
        self.assertEqual(("web", "idm01.example.com"), (first.label, first.host))
        self.assertIn("takes precedence", self.out.getvalue())
        self.assertTrue(command("web"))
        self.assertNotEqual(first.peer_id, g["_PEER"].peer_id)
        self.assertTrue(command("forget web"))
        self.assertEqual({}, json.loads(path.read_text()))
        self.assertNotIn("pw", path.read_text())
        self.assertEqual(first.peer_id, next(e["peer_id"] for e in g["_RESULT_EVENTS"]
                                            if e["event"] == "peer_disconnected"))

    def test_a_new_file_with_the_inode_of_a_deleted_log(self):
        """ext4 hands it out at once. A hard link and a rewrite in place give the same picture on every file system."""
        peer = self.connect()
        old = self.logs / "old.log"
        old.write_text("old content of a log that is going to be deleted\n")
        mark = peer.read(dict(kind="mark"))["data"]
        keep = self.logs / "fresh.log"
        os.rename(str(old), str(keep))                       # same inode, another name ...
        with keep.open("r+") as out:                          # ... and another content, longer than before
            out.write("FIRST LINE of a different application, error at the start\n" * 3)
        rows = peer.read(dict(kind="collect", token=mark))["data"]
        details = []
        text = self.g["_watch_merge"]([dict(notes="")], rows, "idm01", 2, details)
        self.assertEqual(3, text.count("FIRST LINE"))
        self.assertIn("disappeared", str(details))

    def test_same_header_same_size_and_smaller_replacements(self):
        peer = self.connect()
        header = "time,host,level,message,and,a,very,long,header," + "column," * 30 + "\n"
        for name in ("same", "small", "grown"):
            (self.logs / (name + ".csv")).write_text(header + "old event 1\nold event 2\n")
        (self.logs / "old.gz").write_bytes(b"\x1f\x8b old archive")
        mark = peer.read(dict(kind="mark"))["data"]
        time.sleep(.02)
        def replace(old, new, content):                      # the new file gets the inode of the deleted one
            os.rename(str(self.logs / old), str(self.logs / new))
            with (self.logs / new).open("r+b") as out:
                out.truncate(0)
                out.write(content.encode())
        replace("same.csv", "same2.csv", header + "new event A\nnew event B\n")
        replace("small.csv", "small2.csv", "tiny event\n")
        replace("old.gz", "plain.log", "plain event\n")
        with (self.logs / "grown.csv").open("a") as out:
            out.write("grown event\n")
        rows = peer.read(dict(kind="collect", token=mark))["data"]
        text = self.g["_watch_merge"]([dict(notes="")], rows, "idm01", 2, [])
        for word in ("new event A", "new event B", "tiny event", "plain event", "grown event"):
            self.assertIn(word, text)
        self.assertNotIn("old event", text)

    def test_rotation_truncation_and_cleaning(self):
        peer = self.connect()
        for name in ("lost", "growing", "shrinking", "private.key", "gzip"):
            (self.logs / name).write_text("before-mark-long-line\n")
        (self.logs / "alias").symlink_to(self.base / "mode")
        (self.logs / "journal").mkdir()
        mark = peer.read(dict(kind="mark"))["data"]
        (self.logs / "shrinking").write_text("short\n")
        (self.logs / "gzip").rename(self.logs / "gzip.1.gz")
        (self.logs / "lost").unlink()
        log = self.logs / "growing"
        with log.open("a") as out:
            out.write("2026-01-02T03:04:05.001+0100 denied password=never,show\n  detail\n")
        log.rename(self.logs / "growing.1")
        log.write_text("after rotation\n-----BEGIN PRIVATE KEY-----\nnever\n-----END PRIVATE KEY-----\n")
        for path in (self.logs / "private.key", self.logs / "journal" / "new", self.mode):
            with path.open("a") as out:
                out.write("never\n")
        rows = peer.read(dict(kind="collect", token=mark))["data"]
        details = []
        text = self.g["_watch_merge"]([dict(notes="")], rows, "idm01", 2, details)
        self.assertIn("truncated", str(details))
        self.assertIn("disappeared", str(details))
        local = time.strftime("%H:%M:%S", time.localtime(self.g["_peer_stamp"]("2026-01-02T02:04:03Z")))
        for word in (":watch details", "short", "after rotation", "growing.1", "ERROR",
                     local + " [idm01] growing.1", "[idm01]     detail"):
            self.assertIn(word, text)
        for word in ("never", "before-mark", "password=", mark):
            self.assertNotIn(word, text + str(self.audit()))
        self.assertFalse(peer.read(dict(kind="collect", token=mark))["ok"])

    def test_missing_stale_and_replaced_marks(self):
        g = self.g
        state = {}
        root = str(self.base)
        def request(kind, **fields):
            return g["_paged_request"](dict(kind=kind, **fields), root, state)
        for bad in (dict(units=["-x"]), dict(units=["../../root"]), dict(path="/etc/shadow")):
            with self.assertRaises(ValueError):
                request("mark", **bad)
        with mock.patch.dict(g, _peer_run=mock.Mock(side_effect=FileNotFoundError)):
            first = request("mark")[0]["token"]
            second = request("mark")[0]["token"]
            with self.assertRaisesRegex(ValueError, "unknown"):
                request("collect", token=first)
            state["expires"] = time.monotonic() - 1
            with self.assertRaisesRegex(ValueError, "expired"):
                request("collect", token=second)
            self.assertFalse(state)

    def test_thousands_noise_priority_and_budgets(self):
        g = self.g
        for n in range(2200):
            (self.logs / ("file%d" % n)).touch()
        with mock.patch.dict(g, _peer_run=mock.Mock(side_effect=FileNotFoundError)):
            mark = g["_watch_mark"](str(self.base), [])
            self.assertGreater(len(mark["files"]), 2200)
            (self.logs / "cron").write_text("2026-01-01 12:00:00 ok\n" * 20000 +
                                            "2026-01-01 12:00:01 failure at end\n")
            for n in range(200):
                (self.logs / ("file%d" % n)).write_text("x" * 1024)
            rows = g["_watch_collect"](str(self.base), mark)
        self.assertIn("more from /var/log/cron", rows[0]["notes"])
        self.assertIn("failure at end", str(rows))
        self.assertLessEqual(len(json.dumps(rows).encode()), g["_PEER_TEXT"])

    def test_journal_cursor_and_audit_position(self):
        g = self.g
        (self.base / "etc/audit").mkdir()
        (self.base / "etc/audit/auditd.conf").write_text("log_file = /external/audit.log\n")
        (self.base / "external").mkdir()
        path = self.base / "external/audit.log"
        path.write_text("earlier\n")
        entries = [dict(__REALTIME_TIMESTAMP="1700000000123456", MESSAGE=m, _SYSTEMD_UNIT="sssd.service")
                   for m in ("failed login", "<password>", "never", "</password>")]
        run = mock.Mock(side_effect=[(0, '{"__CURSOR":"s=abcdef"}', False),
                                     (0, "\n".join(map(json.dumps, entries)), False)])
        with mock.patch.dict(g, _peer_run=run):
            mark = g["_watch_mark"](str(self.base), [])
            with path.open("a") as out:
                out.write("type=AVC msg=audit(1700000001.123:45): denied\n")
            rows = g["_watch_collect"](str(self.base), mark)
        self.assertIn("--after-cursor=s=abcdef", run.call_args_list[1][0][0])
        self.assertNotIn("never", str(rows))
        self.assertNotIn("earlier", str(rows))
        self.assertIn("failed login", str(rows))
        self.assertIn("1700000001.123", [str(row["time"]) for row in rows[1:]])

    def test_action_schemas(self):
        peer = self.connect()
        g = self.g
        for action in ("peer_compare", "peer_watch"):
            self.assertIn(action, str(g["action_response_schema"]()))
            self.assertNotIn(action, str(g["action_tool_schema"](False)))
        for bad in (dict(action="peer_watch", command="true", where="remote"),
                    dict(action="peer_watch", units="sshd"), dict(action="peer_watch", where="peer"),
                    dict(action="peer_watch", command="true", background=True),
                    dict(action="peer_compare", topics=["keys"]),
                    dict(action="peer_compare", save="/tmp/file.txt")):
            self.assertTrue(g["normalize_step"](bad)["schema_error"])
        for kind in ("mark", "collect", "facts"):
            self.assertTrue(g["normalize_step"](dict(action="peer_read", kind=kind))["schema_error"])
        self.assertFalse(peer.read(dict(kind="facts", topics=["all"]))["ok"])
        self.assertFalse(peer.read(dict(kind="collect", token="bad"))["ok"])

    def test_peer_watch_exact_approval_then_separate_verification(self):
        self.interactive()
        self.enable_here()
        cmd = "printf 'failed bind' >> " + str(self.logs / "messages")
        action = dict(action="peer_watch", command=cmd, where="peer", step_id="s0")
        with mock.patch.object(time, "sleep", return_value=None):
            self.assertEqual(0, self.turn([action, check(), finish()], ["yes"]))
        self.prompt.assert_called_once()
        events = [e for e in self.audit() if e.get("kind") != "ping"]
        self.assertEqual(["mark", "change", "change", "collect", "file"], [e["kind"] for e in events])
        self.assertIn("UNTRUSTED watch timeline", str(self.session.messages))
        self.assertEqual("test data\nfailed bind", (self.logs / "messages").read_text())
        self.assertEqual([("peer_change", False), ("peer_read", True)],
                         [(e["evidence_kind"], e["verification"]) for e in self.g["_RESULT_EVENTS"]
                          if e["event"] == "step_evidence"])

    def test_declined_peer_watch_does_not_mark(self):
        self.interactive()
        action = dict(action="peer_watch", command="touch /tmp/not-run", where="peer")
        self.turn([action, finish()], ["n"])
        self.assertFalse(any(row["kind"] != "ping" for row in self.audit()))

    def test_failed_client_and_server_cause(self):
        peer = self.connect()
        root = self.enable_here()
        g = self.g
        peer.offset = 5
        def fail(*args, **kwargs):
            self.assertEqual("mark", self.audit()[-1]["kind"])
            (root / "var/log/client").write_text("2026-01-02T12:00:01Z client failure\n")
            (self.logs / "server").write_text("2026-01-02T12:00:05Z denied access password=hidden\n")
            return g["CommandResult"](1, stderr="request failed")
        steps = iter([old.plan(dict(action="peer_watch", command="false")), finish()])
        session = g["Session"]()
        g.update(run_command=mock.Mock(side_effect=fail), complete=lambda _: json.dumps(next(steps)))
        with mock.patch.object(time, "sleep", return_value=None):
            g["run_turn"](session, "Inspect logs", max_steps=2)
        g["run_command"].assert_called_once()
        report = next(m["content"] for m in session.messages if "UNTRUSTED watch timeline" in m["content"])
        self.assertLess(report.index("denied access"), report.index("client failure"))
        self.assertNotIn("hidden", report)

    def test_manual_watch_rotated(self):
        peer = self.interactive()
        self.enable_here()
        def manual(prompt, eof):
            self.assertIn("Do it now", prompt)
            log = self.logs / "messages"
            with log.open("a") as out:
                out.write("manual event\n")
            log.rename(self.logs / "messages.1")
            log.write_text("reopened\n")
            return ""
        self.g.update(read_tty=manual)
        with mock.patch.object(time, "sleep", return_value=None):
            result = self.g["_Watch"](peer, []).manual()
        self.assertIn("manual event", result)
        self.assertIn("reopened", result)
        self.assertNotIn("test data", result)

    def test_no_audit_no_dispatch(self):
        peer = self.interactive()
        self.enable_here()
        with mock.patch.dict(self.g, AUDIT_PATH=None, _peer_review_input=lambda p: "yes"):
            with self.assertRaisesRegex(ValueError, "ACT-P07"):
                peer.change("true", "test", "s0", self.g["_Watch"](peer, []))
        self.assertFalse(any(row["kind"] == "change" for row in self.audit()))

    def test_facts_pages_clean_whole_and_ordered(self):
        g = self.g
        packages = "".join("pkg-%d noarch 0:%s-1\n" % (i, "v" * 300) for i in range(2500))
        def run(argv):
            if argv[:2] == ["rpm", "-qa"]:
                return 1, packages + "other noarch password=hidden\n", False
            raise FileNotFoundError
        g["_peer_run"] = run
        fields = dict(kind="facts", topics=["packages", "audit"])
        wire = g["_peer_request"](g["_json_line"](dict(fields, id=1)), str(self.base), {})
        self.assertNotIn(b"hidden", wire)
        pages = [json.loads(line) for line in wire.splitlines()]
        self.assertGreater(len(pages), 2)
        self.assertTrue(all(len(line) < g["_PEER_OUT"] for line in wire.splitlines()))
        conn = object.__new__(g["PeerConnection"])
        conn.serial = 1
        conn._receive = mock.Mock(side_effect=pages)
        reply = conn._pages(fields, 65)["data"]
        self.assertEqual("incomplete", reply["packages"]["status"])
        self.assertEqual(2501, len(reply["packages"]["items"]))
        self.assertEqual("0:" + "v" * 300 + "-1", reply["packages"]["items"]["pkg-2499.noarch"])
        self.assertEqual("incomplete", reply["audit"]["status"])
        self.assertEqual(["runtime["], reply["audit"]["missing_prefixes"])
        for bad in (dict(page=True), dict(page=1), dict(id=2), dict(more=1), dict(records=[]),
                    dict(more=False), dict(extra=1)):
            conn._receive = mock.Mock(return_value=dict(pages[0], **bad))
            with self.assertRaises(g["PeerError"]):
                conn._pages(fields, 65)

    def test_package_file_lookup_is_scoped_and_audited(self):
        g = self.g
        inventory = {}
        (self.base / "etc/aide.conf").touch()
        (self.base / "etc/other").touch()
        def run(argv):
            if argv[:2] == ["rpm", "-qa"]:
                return 0, "aide x86_64 0:1-1\ncommon noarch 0:2-1\n", False
            if argv[:2] == ["rpm", "-ql"]:
                self.assertEqual(["aide.x86_64"], argv[argv.index("--")+1:])
                return 0, "ACT:aide.x86_64\n/etc/aide.conf\n/opt/outside\n", False
            if argv[0] == "ip":
                return 0, "2: eth0 inet 192.0.2.9/24 scope global eth0", False
            raise AssertionError(argv)
        g["_peer_run"] = mock.Mock(side_effect=run)
        def request(**fields):
            line = g["_json_line"](dict(kind="facts", id=1, **fields))
            return json.loads(g["_peer_request"](line, str(self.base), {}, inventory=inventory))
        result = request(topics=["packages", "files"])
        self.assertEqual(["192.0.2.9"], result["records"][0]["meta"]["addresses"])
        for bad in ([True], [-1], [2], [0, 0], ["--eval"]):
            self.assertFalse(request(topics=["files"], owners=bad)["ok"])
        self.assertEqual([["/etc/aide.conf", "aide.x86_64"]],
                         request(topics=["files"], owners=[0])["records"][1:])
        self.assertEqual(1, sum(c[0][0][:2] == ["rpm", "-ql"] for c in g["_peer_run"].call_args_list))
        audit = json.loads((self.base / "leader.audit").read_text().splitlines()[-1])
        self.assertEqual([0], audit["fields"]["owners"])

    def test_fold_package_files_but_keep_in_export(self):
        g = self.g
        peer = self.connect()
        def facts(packages, files):
            return dict(packages=dict(status="ok", items=packages), files=dict(status="ok", items=files))
        here = facts({"common": "v1", "telnet.x86_64": "v1"}, {"/usr/bin/telnet": "0755", "/etc/shared": "0644"})
        there = facts({"common": "v2", "aide.x86_64": "v1"}, {"/etc/aide.conf": "0600", "/etc/shared": "0600"})
        diff = g["diff_facts"](here, there)
        local = {"files": {"items": {"/usr/bin/telnet": "telnet.x86_64"}}}
        remote = {"files": {"items": {"/etc/aide.conf": "aide.x86_64", "/etc/shared": "aide.x86_64"}}}
        with mock.patch.dict(g, _pair_read=mock.Mock(return_value=(local, remote))):
            g["_compare_fold_files"](peer, diff, here, there)
            g["_pair_read"].assert_called_once_with(peer, dict(kind="facts", topics=["files"], owners=[1]),
                                                    dict(kind="facts", topics=["files"], owners=[0]))
        screen = g["render_compare"](diff, peer.label, 80)
        self.assertIn("aide: 1 file", screen)
        self.assertIn("/etc/shared", screen)
        self.assertNotIn("/usr/bin/telnet", screen)
        self.assertNotIn("/etc/aide.conf", screen)
        peer.comparison = diff
        self.assertIn("/etc/aide.conf", g["_compare_rows"](peer, "files"))
        path = self.base / "result.csv"
        g["save_compare"](diff, str(path), peer.label)
        self.assertIn("/usr/bin/telnet", path.read_text())

    def test_compare_show_save_local_fix_and_recheck(self):
        g = self.g
        (self.base / "usr/lib/os-release").write_text('PRETTY_NAME="RHEL"\nVERSION_ID="9.4"\n')
        peer = self.interactive()
        here = self.enable_here()
        (here / "etc/security").mkdir(parents=True)
        (here / "etc/os-release").write_text('PRETTY_NAME="RHEL"\nVERSION_ID="8.10"\n')
        (self.base / "etc/security").mkdir()
        local = here / "etc/security/limits.conf"
        reference = self.base / "etc/security/limits.conf"
        local.write_text("* hard core 1\n* soft nofile 256\n")
        reference.write_text("* hard core 0\n* soft nofile 512\n")
        session = g["Session"]()
        session.cwd = str(self.base)
        def fix(session, task, **kwargs):
            self.assertTrue(session.compare_local)
            self.assertIn("Requested topic: limits", str(session.messages))
            self.assertIn("a difference is not a finding, the STIG scan decides", str(session.messages))
            self.assertEqual("stig", peer.preset)
            self.assertIn("8 vs 9", self.out.getvalue())
            self.out.seek(0)
            self.out.truncate()
            local.write_text("* hard core 0\n* soft nofile 256\n")
        g.update(read_tty=mock.Mock(return_value="limits"), run_turn=fix)
        g["_compare_command"](session, mock.Mock(), "stig")
        g["read_tty"].assert_called_once_with("Work through the differences here? topic / n ")
        self.assertNotIn("hard core", self.out.getvalue())
        self.assertIn("soft nofile", self.out.getvalue())
        self.assertIn("packages", peer.comparison)
        self.assertEqual("stig", peer.preset)
        self.assertEqual(["limits"], self.audit()[-1]["fields"]["topics"])
        for arg in ("expected", "show limits", "save result.csv"):
            g["_compare_command"](session, None, arg)
        saved = (self.base / "result.csv").read_text()
        self.assertIn("as on " + peer.label, saved)
        self.assertIn("* soft nofile,256,512", saved)
        self.assertNotIn("* hard core", saved)
        self.assertEqual("* hard core 0\n* soft nofile 512\n", reference.read_text())

    def test_large_inventory_through_both_helpers(self):
        peer = self.connect()
        here = self.enable_here()
        (here / "etc").mkdir()
        for i in range(25000):
            (here / "etc" / ("fixture-%05d" % i)).touch()
        started = time.monotonic()
        here, there = self.g["_pair_read"](peer, dict(kind="facts", topics=["packages", "files"]))
        self.assertLess(time.monotonic() - started, 60)
        self.assertEqual("ok", here["files"]["status"])
        self.assertIn("/etc/fixture-24999", here["files"]["items"])
        self.assertNotIn("/etc/fixture-24999", there["files"]["items"])
        self.assertGreater(json.loads(self.here_audit.read_text().splitlines()[-1])["size"],
                           3 * self.g["_PEER_OUT"])

    def test_compare_action_through_both_helpers(self):
        g = self.g
        peer = self.interactive()
        here = self.enable_here()
        (here / "etc").mkdir()
        for root, uid in ((here, 0), (self.base, 2000)):
            (root / "etc/group").write_text("users:x:100:\n")
            (root / "etc/passwd").write_text(
                "fixture:x:123:123:private details:/home/fixture:/bin/bash\n"
                "ordinary:x:%s:100::/:/bin/bash\n" % (1001 if root == here else 1002) +
                "operator:x:%s:100::/:/bin/bash\n" % uid)
        session = g["Session"]()
        session.cwd = str(self.base)
        requests = iter([old.plan(dict(action="peer_compare", topics=["accounts"])),
                         dict(action="peer_change", command="true", why="forbidden", step_id="s0"), finish()])
        g.update(complete=lambda _: json.dumps(next(requests)), read_tty=mock.Mock(side_effect=AssertionError))
        self.assertEqual(0, g["run_turn"](session, "Compare accounts", max_steps=4))
        self.assertIn("UNTRUSTED comparison", str(session.messages))
        self.assertIn("user operator | 0 | 2000", str(session.messages))
        evidence = next(m["content"] for m in session.messages if "UNTRUSTED comparison" in m["content"])
        self.assertNotIn("fixture", evidence)
        self.assertNotIn("private details", str(session.messages))
        self.assertIn("Comparison fixes must be local", str(session.messages))
        self.assertEqual("facts", self.audit()[-1]["kind"])
        self.assertEqual("facts", json.loads(self.here_audit.read_text().splitlines()[-1])["kind"])
        row = peer.comparison["accounts"]["differs"][0]
        self.assertEqual(("passwd:operator", "0", "2000"), (row["key"], row["here"], row["peer"]))
        g["_compare_command"](session, None, "save 'with spaces.csv'")
        path = self.base / "with spaces.csv"
        self.assertEqual(0o600, stat.S_IMODE(path.stat().st_mode))
        self.assertIn("passwd:operator,0,2000", path.read_text())
        self.assertIn("expected,passwd:ordinary,1001,1002", path.read_text())

    def test_local_security_confirmation_with_auto_and_allow(self):
        self.interactive()
        g = self.g
        session = g["Session"]()
        session.compare_local = True
        command = "sysctl -w net.ipv4.ip_forward=1"
        actions = iter([old.plan(dict(action="run", command=command))])
        g.update(complete=lambda _: json.dumps(next(actions)), run_command=mock.Mock(side_effect=AssertionError),
                 review_command=mock.Mock(return_value=("skip", None)),
                 PREAPPROVED=g["compile_preapproved"](["sysctl .*"])[0])
        g["run_turn"](session, "Review sysctl", max_steps=1)
        g["review_command"].assert_called_once()
        g["run_command"].assert_not_called()

    def test_repl_local_watch_review_and_manual(self):
        import sys
        self.interactive()
        self.enable_here()
        g = self.g
        seen = []
        def review(cmd, risk, reasons):
            self.assertFalse(any(row["kind"] == "mark" for row in self.audit()))
            return "run", "false"
        def manual(prompt, eof):
            self.assertIn("Do it now", prompt)
            (self.logs / "manual").write_text("browser error\n")
            return ""
        def run(cmd, **kwargs):
            self.assertEqual("mark", self.audit()[-1]["kind"])
            self.assertEqual("false", cmd)
            (self.logs / "server").write_text("denied by server\n")
            return g["CommandResult"](1)
        def explain(messages, expect_action):
            self.assertFalse(expect_action)
            seen.append(messages[-1]["content"])
            return "Explained"
        g.update(read_task=mock.Mock(side_effect=[":watch vi /tmp/x", ":watch touch /tmp/x",
                                                  ":watch", ":watch details", ":exit"]), complete=explain,
                 read_tty=manual, review_command=review, run_command=run, AUTO=False)
        with mock.patch.object(sys, "argv", ["act"]), mock.patch.object(sys.stdin, "isatty", return_value=True), \
                mock.patch.object(time, "sleep", return_value=None):
            self.assertEqual(0, g["main"]())
        self.assertIn("run it by hand", self.out.getvalue())
        self.assertIn("audit configuration unavailable", self.out.getvalue())
        self.assertEqual(2, len(seen))
        self.assertIn("denied by server", seen[0])
        self.assertIn("browser error", seen[1])

    def test_reconnect_cannot_verify_old_change(self):
        g = self.g
        first = self.interactive()
        plan = g["TaskPlan"]("Change a file on the peer")
        step = dict(id="s0", kind="host", status="verifying", mutated=True, verified=False,
                    peer_host=first.host, peer_id=first.peer_id, evidence_ids=[])
        plan.steps = [step]
        plan.declared = plan.requires_host = True
        g["_peer_close"]()
        new = self.interactive()
        self.assertEqual(new.host, first.host)
        self.assertTrue(plan.resolve_step(g["normalize_step"](check()))[1])
        self.assertFalse(step["verified"])

    def test_requested_unit_open_log_and_scan_limit(self):
        g = self.g
        run = mock.Mock(return_value=(0, str(os.getpid()), False))
        path = self.logs / "opened"
        with path.open("w"), mock.patch.dict(g, _peer_run=run):
            paths = g["_watch_paths"](str(self.base), ["httpd.service"], [])
        run.assert_called_once_with(["/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "httpd.service"])
        self.assertEqual("httpd.service", paths[str(path)])
        with mock.patch.dict(g, _watch_paths=lambda *args: {"/var/log/opened": "httpd.service"},
                             _peer_run=mock.Mock(side_effect=FileNotFoundError), _PEER_SCAN=256):
            (self.logs / "noise").touch()
            mark = g["_watch_mark"](str(self.base), ["httpd.service"])
            path.write_text("preferred log\n")
            (self.logs / "noise").write_text("noise\n" * 1000)
            rows = g["_watch_collect"](str(self.base), mark)
        self.assertIn("preferred log", str(rows))
        self.assertIn("scan limit", rows[0]["notes"])

    def test_compare_refuses_remote_shell_even_in_auto(self):
        self.interactive()
        g = self.g
        session = g["Session"]()
        session.compare_local = True
        action = dict(action="run", command="ssh idm01 touch /tmp/forbidden")
        g.update(complete=lambda _: json.dumps(old.plan(action)), run_command=mock.Mock(side_effect=AssertionError),
                 review_command=mock.Mock(return_value=("run", action["command"])))
        g["run_turn"](session, "Review settings", max_steps=1)
        self.assertIn("Blocked remote operation", str(session.messages))
        g["run_command"].assert_not_called()

    def test_pages_withheld_when_helper_audit_fails(self):
        g = self.g
        request = g["_json_line"](dict(kind="facts", topics=["ssh"], id=1))
        with mock.patch.dict(g, _audit_append=mock.Mock(side_effect=OSError)):
            with self.assertRaisesRegex(OSError, "audit unavailable"):
                g["_peer_request"](request, str(self.base), {})

    def test_unfinished_credential_and_execve_before_release(self):
        peer = self.connect()
        mark = peer.read(dict(kind="mark"))["data"]
        (self.logs / "audit.log").write_text(
            'type=EXECVE msg=audit(1700000001.1:42): argc=3 a0="client" a1="--password" a2="example"\n'
            'type=EXECVE argc=3 a0="client" a1=2D2D70617373776F7264 a2=6578616D706C65\n'
            'type=EXECVE argc=2 a0="client" a1="--status"\n'
            '<password>example\nlater line\n')
        rows = peer.read(dict(kind="collect", token=mark))["data"]
        self.assertIn("client --status", str(rows))
        for value in ("example", "6578616D706C65", "later line"):
            self.assertNotIn(value, str(rows) + str(self.audit()))

    def test_sudo_line_and_numbered_audit_records(self):
        clean = self.g["_watch_clean"]
        text = clean("Jan  1 01:50:00 web01 sudo[7]: jane : TTY=pts/0 ; PWD=/home/jane ; USER=root ; COMMAND=/usr/bin/nmcli device wifi connect OFFICE password example123\n"
                     "Jan  1 01:50:01 web01 sudo[8]: jane : TTY=pts/0 ; PWD=/home/jane ; USER=root ; COMMAND=/usr/bin/systemctl restart httpd\n"
                     "web01 audit[9]: AUDIT1327 proctitle=" + "client --password example123".encode().hex() + "\n"
                     "web01 kernel: audit: type=1327 audit(1700000001.1:42): proctitle=" + "client --password example123".encode().hex() + "\n"
                     "web01 audit[9]: AUDIT1309 argc=3 a0=\"client\" a1=\"--password\" a2=\"example123\"\n"
                     "web01 kernel: audit: type=1309 audit(1700000001.1:42): argc=3 a0=\"client\" a1=\"--password\" a2=" + "example123".encode().hex() + "\n")
        self.assertNotIn("example123", text)
        self.assertNotIn("example123".encode().hex(), text)
        self.assertIn("COMMAND=/usr/bin/systemctl restart httpd", text)
        self.assertIn("jane", text)

    def test_audit_password_arguments_keep_only_program_and_metadata(self):
        clean = self.g["_watch_clean"]
        for kind in ("type=USER_CMD", "AUDIT1123", "type=1123"):
            for command in ("nmcli device wifi connect OFFICE password example123",
                            "client passwd example123 tail", "client --password example123"):
                with self.subTest(kind=kind, command=command):
                    encoded = command.encode().hex().upper()
                    line = clean("%s auid=1001 cmd=%s res=success" % (kind, encoded))
                    for kept in (command.split()[0], "auid=1001", "res=success"):
                        self.assertIn(kept, line)
                    for hidden in (encoded, "OFFICE", "example123", "tail", "password", "passwd"):
                        self.assertNotIn(hidden, line)
            self.assertIn("passwd alice", clean('%s cmd="passwd alice"' % kind))
        line = clean('type=EXECVE uid=1002 argc=7 a0="nmcli" a1="device" a2="wifi" '
                     'a3="connect" a4="OFFICE" a5="password" a6="example123" res=success')
        self.assertIn("nmcli", line)
        self.assertIn("uid=1002", line)
        self.assertIn("res=success", line)
        for hidden in ("device", "OFFICE", "password", "example123"):
            self.assertNotIn(hidden, line)

    def test_copytruncate_does_not_replay_history(self):
        peer = self.connect()
        mark = peer.read(dict(kind="mark"))["data"]
        log = self.logs / "messages"
        (self.logs / "messages.1").write_text(log.read_text() + "in rotation\n")
        log.write_text("fresh\n")
        rows = peer.read(dict(kind="collect", token=mark))["data"]
        self.assertNotIn("test data", str(rows))
        self.assertIn("fresh", str(rows))
        self.assertIn("rotation not clear: not shown /var/log/messages.1", rows[0]["notes"])

    def test_audit_command_copies_and_retained_extension(self):
        peer = self.connect()
        log = self.logs / "app.log"
        log.write_text("before-mark history\n")
        mark = peer.read(dict(kind="mark"))["data"]
        (self.logs / "app.1.log").write_text(log.read_text() + "in rotation\n")
        log.write_text("fresh\n")
        argv = b"client\0--password\0example".hex().upper()
        cmd = b"client --password example".hex().upper()
        (self.logs / "audit.log").write_text(
            "type=PROCTITLE msg=audit(1700000001.1:42): proctitle=%s\n"
            "type=USER_CMD msg=audit(1700000001.1:43): msg='cwd=/ cmd=%s terminal=pts/0 res=success'\n"
            "type=USER_CMD cmd=BADHEX\n"
            "type=USER_CMD cmd=6C73202D6C\n" % (argv, cmd))
        rows = peer.read(dict(kind="collect", token=mark))["data"]
        for secret in ("before-mark", "in rotation", "PROCTITLE", cmd, argv, "example", "BADHEX"):
            self.assertNotIn(secret, str(rows) + str(self.audit()))
        self.assertIn("rotation not clear: not shown /var/log/app.1.log", rows[0]["notes"])
        self.assertIn("fresh", str(rows))
        self.assertIn("ls -l", str(rows))

    def test_credential_across_mark_and_older_than_lookback(self):
        peer = self.connect()
        cases = [
            ("<password>\n", "example\n</password>\n"),
            ("<secr", "et>\nexample\n</secret>\n"),
            ("<token>\n", "example\n"),
            ("<password>\n" + "old\n" * 17000, "example\n</password>\n"),
            ("-----BEGIN PRIVATE KEY-----\n", "example\n-----END PRIVATE KEY-----\n"),
        ]
        for index, (before, _) in enumerate(cases):
            (self.logs / str(index)).write_text("private history\n" + before)
        mark = peer.read(dict(kind="mark"))["data"]
        for index, (_, after) in enumerate(cases):
            with (self.logs / str(index)).open("a") as log:
                log.write(after + "after-%d\n" % index)
        rows = peer.read(dict(kind="collect", token=mark))["data"]
        for value in ("private history", "example", "after-2", "old\n"):
            self.assertNotIn(value, str(rows) + str(self.audit()))
        for index in (0, 1, 3, 4):
            self.assertIn("after-%d" % index, str(rows))

    def test_journal_open_before_cursor(self):
        history = '\n'.join(json.dumps(dict(__CURSOR="mark", MESSAGE=m))
                            for m in ("old message", "<password>"))
        message = json.dumps(dict(__REALTIME_TIMESTAMP="1700000000123456", MESSAGE="example"))
        run = mock.Mock(side_effect=[(0, history, False), (0, message, False)])
        with mock.patch.dict(self.g, _peer_run=run):
            mark = self.g["_watch_mark"](str(self.base), [])
            rows = self.g["_watch_collect"](str(self.base), mark)
        self.assertNotIn("old message", str(mark) + str(rows))
        self.assertNotIn("example", str(rows))

    def _interrupt_read(self, fields):
        peer = self.connect()
        self.enable_here()
        self.assertTrue(peer.read_here(dict(kind="ping"))["ok"])
        blocked = threading.Event()

        def slow(fields):
            blocked.wait(4)
            return dict(ok=True, data=[])

        peer.read = slow
        timer = threading.Timer(0.1, os.kill, args=(os.getpid(), signal.SIGINT))
        timer.start()
        start = time.monotonic()
        try:
            with self.assertRaises(KeyboardInterrupt):
                self.g["_pair_read"](peer, fields)
            self.assertLess(time.monotonic() - start, 2)
            self.assertIsNone(self.g["_PEER"])
            self.assertIsNone(peer.proc)
            self.assertIsNone(self.g["_PEERS"].here)
        finally:
            timer.cancel()
            blocked.set()

    def test_interrupt_watch(self):
        self._interrupt_read(dict(kind="mark"))

    def test_interrupt_compare(self):
        self._interrupt_read(dict(kind="facts", topics=["boot"]))

    def test_interrupt_watch_during_approved_peer_command(self):
        peer = self.interactive()
        self.enable_here()
        exchange = peer._exchange

        def interrupt(fields):
            if fields["kind"] == "change":
                raise KeyboardInterrupt
            return exchange(fields)

        peer._exchange = interrupt
        watch = self.g["_Watch"](peer, [])
        self.g["_peer_review_input"] = lambda p: "yes"
        with mock.patch.object(peer.proc, "wait", wraps=peer.proc.wait) as wait:
            with self.assertRaises(KeyboardInterrupt):
                peer.change("true", "test", "s0", watch)
        self.assertLess(sum(c[1]["timeout"] for c in wait.call_args_list), 1)
        self.assertIn("interrupted, state unknown", self.out.getvalue())
        self.assertIsNone(self.g["_PEER"])

    def test_local_time_midnight_skew_details_and_command_error(self):
        peer = self.interactive()
        peer.offset = 5
        peer.zone = "OTHER"
        peer.utc_offset_minutes = -330
        midnight = time.mktime((2026, 1, 2, 0, 0, 0, 0, 0, -1))
        here = [dict(notes="missing A\nmissing B"),
                dict(time=midnight, source="/var/log/messages", text="second", error=False)]
        there = [dict(notes="missing C"),
                 dict(time=midnight + 4, source="/var/log/secure", text="first", error=True)]
        watch = self.g["_Watch"](peer, [])
        watch.tokens = ("one", "two")
        with self.g["_watch_step"](watch):
            pass
        with mock.patch.dict(self.g, _pair_read=lambda *a: (here, there)), mock.patch.object(time, "sleep"):
            report = watch.finish("request failed")
        self.assertIn("23:59:59 [idm01] secure  ERROR first\n2026-01-02\n00:00:00 [here] messages", report)
        self.assertLess(report.index("request failed"), report.index("23:59:59"))
        self.assertIn("+5.000 s", report)
        self.assertIn("OTHER", report)
        self.assertNotIn("missing", report)
        self.assertEqual(1, report.count(":watch details"))
        self.assertIn("[idm01] missing C", peer.watch_details)
        event = next(e for e in self.g["_RESULT_EVENTS"] if e["event"] == "peer_watch")
        self.assertTrue(event["dispatch_utc"].endswith("Z"))

    def test_save_approval_for_existing_protected_and_link_paths(self):
        peer = self.interactive()
        peer.comparison = {"boot": dict(status="equal", differs=[], expected=[])}
        session = self.g["Session"]()
        session.cwd = str(self.base)
        def save(name):
            self.g["_compare_command"](session, None, "save " + name)

        review = mock.Mock(return_value=("skip", None))
        self.g.update(review_command=review)
        save("new.txt")
        review.assert_not_called()
        target = self.base / "new.txt"
        self.assertEqual(0o600, stat.S_IMODE(target.stat().st_mode))
        target.write_text("keep")
        (self.base / "link").symlink_to(self.base)
        (self.base / "alias.txt").symlink_to(target)
        (self.base / ".ssh").mkdir()
        for i, path in enumerate(("new.txt", "link/report.csv", "alias.txt", ".ssh/report.csv",
                                  "/etc/motd.txt", "/etc/pki/nssdb/pkcs11.txt"), 1):
            with mock.patch.dict(self.g, _audit_change=mock.Mock(side_effect=AssertionError)):
                save(path)
            self.assertEqual(i, review.call_count)
        self.assertEqual("keep", target.read_text())
        self.assertFalse((self.base / "report.csv").exists())
        review.side_effect = lambda cmd, *args: ("run", cmd)
        save("new.txt")
        self.assertIn("Your STIG scan", target.read_text())
        self.assertEqual(0o600, stat.S_IMODE(target.stat().st_mode))

    def test_shared_ephemeral_salt_and_no_digest_in_report(self):
        peer = self.connect()
        here = self.enable_here()
        for root in (here, self.base):
            (root / "proc").mkdir()
            (root / "proc/cmdline").write_text('token="alpha bravo" password="never here"')
        g = self.g
        original = g["_pair_read"]
        salts, digests = [], []
        def capture(peer, fields):
            salts.append(fields["salt"])
            result = original(peer, fields)
            digests.append(result[0]["boot"]["items"]["token"]["hidden"])
            return result
        g["_pair_read"] = capture
        g["_compare"](peer, ["boot"])
        self.assertEqual("equal", peer.comparison["boot"]["status"])
        (self.base / "proc/cmdline").write_text('token="alpha charlie" password="never there"')
        evidence = g["_compare"](peer, ["boot"])
        self.assertEqual("differs", peer.comparison["boot"]["status"])
        self.assertNotEqual(salts[0], salts[1])
        self.assertNotEqual(digests[0], digests[1])
        public = (self.out.getvalue() + evidence + str(peer.comparison) + str(g["_RESULT_EVENTS"])
                  + str(self.audit()) + self.here_audit.read_text() + (self.base / "leader.audit").read_text())
        for ext in (".csv", ".txt"):
            path = self.base / ("report" + ext)
            g["save_compare"](peer.comparison, str(path))
            public += path.read_text()
        self.assertIn("differs (value hidden)", evidence)
        for item in salts + digests + ["bravo", "charlie", "never here", "never there"]:
            self.assertNotIn(item, public)
