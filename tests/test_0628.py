"""Worker conversations through the same completion payload as the loopback gateway."""
import contextlib
import io
import json
import os
import runpy
import tempfile
import threading
import time
from pathlib import Path
from unittest import TestCase, mock

from test_0622 import ACT_PATH, Gateway, completion


def load_act(tmp_path):
    env = dict(ACT_CONFIG=str(tmp_path / "config"), ACT_STREAM="0", ACT_TOOLS="0",
               ACT_PREFILL="0", ACT_PSEUDONYMIZE="0", ACT_MODEL_DISCOVERY="0",
               ACT_PROVIDER="genai", ACT_PLAN_MODEL="", ACT_DELEGATE="on",
               ACT_WORKER_MODEL="", GENAI_KEY="placeholder-api-key")
    with mock.patch.dict(os.environ, env):
        g = runpy.run_path(ACT_PATH)["agent_loop"].__globals__
    g.update(MODEL="model-a", RACE=False, NONINTERACTIVE=True, RESULT_PATH=str(tmp_path / "result"))
    g["_PROVIDER_STATE"]["genai"]["models"] = ["model-a", "model-b"]
    return g


def delegate(task="Inspect the journal", **fields):
    obj = dict(action="delegate", mode="read", context="Inspect the supplied service", why="Trace the failure")
    if task is not None:
        obj["task"] = task
    obj.update(fields)
    return obj


def plan(count=1, first=None):
    obj = dict(action="plan", requires_host=True,
               steps=[dict(id="s%d" % i, description="Inspect journal part %d" % i,
                           verification="Read part %d of the journal" % i) for i in range(count)])
    if first:
        obj["next_action"] = first
    return obj


def invoke(g, action):
    step = g["normalize_step"](action)
    assert not step["schema_error"]
    return g["delegate_tasks"](step, g["DelegateGroup"](), os.getcwd(), 5, 4, time.monotonic() + 30)


class DelegateTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp_path = Path(tmp.name)
        self.act = load_act(self.tmp_path)
        self.out = io.StringIO()
        captured = contextlib.redirect_stdout(self.out)
        captured.__enter__()
        self.addCleanup(captured.__exit__, None, None, None)

    def test_protocol(self):
        act = self.act
        for action in (delegate(), delegate(None, tasks=["one", "two"])):
            action.pop("action")
            assert act["infer_action_from_shape"](action) == "delegate"
            assert not act["normalize_step"](action)["schema_error"]
        for action in (delegate(""), delegate(None), delegate(tasks=["two"]),
                       delegate(None, tasks=["one", 2]), delegate(None, tasks="one"),
                       delegate(None, tasks=["one"], mode="normal"), delegate(mode="other"),
                       delegate(max_steps=True), delegate(max_steps=0), delegate(context=[])):
            assert act["normalize_step"](action)["schema_error"]
        assert "delegate" in [t["function"]["name"] for t in act["action_tool_schema"]()]
        assert "delegate" in act["action_response_schema"]()["properties"]["action"]["enum"]

    def test_full_conversation_in_process(self):
        self.full_conversation(False)

    def test_full_conversation_loopback(self):
        self.full_conversation(True)

    def full_conversation(self, loopback):
        act, tmp_path = self.act, self.tmp_path
        secret = "placeholder-api-key"
        (tmp_path / "journal").write_text("trace-1 " + secret)
        actions = iter([plan(first=delegate(model="model-b")), plan(2, dict(action="run", command="cat journal")),
                        dict(action="run", step_id="s1", command="pwd"),
                        dict(action="finish", message="found trace-1"),
                        dict(action="finish", message="journal explained")])
        bodies = []

        def reply(body):
            bodies.append(body)
            return completion(json.dumps(next(actions)), usage={"total_tokens": 10})

        if loopback:
            gw = Gateway()
            act["API_URL"] = gw.url
            gw.default = lambda h, b: Gateway.json(reply(b))(h, b)
        else:
            def open_request(req, timeout):
                return io.BytesIO(json.dumps(reply(json.loads(req.data))).encode())
            act["api_urlopen"] = open_request
        act["PLAN_MODEL"] = "model-b"
        session = act["Session"]()
        session.cwd = str(tmp_path)
        try:
            assert act["run_turn"](session, "Inspect journal. Parent-private detail.", max_steps=6) == 0
        finally:
            if loopback:
                gw.close()
        assert [b["model"] for b in bodies] == ["model-b"] * 4 + ["model-a"]
        assert all("Parent-private" not in str(b) for b in bodies[1:-1])
        assert all(secret not in str(b) for b in bodies)
        assert "UNTRUSTED delegate result" in str(bodies[-1])
        rec = act["build_result"](act["_RESULT_EVENTS"], 0, 0, 1)
        act["write_result_file"](act["RESULT_PATH"], rec)
        with open(act["RESULT_PATH"]) as f:
            saved = json.load(f)
        report, = saved["delegations"]
        assert saved["schema"] == "act.result/1"
        assert saved["summary"] == "journal explained"
        assert report["status"] == "done" and report["tokens"] == 30 and report["steps"] == 3
        assert report["commands"] == [{"cmd": "cat journal", "exit_code": 0}, {"cmd": "pwd", "exit_code": 0}]

    def test_routing_and_ask(self):
        act = self.act
        models = []
        def ask(messages, timeout):
            models.append(act["current_worker"]().model)
            return '{"action":"ask","message":"which service?"}'
        act.update(complete=ask, RACE=True, PLAN_MODEL="model-b")
        assert invoke(act, delegate())[0].summary == "needs: which service?"
        act["WORKER_MODEL"] = "model-b"
        invoke(act, delegate())
        invoke(act, delegate(model="model-a"))
        invoke(act, delegate(model="unavailable"))
        assert models == ["model-a", "model-b", "model-a", "model-b"]
        assert "refused unknown worker model" in self.out.getvalue()

    def test_read_denial_and_normal_approvals(self):
        act, tmp_path = self.act, self.tmp_path
        cmd = "touch " + str(tmp_path / "sample")
        actions = [plan(first={"action": "run", "command": cmd}), dict(action="ask", message="next?")]
        def run(mode):
            replies = iter(actions)
            act["complete"] = lambda *a: json.dumps(next(replies))
            return invoke(act, delegate(mode=mode))[0]
        with mock.patch.dict(act, {"read_tty": mock.Mock(side_effect=AssertionError("unexpected prompt"))}):
            worker = run("read")
        assert worker.status == "refused" and cmd in worker.summary
        assert not (tmp_path / "sample").exists()
        act.update(NONINTERACTIVE=False, read_tty=lambda *_: "yes")
        assert run("normal").commands[0]["exit_code"] == 0
        assert "[worker 1 · model-a] wants to run:" in self.out.getvalue()
        act.update(NONINTERACTIVE=True, PREAPPROVED=act["compile_preapproved"]([cmd])[0])
        assert run("normal").commands[0]["cmd"] == cmd
        assert any(e.get("approval") == "pre_approved" for e in act["_RESULT_EVENTS"])

    def test_concurrent_reads_order_failure_and_quiet(self):
        act = self.act
        barrier = threading.Barrier(3)
        def check(messages, timeout):
            w = act["current_worker"]()
            assert threading.current_thread().daemon
            if w.number <= 3:
                barrier.wait(timeout=3)
            if w.number == 2:
                raise RuntimeError("service unavailable")
            return '{"action":"ask","message":"which log?"}'
        act.update(complete=check, QUIET=True)
        workers = invoke(act, delegate(None, tasks=["one", "two", "three", "four"]))
        assert [w.task for w in workers] == ["one", "two", "three", "four"]
        assert [w.status for w in workers] == ["done", "failed", "done", "done"]
        assert len(self.out.getvalue().strip().splitlines()) == 4

    def test_budget_cancel_disabled_and_limits(self):
        act = self.act
        act["complete"] = lambda *a: json.dumps(plan(first=dict(action="run", command="pwd")))
        w = invoke(act, delegate(max_steps=1))[0]
        assert w.status == "budget" and w.commands and os.getcwd() in w.report_text()
        def cancel(*args):
            raise KeyboardInterrupt
        act["complete"] = cancel
        with self.assertRaises(KeyboardInterrupt):      # Ctrl+C in a worker stops the parent too (review P1)
            invoke(act, delegate())
        act["complete"] = lambda *a: json.dumps(plan(first=dict(action="run", command="pwd")))
        act["DELEGATE_MAX"] = 1
        assert invoke(act, delegate(None, tasks=["one", "two"]))[0].status == "refused"
        act.update(DELEGATE_DEPTH=1, complete=lambda *a: json.dumps(plan(first=delegate())))
        invoke(act, delegate(max_steps=1))
        assert any("depth" in e.get("report", {}).get("summary", "") for e in act["_RESULT_EVENTS"])
        act["DELEGATE"] = False
        assert invoke(act, delegate())[0].status == "refused"
        assert "delegate" not in str(act["action_tool_schema"]())
        assert "delegate" not in act["Session"]().model_messages(act["TaskPlan"]("task"), "/")[0]["content"]

    def test_a_cancelled_worker_stops_the_parent(self):
        """ESC in a worker, or quitting at its approval: the parent ends the turn as after a cancelled command - it never
        takes another action (with --auto it would otherwise run the next command the user had just stopped)."""
        act = self.act
        actions = iter([plan(first=delegate(mode="normal")), dict(action="run", command="touch never-run")])
        bodies = []

        def open_request(req, timeout):
            bodies.append(json.loads(req.data))
            return io.BytesIO(json.dumps(completion(json.dumps(next(actions)))).encode())
        act["api_urlopen"] = open_request

        class Stopped:
            status, mutations, commands, needs_approval, interrupted = "cancelled", set(), [], False, False

            def report_text(self):
                return "worker 1: cancelled"
        act["delegate_tasks"] = lambda *a, **k: [Stopped()]
        session = act["Session"]()
        session.cwd = str(self.tmp_path)
        assert act["run_turn"](session, "Inspect journal.", max_steps=6) == 4
        assert len(bodies) == 1 and not (self.tmp_path / "never-run").exists()
        assert any(e.get("event") == "cancelled" or e.get("kind") == "cancelled" or e.get("reason") == "worker"
                   for e in act["_RESULT_EVENTS"])

    def test_parent_requires_real_commands(self):
        self.verify_parent("no_commands")

    def test_parent_verifies_worker_mutations(self):
        self.verify_parent("mutation")

    def verify_parent(self, scenario):
        act, tmp_path = self.act, self.tmp_path
        cmd = "touch sample"
        target = tmp_path / "sample"
        mode = "normal" if scenario == "mutation" else "read"
        parent = iter([plan(first=delegate(mode=mode)),
                       dict(action="finish", message="premature finish"),
                       dict(action="run", step_id="s0", command="test -f sample" if mode == "normal" else "pwd",
                            **({"expect_exit_code": 0} if mode == "normal" else {})),
                       dict(action="finish", message="verified")])
        worker = iter([plan(first=dict(action="run", command=cmd)),
                       dict(action="ask", message="what next?")] if mode == "normal" else
                      [dict(action="ask", message="which journal?")])
        act["complete"] = lambda *a: json.dumps(next(worker if act["current_worker"]() else parent))
        act["PREAPPROVED"] = act["compile_preapproved"]([cmd])[0]
        session = act["Session"]()
        session.cwd = str(tmp_path)
        assert act["run_turn"](session, "Inspect the service journal", max_steps=5) == 0
        assert any(e["event"] == "finish_rejected" for e in act["_RESULT_EVENTS"])
        assert target.exists() == (mode == "normal")
        assert any(e["event"] == "command" and not e.get("worker") for e in act["_RESULT_EVENTS"])

    def test_worker_cannot_widen_read_or_survive_deadline(self):
        act = self.act
        act["complete"] = lambda *a: json.dumps(plan(first=delegate(mode="normal")))
        w = invoke(act, delegate(max_steps=1))[0]
        assert w.status == "budget" and not w.commands
        assert any("can only delegate read" in e.get("report", {}).get("summary", "")
                   for e in act["_RESULT_EVENTS"])
        release = threading.Event()
        def slow(*args):
            release.wait(2)
            return json.dumps(plan(first=dict(action="run", command="pwd")))
        act["complete"] = slow
        action = act["normalize_step"](delegate())
        try:
            w, = act["delegate_tasks"](action, act["DelegateGroup"](), os.getcwd(), 1, 4,
                                       time.monotonic() + 0.1)
        finally:
            release.set()
        assert w.status == "budget" and not w.commands

    def test_escape_and_time_limit_at_approval(self):
        import pty
        import termios

        act = self.act
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        original = termios.tcgetattr(slave)
        cmd = "touch " + str(self.tmp_path / "sample")
        action = act["normalize_step"](delegate(mode="normal"))
        act.update(NONINTERACTIVE=False, complete=lambda *a: json.dumps(
            plan(first={"action": "run", "command": cmd})))

        def open_terminal(path, *args, **kwargs):
            if path == "/dev/tty":
                return os.fdopen(os.dup(slave), "r+b", buffering=0)
            return open(path, *args, **kwargs)

        with mock.patch.dict(act, {"open": open_terminal}):
            def escape():
                ready = os.read(master, 1024)
                if ready:
                    os.write(master, b"\x1b")
            sender = threading.Thread(target=escape, daemon=True)
            sender.start()
            self.assertEqual("cancelled", invoke(act, delegate(mode="normal"))[0].status)
            sender.join(1)
            w, = act["delegate_tasks"](action, act["DelegateGroup"](), os.getcwd(), 5, 4,
                                       time.monotonic() + 0.2)
            self.assertEqual("budget", w.status)
        self.assertEqual(original, termios.tcgetattr(slave))
        self.assertFalse((self.tmp_path / "sample").exists())

    # ---- review round 1 (0.6.28) ----

    def test_failed_read_is_not_evidence(self):
        """A worker whose only read failed is no evidence for the parent's step (review P2)."""
        act, tmp_path = self.act, self.tmp_path
        parent = iter([plan(first=delegate()), dict(action="finish", message="premature finish"),
                       dict(action="run", step_id="s0", command="pwd"), dict(action="finish", message="verified")])
        worker = iter([plan(first=dict(action="run", command="cat missing-file")),
                       dict(action="ask", message="where is the file?")])
        act["complete"] = lambda *a: json.dumps(next(worker if act["current_worker"]() else parent))
        session = act["Session"]()
        session.cwd = str(tmp_path)
        assert act["run_turn"](session, "Inspect the service journal", max_steps=5) == 0
        assert any(e["event"] == "finish_rejected" for e in act["_RESULT_EVENTS"])

    def test_edited_file_proposal_is_not_applied(self):
        """'edit' at a worker's file prompt never applies the original change (review P1)."""
        act, tmp_path = self.act, self.tmp_path
        target = tmp_path / "x.txt"
        replies = iter([plan(first=dict(action="write", path=str(target), content="x")),
                        dict(action="ask", message="next?")])
        answers = iter(["e", "touch somewhere-else", "y"])
        act.update(NONINTERACTIVE=False, complete=lambda *a: json.dumps(next(replies)),
                   read_tty=lambda *a, **k: next(answers))
        invoke(act, delegate(mode="normal"))
        assert not target.exists()

    def test_stopped_worker_never_sends_a_request(self):
        """A late reply in an abandoned worker turn cannot retry with another key (review P1)."""
        act = self.act

        class Stopped:
            cancelled = threading.Event()
            deadline = 0
        Stopped.cancelled.set()
        sent = []
        act["api_urlopen"] = lambda req, timeout: sent.append(req)
        act["_WORKER"].active = Stopped()
        try:
            with self.assertRaises(act["ModelCallCancelled"]):
                act["_one_llm_call_key"]([{"role": "user", "content": "x"}], 5, False, False, model="model-a")
        finally:
            act["_WORKER"].active = None
        assert not sent

    def test_control_only_task_does_not_crash_the_report(self):
        act = self.act
        act["complete"] = lambda *a: '{"action":"ask","message":"which?"}'
        assert invoke(act, delegate("\x1b[0m"))[0].status == "done"

    def test_worker_denial_lets_the_parent_finish_with_its_diagnosis(self):
        """A worker denied under --non-interactive: the parent's finish is its diagnosis, exit 4 (review P2)."""
        act, tmp_path = self.act, self.tmp_path
        parent = iter([plan(first=delegate(mode="normal")), dict(action="finish", message="needs approval to touch")])
        worker = iter([plan(first=dict(action="run", command="touch sample")),
                       dict(action="finish", message="touch was not approved")])
        act["complete"] = lambda *a: json.dumps(next(worker if act["current_worker"]() else parent))
        session = act["Session"]()
        session.cwd = str(tmp_path)
        assert act["run_turn"](session, "Inspect the service journal", max_steps=5) == 4
        assert not any(e["event"] == "finish_rejected" for e in act["_RESULT_EVENTS"])
        assert not (tmp_path / "sample").exists()

    # ---- review round 1, second reviewer ----

    def test_operator_worker_model_is_used_as_given(self):
        act = self.act
        models = []
        def ask(messages, timeout):
            models.append(act["current_worker"]().model)
            return '{"action":"ask","message":"which?"}'
        act.update(complete=ask, WORKER_MODEL="custom-not-listed")
        invoke(act, delegate())
        invoke(act, delegate(model="unavailable"))
        assert models == ["custom-not-listed", "custom-not-listed"]

    def test_every_parallel_worker_must_bring_evidence(self):
        """Two read tasks, one worker ran nothing: no evidence for the parent's step."""
        act, tmp_path = self.act, self.tmp_path
        parent = iter([plan(first=delegate(None, tasks=["one", "two"])), dict(action="finish", message="premature"),
                       dict(action="run", step_id="s0", command="pwd"), dict(action="finish", message="verified")])
        lock = threading.Lock()
        seen = {}

        def reply(*a):
            w = act["current_worker"]()
            if not w:
                return json.dumps(next(parent))
            with lock:
                n = seen.get(w.number, 0)
                seen[w.number] = n + 1
            if w.task == "one" and n == 0:
                return json.dumps(plan(first=dict(action="run", command="pwd")))
            return '{"action":"ask","message":"nothing to add"}'
        act["complete"] = reply
        session = act["Session"]()
        session.cwd = str(tmp_path)
        assert act["run_turn"](session, "Inspect the service journal", max_steps=5) == 0
        assert any(e["event"] == "finish_rejected" for e in act["_RESULT_EVENTS"])

    def test_arrow_key_at_worker_approval_is_not_escape(self):
        import pty
        act = self.act
        master, slave = pty.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        def typist():
            if os.read(master, 1024):                    # the prompt is up (cbreak flushed earlier input)
                os.write(master, b"\x1b[Dn\r")
        sender = threading.Thread(target=typist, daemon=True)
        sender.start()
        self.addCleanup(sender.join, 1)
        w = mock.Mock(cancelled=threading.Event(), deadline=time.monotonic() + 5)

        def open_terminal(path, *args, **kwargs):
            return os.fdopen(os.dup(slave), "r+b", buffering=0)
        with mock.patch.dict(act, {"open": open_terminal}):
            assert act["worker_approval_line"](w, "> ", "") == "n"
        assert not w.cancelled.is_set()

    # ---- review round 2 ----

    def test_worker_request_never_follows_a_provider_switch(self):
        act = self.act
        w = act["DelegateWorker"](1, "t", "model-a", act["normalize_step"](delegate()), act["DelegateGroup"](),
                                  None, os.getcwd(), time.monotonic() + 30, act["TaskCanceller"]())
        sent = []
        act["api_urlopen"] = lambda req, timeout: sent.append(req)
        act["_WORKER"].active = w
        try:
            act["PROVIDER"] = "asksage"                 # switched while the worker's request was pending
            with self.assertRaises(act["ModelCallCancelled"]):
                act["_one_llm_call_key"]([{"role": "user", "content": "x"}], 5, False, False, model="model-a")
        finally:
            act["_WORKER"].active = None
            act["PROVIDER"] = "genai"
        assert not sent

    def test_prose_finish_keeps_a_delegated_denial(self):
        """After a worker's denial, a prose answer still exits 4 (review round 2)."""
        act, tmp_path = self.act, self.tmp_path
        parent = iter([plan(first=delegate(mode="normal")), dict(action="run", step_id="s0", command="pwd"),
                       "The sample file needs approval to be created."])
        worker = iter([plan(first=dict(action="run", command="touch sample")),
                       dict(action="finish", message="touch was not approved")])

        def reply(*a):
            item = next(worker if act["current_worker"]() else parent)
            return item if isinstance(item, str) else json.dumps(item)
        act["complete"] = reply
        session = act["Session"]()
        session.cwd = str(tmp_path)
        assert act["run_turn"](session, "Inspect the service journal", max_steps=6) == 4
        assert not (tmp_path / "sample").exists()

    def test_empty_stop_reason_does_not_crash_the_worker(self):
        act = self.act
        w = act["DelegateWorker"](1, "t", "model-a", act["normalize_step"](delegate()), act["DelegateGroup"](),
                                  None, os.getcwd(), time.monotonic() + 30, act["TaskCanceller"]())
        w.event("stopped", {"reason": None})
        assert w.summary == ""

    # ---- release gate (codex round 3) ----

    def test_read_tools_that_write_a_file_are_not_reads(self):
        act = self.act
        for cmd in ("uniq in.txt out.txt", "uniq -f 1 in.txt out.txt", "ausearch -m USER_LOGIN --checkpoint /tmp/cp",
                    "lastlog -C -u someone"):
            assert act["classify"](cmd)[0] != "safe", cmd
        for cmd in ("uniq in.txt", "uniq -c in.txt -", "uniq -f 1 in.txt", "ausearch -m USER_LOGIN", "lastlog -u someone"):
            assert act["classify"](cmd)[0] == "safe", cmd
        act["complete"] = lambda *a: json.dumps(plan(first=dict(action="run", command="uniq in.txt out.txt")))
        w = invoke(act, delegate())[0]
        assert w.status == "refused" and "uniq in.txt out.txt" in w.summary
        assert not (self.tmp_path / "out.txt").exists()

    def test_preview_never_blocks_on_a_fifo(self):
        act = self.act
        fifo = str(self.tmp_path / "pipe")
        os.mkfifo(fifo)
        result = []

        def read():
            try:
                act["_read_regular_nofollow"](fifo)
                result.append("read")
            except (OSError, ValueError) as e:
                result.append(type(e).__name__)
        t = threading.Thread(target=read, daemon=True)
        t.start()
        t.join(3)
        assert result == ["ValueError"]


if __name__ == "__main__":
    import unittest
    unittest.main()
