"""ACT 0.6.26: key pools. A provider may hold several API keys (api_keys in the setup file, or
the *_KEYS environment variables). Each request takes a key (failover: the first free one;
round-robin: the next); a rate-limited key is parked until its Retry-After and the request goes
at once to the next free key; a refused key is dropped when another key works; every key is
redacted from what ACT writes.

Loopback mock gateway only (from test_0622); ACT_CONFIG always points at a temp file; the keys
are made-up strings."""
import contextlib
import io
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_0622 import FINISH, Base, Gateway, completion, finish_call  # noqa: E402

A, B, C = "test-key-A-000000001", "test-key-B-000000002", "test-key-C-000000003"
_POOL_ENV = ("GENAI_KEY", "GENAI_KEYS", "ACT_KEY_ROTATION", "ACT_KEY_COOLDOWN",
             "ACT_KEY_USAGE_LOG", "ASKSAGE_KEY", "ASKSAGE_API_KEY", "ASKSAGE_KEYS",
             "GENAI_BETA_KEY", "GENAI_BETA_KEYS")


def ok():
    return Gateway.json(completion(FINISH, usage={"total_tokens": 12}))


def limited(retry_after="30"):
    return Gateway.json({"error": {"message": "Too Many Requests"}}, 429,
                        {"Retry-After": retry_after} if retry_after else None)


def refused(code=401):
    return Gateway.json({"error": {"message": "invalid api key"}}, code)


class PoolBase(Base):
    def pool(self, name, keys=(A, B, C), labels=("alice", "", "carol"), **env):
        clean = dict((k, "") for k in _POOL_ENV)
        clean.update(env)
        m, g = self.fresh(name, **clean)
        g["TOOLS_MODE"] = False
        st = g["_PROVIDER_STATE"]["genai"]
        st["key"] = g["KEY"] = keys[0] if keys else ""
        st["api_keys"] = list(zip(keys, labels))
        return m, g

    def used_keys(self):
        return [h.get("Authorization", "").replace("Bearer ", "") for _p, h, _b in self.gw.requests]

    def call(self, m):
        return m["_one_llm_call"](self.user(), 10, False, False)


class ConfigTests(PoolBase):
    def write_cfg(self, record, **top):
        doc = {"version": 1, "provider": "genai", "providers": {"genai": record}}
        doc.update(top)
        with open(self.cfg, "w") as f:
            json.dump(doc, f)

    def load(self, name, **env):
        clean = dict((k, "") for k in _POOL_ENV)
        clean.update(env)
        return self.fresh(name, **clean)

    def test_a_single_key_is_a_pool_of_one(self):
        self.write_cfg({"key": A, "url": "https://example.invalid/v1/chat/completions"})
        m, g = self.load("act_0626_single")
        g["_PROVIDER_STATE"]["genai"]["key"] = A
        self.assertEqual([(A, "key 1")], m["key_entries"]("genai"))
        self.assertIsNone(m["key_pool"]("genai"))

    def test_api_keys_strings_and_labels_after_the_single_key(self):
        self.write_cfg({"key": A, "api_keys": [B, {"key": C, "label": "carol"}, {"label": "x"}, A]},
                       key_rotation="round-robin", key_cooldown_seconds=5)
        m, g = self.load("act_0626_file")
        self.assertEqual([(A, ""), (B, ""), (C, "carol")], g["_KEY_ENTRIES"]["genai"])
        self.assertEqual("round-robin", g["KEY_ROTATION"])
        self.assertEqual(5.0, g["KEY_COOLDOWN"])
        self.assertIn("api_keys entry 3 has no key", g["_CONFIG_ERRORS"])

    def test_api_keys_alone_make_the_first_the_key(self):
        self.write_cfg({"api_keys": [{"key": B, "label": "bob"}, C]})
        _m, g = self.load("act_0626_only_list")
        self.assertEqual(B, g["_KEY_ENTRIES"]["genai"][0][0])

    def test_env_keys_replace_the_file(self):
        self.write_cfg({"key": A, "api_keys": [B]})
        _m, g = self.load("act_0626_env", GENAI_KEYS="%s,\n%s\n" % (B, C))
        self.assertEqual([(B, ""), (C, "")], g["_KEY_ENTRIES"]["genai"])
        _m, g = self.load("act_0626_env2", GENAI_KEY=A, GENAI_KEYS=C)
        self.assertEqual([(A, ""), (C, "")], g["_KEY_ENTRIES"]["genai"])

    def test_bad_settings_fall_back(self):
        _m, g = self.load("act_0626_bad", ACT_KEY_ROTATION="random", ACT_KEY_COOLDOWN="0")
        self.assertEqual("failover", g["KEY_ROTATION"])
        self.assertEqual(60.0, g["KEY_COOLDOWN"])

    def test_setup_keeps_the_file_pool_as_it_was(self):
        self.write_cfg({"key": A, "api_keys": [B, {"key": C, "label": "carol"}]},
                       key_usage_log="/tmp/x.jsonl")
        m, g = self.load("act_0626_save")
        g["_PROVIDER_STATE"]["genai"]["key"] = "test-key-new-0000009"
        m["save_user_config"](self.cfg)
        with open(self.cfg) as f:
            doc = json.load(f)
        self.assertEqual([B, {"key": C, "label": "carol"}], doc["providers"]["genai"]["api_keys"])
        self.assertEqual("/tmp/x.jsonl", doc["key_usage_log"])

    def test_env_pool_is_never_written_to_the_file(self):
        self.write_cfg({"key": A})
        m, _g = self.load("act_0626_save_env", GENAI_KEYS="%s,%s" % (B, C))
        m["save_user_config"](self.cfg)
        with open(self.cfg) as f:
            text = f.read()
        self.assertNotIn(C, text)
        self.assertNotIn("api_keys", text)


class RotationTests(PoolBase):
    def test_failover_stays_on_the_first_key(self):
        m, _g = self.pool("act_0626_failover")
        self.gw.default = ok()
        for _ in range(3):
            self.call(m)
        self.assertEqual([A, A, A], self.used_keys())

    def test_round_robin_takes_the_next_key_each_request(self):
        m, g = self.pool("act_0626_rr", ACT_KEY_ROTATION="round-robin")
        self.assertEqual("round-robin", g["KEY_ROTATION"])
        self.gw.default = ok()
        for _ in range(4):
            self.call(m)
        self.assertEqual([A, B, C, A], self.used_keys())

    def test_labels_default_to_their_place(self):
        m, _g = self.pool("act_0626_labels")
        self.assertEqual(["alice", "key 2", "carol"], [l for _k, l in m["key_entries"]("genai")])


class ParkTests(PoolBase):
    def test_429_parks_the_key_and_retries_at_once_on_the_next(self):
        m, g = self.pool("act_0626_park")
        g["NDJSON_MODE"] = False
        self.gw.script = [limited("30")]
        self.gw.default = ok()
        err = io.StringIO()
        with contextlib.redirect_stderr(err), mock.patch.object(m["time"], "sleep") as slept:
            reply = m["complete"](self.user(), 30)
        self.assertEqual("finish", json.loads(reply)["action"])
        self.assertEqual([A, B], self.used_keys())
        slept.assert_not_called()                                 # no wait: the next key went
        self.assertIn("key 'alice' is rate limited; parked until", err.getvalue())
        self.assertIn("using 'key 2'", err.getvalue())
        self.assertNotIn(A, err.getvalue())
        pool = m["key_pool"]("genai")
        self.assertTrue(pool.state(pool.entries[0]).startswith("parked until"))
        # parked: the next request takes key 2 at once
        self.call(m)
        self.assertEqual(B, self.used_keys()[-1])
        # its time is up: key 1 again (failover)
        pool.entries[0]["parked_until"] = time.monotonic() - 1
        self.call(m)
        self.assertEqual(A, self.used_keys()[-1])

    def test_park_lasts_retry_after_or_the_cooldown(self):
        m, _g = self.pool("act_0626_park_len", ACT_KEY_COOLDOWN="90")
        self.gw.script = [limited("20"), limited(None)]
        self.gw.default = ok()
        self.call(m)
        pool = m["key_pool"]("genai")
        now = time.monotonic()
        self.assertAlmostEqual(20, pool.entries[0]["parked_until"] - now, delta=2)
        self.assertAlmostEqual(90, pool.entries[1]["parked_until"] - now, delta=2)
        self.assertEqual([A, B, C], self.used_keys())

    def test_503_with_retry_after_parks_and_without_does_not(self):
        m, _g = self.pool("act_0626_503")
        self.gw.script = [Gateway.json({"error": {"message": "busy"}}, 503, {"Retry-After": "5"})]
        self.gw.default = ok()
        self.call(m)
        self.assertEqual([A, B], self.used_keys())
        self.gw.requests[:] = []
        self.gw.script = [Gateway.json({"error": {"message": "busy"}}, 503)]
        with self.assertRaises(m["TransientError"]):
            self.call(m)                                          # an outage, not a key limit
        self.assertEqual([B], self.used_keys())

    def test_a_token_limit_reply_parks_the_key(self):
        m, _g = self.pool("act_0626_quota")
        self.gw.script = [Gateway.json({"error": {"message": "monthly token limit exceeded"}}, 429)]
        self.gw.default = ok()
        self.call(m)
        self.assertEqual([A, B], self.used_keys())

    def test_every_key_parked_waits_the_shortest_park(self):
        m, g = self.pool("act_0626_all_parked")
        g["NDJSON_MODE"] = False
        self.gw.script = [limited("9"), limited("4"), limited("7")]
        self.gw.default = ok()
        with self.assertRaises(m["TransientError"]) as ctx:
            self.call(m)
        self.assertAlmostEqual(4, ctx.exception.retry_after, delta=1)
        self.assertEqual([A, B, C], self.used_keys())
        # through complete(): the usual Retry-After wait, then the key that is free first
        m2, g2 = self.pool("act_0626_all_parked2")
        g2["_retry_jitter"] = lambda: 0.0
        self.gw.requests[:] = []
        self.gw.script = [limited("3"), limited("1"), limited("2")]
        slept = []

        def sleep(s):
            slept.append(s)
            for e in m2["key_pool"]("genai").entries:
                e["parked_until"] -= s

        with mock.patch.object(m2["time"], "sleep", side_effect=sleep):
            reply = m2["complete"](self.user(), 30)
        self.assertEqual("finish", json.loads(reply)["action"])
        self.assertEqual(1, len(slept))
        self.assertAlmostEqual(1, slept[0], delta=0.5)
        self.assertEqual([A, B, C, B], self.used_keys())

    def test_a_request_with_every_key_already_parked_sends_nothing(self):
        m, _g = self.pool("act_0626_none_free")
        pool = m["key_pool"]("genai")
        for e, s in zip(pool.entries, (50, 10, 30)):
            pool.park(e, s, "rate limited")
        with self.assertRaises(m["TransientError"]) as ctx:
            self.call(m)
        self.assertEqual([], self.gw.requests)
        self.assertAlmostEqual(10, ctx.exception.retry_after, delta=1)


class RefusedTests(PoolBase):
    def test_401_drops_the_key_when_another_works(self):
        m, g = self.pool("act_0626_401")
        g["NDJSON_MODE"] = False
        self.gw.script = [refused(401)]
        self.gw.default = ok()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            reply, _body, code, _raw = self.call(m)
            self.call(m)
        self.assertIsNone(code)
        self.assertEqual([A, B, B], self.used_keys())
        self.assertEqual(1, err.getvalue().count("key 'alice' was refused (HTTP 401); not used "
                                                 "again this session"))
        pool = m["key_pool"]("genai")
        self.assertEqual("bad: refused (HTTP 401)", pool.state(pool.entries[0]))

    def test_403_on_every_key_is_the_request_not_the_keys(self):
        m, _g = self.pool("act_0626_403_all")
        self.gw.default = refused(403)
        _reply, _body, code, _raw = self.call(m)
        self.assertEqual(403, code)
        self.assertEqual([A, B, C], self.used_keys())
        pool = m["key_pool"]("genai")
        self.assertEqual(["ok", "ok", "ok"], [pool.state(e) for e in pool.entries])

    def test_every_key_bad_still_asks_with_the_first(self):
        m, _g = self.pool("act_0626_all_bad")
        pool = m["key_pool"]("genai")
        for e in pool.entries:
            e["bad"] = "refused (HTTP 401)"
        self.gw.default = refused(401)
        self.assertEqual(401, self.call(m)[2])
        self.assertEqual([A], self.used_keys())


class RaceTests(PoolBase):
    def test_racers_take_keys_from_the_pool(self):
        m, g = self.pool("act_0626_race", ACT_KEY_ROTATION="round-robin")
        g["RACE_MODELS_ENV"] = "model-b,model-c"
        self.gw.default = Gateway.json(completion(tool_calls=[finish_call()]))
        g["TOOLS_MODE"] = True
        candidates, dropped, _t = m["race_llm"](self.user(), timeout=10)
        self.assertEqual(3, len(candidates))
        self.assertEqual({}, dropped)
        self.assertEqual({A, B, C}, set(self.used_keys()))

    def test_a_limited_racer_moves_to_another_key(self):
        m, g = self.pool("act_0626_race_park")
        g["RACE_MODELS_ENV"] = "model-b"
        g["TOOLS_MODE"] = True
        seen = []

        def write(handler, body):
            key = handler.headers.get("Authorization", "")
            seen.append(key)
            if key.endswith(A) and body.get("model") == "model-b":
                return limited("30")(handler, body)
            return Gateway.json(completion(tool_calls=[finish_call()]))(handler, body)
        self.gw.default = write
        candidates, dropped, _t = m["race_llm"](self.user(), timeout=10)
        self.assertEqual({"gpt-4.1", "model-b"}, {mid for mid, _r in candidates})
        self.assertEqual({}, dropped)


class RedactionTests(PoolBase):
    def test_every_key_of_the_pool_is_redacted(self):
        m, _g = self.pool("act_0626_redact")
        text = "a=%s b=%s c=%s" % (A, B, C)
        safe, changed = m["model_safe_text"](text)
        self.assertTrue(changed)
        for k in (A, B, C):
            self.assertNotIn(k, safe)
        self.assertNotIn(C, m["api_error_reason"]('{"error": {"message": "bad key %s"}}' % C))

    def test_env_pool_keys_are_redacted_and_kept_from_commands(self):
        m, _g = self.pool("act_0626_redact_env", keys=(A,), labels=("",),
                          GENAI_KEYS="%s,%s" % (B, C))
        with mock.patch.dict(os.environ, {"GENAI_KEYS": "%s,%s" % (B, C)}):
            self.assertNotIn(C, m["model_safe_text"]("x " + C)[0])
            env = m["executor_environment"]()
        self.assertNotIn("GENAI_KEYS", env)

    def test_result_file_audit_log_and_json_output_hold_no_key(self):
        m, g = self.pool("act_0626_redact_files")
        path = os.path.join(self.tmp, "act.result")
        m["write_result_file"](path, {"summary": "used " + B, "task": C})
        with open(path) as f:
            text = f.read()
        self.assertNotIn(B, text)
        self.assertNotIn(C, text)
        self.assertIn("[REDACTED]", text)
        audit = os.path.join(self.tmp, "audit.jsonl")
        g["AUDIT_PATH"] = audit
        out = io.StringIO()
        g["_JSON_OUT"] = out
        g["NDJSON_MODE"] = True
        m["emit_event"]("note", text="key " + C)
        with open(audit) as f:
            self.assertNotIn(C, f.read())
        self.assertNotIn(C, out.getvalue())


class AccountabilityTests(PoolBase):
    def test_usage_log_names_the_label_never_the_key(self):
        log = os.path.join(self.tmp, "keys.jsonl")
        m, _g = self.pool("act_0626_usage", ACT_KEY_USAGE_LOG=log)
        self.gw.script = [limited("30")]
        self.gw.default = ok()
        self.call(m)
        with open(log) as f:
            lines = [json.loads(x) for x in f]
        self.assertEqual(1, len(lines))
        self.assertEqual("key 2", lines[0]["label"])
        self.assertEqual(12, lines[0]["tokens"])
        self.assertEqual("gpt-4.1", lines[0]["model"])
        self.assertTrue(lines[0]["user"])
        with open(log) as f:
            text = f.read()
        for k in (A, B, C):
            self.assertNotIn(k, text)

    def test_usage_log_is_off_by_default_and_works_with_one_key(self):
        m, _g = self.pool("act_0626_usage_off")
        self.gw.default = ok()
        self.call(m)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "keys.jsonl")))
        log = os.path.join(self.tmp, "one.jsonl")
        m1, _g1 = self.pool("act_0626_usage_one", keys=(A,), labels=("",), ACT_KEY_USAGE_LOG=log)
        self.call(m1)
        with open(log) as f:
            self.assertEqual("key 1", json.loads(f.readline())["label"])

    def test_keys_command_shows_labels_state_and_counts(self):
        m, _g = self.pool("act_0626_keys")
        self.gw.script = [refused(401), limited("30")]
        self.gw.default = ok()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.call(m)
        out = io.StringIO()
        m["print_keys"](out)
        text = out.getvalue()
        self.assertIn("3 keys, failover", text)
        self.assertRegex(text, r"alice\s+\.\.\.0001\s+bad: refused \(HTTP 401\)\s+1 request")
        self.assertRegex(text, r"key 2\s+\.\.\.0002\s+parked until \S+ \(rate limited\)")
        self.assertRegex(text, r"carol\s+\.\.\.0003\s+ok\s+1 request")
        for k in (A, B, C):
            self.assertNotIn(k, text)

    def test_probe_shows_labels_only(self):
        m, _g = self.pool("act_0626_probe")
        self.gw.default = ok()
        out = io.StringIO()
        with mock.patch.dict(m["probe_models"].__globals__, {"_probe_one": lambda *a, **k: None}):
            try:
                m["probe_models"](["gpt-4.1"], out=out)
            except Exception:  # noqa: BLE001 — only the header lines matter here
                pass
        text = out.getvalue()
        self.assertIn("'alice' (of 3: alice, key 2, carol)", text)
        for k in (A, B, C):
            self.assertNotIn(k, text)


if __name__ == "__main__":
    unittest.main()
