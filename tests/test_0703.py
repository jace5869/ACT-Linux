"""0.7.3 terminal Markdown answer formatter regressions.

Python 3.6+ compatible. All tests run offline with mocked model replies.
"""
import contextlib
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import sys
import tempfile
import time
import unittest
from unittest import mock

ACT = str(Path(__file__).resolve().parents[1] / "act")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


class _FakeTTY(io.StringIO):
    def __init__(self, encoding="utf-8"):
        super().__init__()
        self._encoding = encoding

    @property
    def encoding(self):
        return self._encoding

    def isatty(self):
        return True


def _strip_ansi(text):
    return ANSI_RE.sub("", text)


class Act0703Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.state = self.home / "state" / "act"
        self.cfg = self.home / "config.json"
        env = dict(HOME=tmp.name, XDG_STATE_HOME=str(self.state.parent),
                   ACT_CONFIG=str(self.cfg), GENAI_KEY="placeholder-key",
                   ACT_MODEL_DISCOVERY="0", PATH=os.environ.get("PATH", ""))
        patch = mock.patch.dict(os.environ, env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def load(self):
        return runpy.run_path(ACT, run_name="act_0703")["main"].__globals__

    def render(self, g, text, width=80, encoding="utf-8", theme="default",
               no_color=False, act_format=None, tty=True, ndjson=False, worker=None, lead=0):
        stream = _FakeTTY(encoding=encoding) if tty else io.StringIO()
        g["set_theme"](theme)
        g["NDJSON_MODE"] = ndjson
        env_patch = {}
        if no_color:
            env_patch["NO_COLOR"] = "1"
        if act_format is not None:
            env_patch["ACT_FORMAT"] = act_format
        with mock.patch.dict(os.environ, env_patch, clear=False), \
                mock.patch.object(sys, "stdout", stream), \
                mock.patch.dict(g, {"current_worker": lambda: worker}):
            if not no_color:
                os.environ.pop("NO_COLOR", None)
            if act_format is None:
                os.environ.pop("ACT_FORMAT", None)
            return g["render_answer"](text, width=width, lead=lead)

    def disp_width(self, g, text):
        return g["_disp_width"](_strip_ansi(text))


class GateAndModeTests(Act0703Base):
    def test_version_and_rules_object(self):
        g = self.load()
        self.assertEqual("0.9.0", g["ACT_VERSION"])
        self.assertIn("severity", g["ANSWER_RULES"])
        self.assertIn("percent_thresholds", g["ANSWER_RULES"])
        self.assertNotIn("ACT_FORMAT", g["SYSTEM_PROMPT"])
        self.assertNotIn("render_answer", g["SYSTEM_PROMPT"])

    def test_non_tty_ndjson_worker_and_switch_unchanged(self):
        g = self.load()
        sample = "### Title\n**CRITICAL** `ls -la`\n| a | b |\n|---|---|\n| 1 | ok |"
        self.assertEqual(sample, self.render(g, sample, tty=False))
        self.assertEqual(sample, self.render(g, sample, ndjson=True))
        self.assertEqual(sample, self.render(g, sample, worker=object()))
        self.assertEqual(sample, self.render(g, sample, act_format="0"))
        self.assertEqual(sample, self.render(g, sample, act_format="false"))
        self.assertEqual(sample, self.render(g, sample, act_format="off"))
        # ACT_FORMAT=1 enables on TTY
        self.assertNotEqual(sample, self.render(g, sample, act_format="1"))

    def test_no_color_and_mono_same_layout_zero_escapes(self):
        g = self.load()
        sample = (
            "### Status\n"
            "Check `nginx` and **CRITICAL** alert.\n"
            "- item one\n"
            "---\n"
            "| svc | state | Use% |\n"
            "| --- | --- | ---: |\n"
            "| web | ok | 97% |"
        )
        colored = self.render(g, sample, width=80, theme="default")
        no_color = self.render(g, sample, width=80, theme="default", no_color=True)
        mono = self.render(g, sample, width=80, theme="mono")

        self.assertIn("\x1b[", colored)
        self.assertNotIn("\x1b", no_color)
        self.assertNotIn("\x1b", mono)
        self.assertEqual(no_color, mono)
        # Backticks stay when colour is off, removed when colour is on
        self.assertIn("`nginx`", no_color)
        self.assertIn("`nginx`", mono)
        self.assertNotIn("`nginx`", _strip_ansi(colored))
        # Layout matches (after putting backticks aside)
        self.assertEqual(_strip_ansi(colored).replace("nginx", "`nginx`"), no_color)
        # Severity words remain readable without colour
        for word in ("CRITICAL", "ok", "97%"):
            self.assertIn(word, no_color)
            self.assertIn(word, mono)

    def test_run_turn_formats_stdout_only_not_events_history_audit_result(self):
        g = self.load()
        audit_path = self.home / "audit.jsonl"
        result_path = self.home / "result.json"
        raw_md = "### Summary\n**CRITICAL**: service `nginx` is **down**.\n\n| s | st |\n|---|---|\n| db | ok |"

        g["AUDIT_PATH"] = str(audit_path)
        g["RESULT_PATH"] = str(result_path)
        g["PREFILL"] = False
        g["TOOLS_MODE"] = False
        g["STREAM_SETTING"] = "off"
        g["NDJSON_MODE"] = False
        g["NONINTERACTIVE"] = False
        g["set_theme"]("default")

        # 1) finish action (use non-host prompt so requires_host=false is accepted)
        sess = g["Session"]()
        replies = iter([
            {"action": "plan", "requires_host": False, "steps": []},
            {"action": "finish", "message": raw_md},
        ])
        g["complete"] = lambda msgs, **kw: json.dumps(next(replies))
        tty = _FakeTTY()
        with mock.patch.dict(os.environ, {"ACT_FORMAT": "1"}, clear=False), \
                mock.patch.object(sys, "stdout", tty):
            os.environ.pop("NO_COLOR", None)
            rc = g["run_turn"](sess, "say ok", max_steps=4)
        self.assertEqual(0, rc)
        rendered_out = tty.getvalue()
        self.assertIn("\x1b[1;36mSummary\x1b[0m", rendered_out)
        self.assertNotIn("### Summary", _strip_ansi(rendered_out))
        events = [json.loads(line) for line in audit_path.read_text().splitlines() if line.strip()]
        fin_ev = [e for e in events if e["event"] == "finish"][-1]
        self.assertEqual(raw_md, fin_ev["message"])
        # Result file events and session history keep raw Markdown
        self.assertEqual(raw_md, g["_RESULT_EVENTS"][-1]["message"])
        self.assertEqual(raw_md, json.loads(sess.messages[-1]["content"])["message"])

        # 2) prose answer (when plan is complete)
        audit_path.write_text("")
        prose_md = "### Done\nAll **healthy** after checking."
        seq = iter([
            '{"action":"plan","requires_host":false,"steps":[]}',
            prose_md,
        ])
        g["complete"] = lambda msgs, **kw: next(seq)
        tty2 = _FakeTTY()
        with mock.patch.dict(os.environ, {"ACT_FORMAT": "1"}, clear=False), \
                mock.patch.object(sys, "stdout", tty2):
            os.environ.pop("NO_COLOR", None)
            rc2 = g["run_turn"](g["Session"](), "say ok", max_steps=4)
        self.assertEqual(0, rc2)
        self.assertIn("\x1b[1;36mDone\x1b[0m", tty2.getvalue())
        self.assertNotIn("### Done", _strip_ansi(tty2.getvalue()))

        # 3) ask action formats prompt
        ask_md = "### Which host?\nPick **one** of `web-1` or `web-2`."
        ask_seq = iter([
            '{"action":"ask","message":' + json.dumps(ask_md) + '}',
            '{"action":"plan","requires_host":false,"steps":[]}',
            '{"action":"finish","message":"ok"}',
        ])
        g["complete"] = lambda msgs, **kw: next(ask_seq)
        seen_prompts = []
        g["read_tty"] = lambda prompt, **kw: (seen_prompts.append(prompt), "web-1")[1]
        tty3 = _FakeTTY()
        with mock.patch.dict(os.environ, {"ACT_FORMAT": "1"}, clear=False), \
                mock.patch.object(sys, "stdout", tty3):
            os.environ.pop("NO_COLOR", None)
            rc3 = g["run_turn"](g["Session"](), "say ok", max_steps=4)
        self.assertEqual(0, rc3)
        self.assertEqual(1, len(seen_prompts))
        self.assertIn("\x1b[1;36mWhich host?\x1b[0m", seen_prompts[0])
        self.assertNotIn("###", _strip_ansi(seen_prompts[0]))

    def test_escape_sequences_never_reach_terminal(self):
        g = self.load()
        evil = (
            "Hello \x1b[31;5mRED\x1b[0m "
            "\x1b]0;pwned title\x07 "
            "\x1b[2Jclear "
            "\x1bP1$q\x1b\\ "
            "safe"
        )
        g["PREFILL"] = False
        g["TOOLS_MODE"] = False
        g["STREAM_SETTING"] = "off"
        g["NDJSON_MODE"] = False
        g["set_theme"]("default")
        seq = iter([
            '{"action":"plan","requires_host":false,"steps":[]}',
            json.dumps({"action": "finish", "message": evil}),
        ])
        g["complete"] = lambda msgs, **kw: next(seq)
        tty = _FakeTTY()
        with mock.patch.dict(os.environ, {"ACT_FORMAT": "1"}, clear=False), \
                mock.patch.object(sys, "stdout", tty):
            os.environ.pop("NO_COLOR", None)
            rc = g["run_turn"](g["Session"](), "hi", max_steps=4)
        self.assertEqual(0, rc)
        out = tty.getvalue()
        self.assertNotIn("pwned title", out)
        self.assertNotIn("\x1b[31;5m", out)
        self.assertNotIn("\x1b[2J", out)
        self.assertNotIn("\x07", out)
        # Only theme green for the bullet prefix should appear
        self.assertIn("safe", _strip_ansi(out))

    def test_exception_in_renderer_falls_back_to_sanitized_text(self):
        g = self.load()
        sample = "### Fallback\n**text**"
        with mock.patch.dict(g, {"_render_answer_impl": mock.Mock(side_effect=RuntimeError("boom"))}):
            out = self.render(g, sample, width=80)
        self.assertEqual(sample, out)


class FormattingElementTests(Act0703Base):
    def test_headings_bold_code_italic_links_hr(self):
        g = self.load()
        md = (
            "### First\n"
            "Intro with **bold**, `echo hi`, *(Note: read only)*, *note*, and "
            "[docs](https://example.invalid/guide).\n"
            "#### Second\n"
            "---\n"
            "#hashtag and #!/bin/bash stay raw.\n"
            "## Trailing ###"
        )
        out = self.render(g, md, width=120, theme="default")
        plain = _strip_ansi(out)
        lines = plain.split("\n")
        # First heading at start has no orphaned blank line before it
        self.assertEqual("First", lines[0])
        self.assertIn("\x1b[1;36mFirst\x1b[0m", out)
        # Second heading has a blank line before it
        sec_idx = lines.index("Second")
        self.assertEqual("", lines[sec_idx - 1])
        self.assertIn("\x1b[1;36mSecond\x1b[0m", out)
        # Bold, code (theme blue, no backticks), italic stripped, link expanded
        self.assertIn("\x1b[1mbold\x1b[0m", out)
        self.assertIn("\x1b[36mecho hi\x1b[0m", out)
        self.assertNotIn("`echo hi`", plain)
        self.assertIn("(Note: read only)", plain)
        self.assertIn("*note*,", plain)
        self.assertNotIn("*(", plain)
        self.assertIn("docs (https://example.invalid/guide)", plain)
        # Thin grey horizontal rule
        self.assertIn("\x1b[90m" + ("\u2500" * 120) + "\x1b[0m", out)
        # Non-heading '#' preserved
        self.assertIn("#hashtag and #!/bin/bash stay raw.", plain)
        self.assertIn("Trailing", plain)
        self.assertNotIn("###", plain)

    def test_heading_accent_follows_theme(self):
        g = self.load()
        for theme, expect in (("dark", "\x1b[1;94m"), ("hc", "\x1b[1;96m"), ("nord", "\x1b[1;38;5;110m")):
            with self.subTest(theme=theme):
                out = self.render(g, "## Heading", theme=theme)
                self.assertIn(expect + "Heading\x1b[0m", out)

    def test_bullets_utf8_ascii_nested_and_numbered_hang(self):
        g = self.load()
        md = (
            "- alpha beta gamma delta epsilon zeta eta theta iota\n"
            "  - nested one two three four five six seven eight\n"
            "10. first numbered item wrapping neatly across columns"
        )
        utf8_lines = _strip_ansi(self.render(g, md, width=32, encoding="utf-8")).split("\n")
        self.assertTrue(utf8_lines[0].startswith("\u2022 alpha"))
        self.assertTrue(utf8_lines[1].startswith("  "))
        nested_idx = [i for i, l in enumerate(utf8_lines) if "\u2022 nested" in l][0]
        self.assertTrue(utf8_lines[nested_idx].startswith("  \u2022 nested"))
        self.assertTrue(utf8_lines[nested_idx + 1].startswith("    "))
        num_idx = [i for i, l in enumerate(utf8_lines) if "10. first" in l][0]
        self.assertTrue(utf8_lines[num_idx + 1].startswith("    "))
        for line in utf8_lines:
            self.assertLessEqual(self.disp_width(g, line), 32)

        ascii_lines = _strip_ansi(self.render(g, md, width=32, encoding="ascii")).split("\n")
        self.assertTrue(ascii_lines[0].startswith("- alpha"))
        self.assertNotIn("\u2022", "\n".join(ascii_lines))
        # HR uses '-' on non-UTF-8
        hr = _strip_ansi(self.render(g, "---", width=20, encoding="ascii"))
        self.assertEqual("-" * 20, hr)

    def test_fenced_code_indented_unwrapped_unchanged_uncolored(self):
        g = self.load()
        long_line = "CRITICAL **bold** `x` # comment | pipe * glob __init__ " + ("z" * 100)
        md = "Before\n```python\n" + long_line + "\n```\nAfter"
        out = self.render(g, md, width=80)
        lines = out.split("\n")
        self.assertEqual("Before", lines[0])
        self.assertEqual("    " + long_line, lines[1])
        self.assertNotIn("\x1b", lines[1])
        self.assertEqual("After", lines[2])
        # 4-backtick fence containing 3-backtick fence
        md2 = "````md\n```\ninside\n```\n````"
        out2 = self.render(g, md2, width=80)
        self.assertEqual("    ```\n    inside\n    ```", out2)


class TableAndColorTests(Act0703Base):
    def test_table_alignment_unicode_header_rule_right_align_and_colors(self):
        g = self.load()
        md = (
            "| Service | Status | Use% | Free% | Avail% | Size |\n"
            "| --- | --- | ---: | ---: | ---: | ---: |\n"
            "| nginx | running | 96% | 99% | 98% | 10MB |\n"
            "| café | degraded | 85% | 15% | 15% | 5MB |\n"
            "| 日本 | failed | 84% | 16% | 16% | 1MB |\n"
            "| cache | ok | 12% | 88% | 88% | 2MB |"
        )
        for w in (80, 120, 200):
            with self.subTest(width=w):
                out = self.render(g, md, width=w, encoding="utf-8")
                lines = out.split("\n")
                plain_lines = [_strip_ansi(l) for l in lines]
                # Bold header, thin line underneath, no outer box
                self.assertIn("\x1b[1mService\x1b[0m", lines[0])
                self.assertTrue(set(plain_lines[1]) == {"\u2500"})
                self.assertFalse(plain_lines[0].startswith("|"))
                self.assertFalse(plain_lines[2].endswith("|"))
                # Every row matches header display width (unicode wide chars aligned!)
                hdr_w = self.disp_width(g, plain_lines[0])
                self.assertLessEqual(hdr_w, w)
                for pl in plain_lines:
                    self.assertEqual(hdr_w, self.disp_width(g, pl))
                # Right-aligned numeric columns align their right edges
                use_end = plain_lines[0].index("Use%") + len("Use%")
                self.assertEqual("96%", plain_lines[2][use_end - 3:use_end])
                # Severity colours in data cells
                self.assertIn("\x1b[32mrunning\x1b[0m", lines[2])
                self.assertIn("\x1b[33mdegraded\x1b[0m", lines[3])
                self.assertIn("\x1b[31mfailed\x1b[0m", lines[4])
                self.assertIn("\x1b[32mok\x1b[0m", lines[5])
                # Percent colours only in use/used column (not free/avail)
                self.assertIn("\x1b[31m96%\x1b[0m", lines[2])
                self.assertIn("\x1b[33m85%\x1b[0m", lines[3])
                self.assertNotIn("\x1b[31m84%", lines[4])
                self.assertNotIn("\x1b[33m84%", lines[4])
                self.assertNotIn("\x1b[31m99%", lines[2])
                self.assertNotIn("\x1b[31m98%", lines[2])
                self.assertNotIn("\x1b[33m88%", lines[5])

    def test_table_wrap_at_spaces_and_delimiters_across_widths(self):
        g = self.load()
        md = (
            "| Host | State | Log Path | Note |\n"
            "| --- | --- | --- | --- |\n"
            "| web-01 | healthy | /var/log/httpd/ssl_access_2026_12_28.log | "
            "normal traffic across all active frontend workers today |\n"
            "| db-01 | warning | /var/lib/postgresql/data/pg_log/server_error_main.log | "
            "slow queries detected during nightly backup window |"
        )
        for w in (80, 120, 200):
            with self.subTest(width=w):
                out = self.render(g, md, width=w)
                plain_lines = _strip_ansi(out).split("\n")
                for pl in plain_lines:
                    self.assertLessEqual(self.disp_width(g, pl), w)
                hdr = plain_lines[0]
                cols = [hdr.index("Host"), hdr.index("State"), hdr.index("Log Path"), hdr.index("Note")]
                # Reconstruct each row's column text across wrapped lines
                body = [pl for pl in plain_lines[2:] if set(pl) != {"\u2500"}]
                self.assertEqual(len(plain_lines) - 2 - len(body), 1 if len(body) > 2 else 0)   # a line between wrapped rows
                rows_text = [[], [], [], []]
                current_rows = []
                for bl in body:
                    if bl[:cols[1]].strip():
                        current_rows.append(["", "", "", ""])
                    row_acc = current_rows[-1]
                    for ci in range(4):
                        start = cols[ci]
                        end = cols[ci + 1] if ci + 1 < 4 else len(bl)
                        part = bl[start:end].strip()
                        if part:
                            if row_acc[ci] and row_acc[ci][-1] in "/._-":
                                row_acc[ci] += part
                            elif row_acc[ci]:
                                row_acc[ci] += " " + part
                            else:
                                row_acc[ci] = part
                self.assertEqual("web-01", current_rows[0][0])
                self.assertEqual("/var/log/httpd/ssl_access_2026_12_28.log", current_rows[0][2])
                self.assertEqual("normal traffic across all active frontend workers today", current_rows[0][3])
                self.assertEqual("db-01", current_rows[1][0])
                self.assertEqual("/var/lib/postgresql/data/pg_log/server_error_main.log", current_rows[1][2])
                self.assertEqual("slow queries detected during nightly backup window", current_rows[1][3])

    def test_table_block_fallback_when_too_wide(self):
        g = self.load()
        md = (
            "| Service | Status | Endpoint | Owner | Region |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| api-gateway | running | https://internal.example.invalid/v1/healthcheck | "
            "platformteam | us-east-1 |\n"
            "| auth-service | critical | https://auth.example.invalid/oauth/token | "
            "identityteam | us-west-2 |"
        )
        out = self.render(g, md, width=50)
        plain = _strip_ansi(out)
        self.assertIn("Service: api-gateway", plain)
        self.assertIn("Service: auth-service", plain)
        self.assertIn("\x1b[1mapi-gateway\x1b[0m", out)
        self.assertIn("\x1b[1mauth-service\x1b[0m", out)
        self.assertIn("\x1b[32mrunning\x1b[0m", out)
        self.assertIn("\x1b[31mcritical\x1b[0m", out)
        # Never cut a value
        compact = re.sub(r"\s+", "", plain)
        self.assertIn("https://internal.example.invalid/v1/healthcheck", compact)
        self.assertIn("https://auth.example.invalid/oauth/token", compact)

    def test_severity_only_in_bold_and_table_cells_never_yes_no(self):
        g = self.load()
        md = (
            "Plain prose with critical urgent failed error down warning degraded ok passed "
            "healthy running yes no.\n"
            "Bold **critical** **urgent** **failed** **error** **down** **warning** "
            "**degraded** **ok** **passed** **healthy** **running** **yes** **no**.\n"
            "Code **`critical`**, and `error_log`."
        )
        out = self.render(g, md, width=200)
        lines = out.split("\n")
        # Plain prose line: zero escape sequences
        self.assertNotIn("\x1b", lines[0])
        # Bold line: severity words colored bold, yes/no bold only (no color)
        for w in ("critical", "urgent", "failed", "error", "down"):
            self.assertIn("\x1b[1;31m" + w + "\x1b[0m", lines[1])
        for w in ("warning", "degraded"):
            self.assertIn("\x1b[1;33m" + w + "\x1b[0m", lines[1])
        for w in ("ok", "passed", "healthy", "running"):
            self.assertIn("\x1b[1;32m" + w + "\x1b[0m", lines[1])
        self.assertIn("\x1b[1myes\x1b[0m", lines[1])
        self.assertIn("\x1b[1mno\x1b[0m", lines[1])
        # Code inside bold keeps code colour, never red
        self.assertNotIn("\x1b[1;31mcritical\x1b[0m", lines[2])
        self.assertIn("\x1b[36mcritical\x1b[0m", lines[2])

    def test_color_never_says_the_opposite(self):
        g = self.load()
        md = ("| Check | Result |\n|---|---|\n| a | not running |\n| b | 0 failed |\n| c | No error |\n| d | slow down |\n"
              "| e | `sshd` failed |\n| f | failed: timeout |\n| g | OK - 3 of 3 |\n**not running** **no errors, ok**")
        out = self.render(g, md, width=120)
        for text in ("not running", "0 failed", "No error", "slow down"):
            self.assertIn(text, out)
        self.assertIn("\x1b[31mfailed\x1b[0m: timeout", out)
        self.assertIn("\x1b[32mOK\x1b[0m - 3 of 3", out)
        self.assertEqual((out.count("\x1b[31m"), out.count("\x1b[32m"), out.count("\x1b[1;3")), (1, 1, 0))

    def test_commands_stay_as_they_are(self):
        g = self.load()
        long = "find /var/log -name '*.log-*' -o -name *old*  | sort -rh " + "--option=value " * 12 + "| head"
        md = ("- Check:\n\n    ```bash\n    " + long + "\n      indented **more**\n    ```\n\n"
              "Then:\n\n    " + long + "\n\nfind / -name *log* -o -name *old files* and logs/**/a or b/**/c")
        plain = _strip_ansi(self.render(g, md, width=80))
        self.assertEqual(plain.split("\n").count("    " + long), 2)
        self.assertIn("\n      indented **more**\n", plain)
        for md, want in (("**/var/log is full.** Now", "**/var/log is full.** Now"),
                         ("In **/etc/sssd/**", "In **/etc/sssd/**"),
                         ("**/*.log and logs/**/a", "**/*.log and logs/**/a"), ("**/a.log or **/b.log", "**/a.log or **/b.log")):
            self.assertEqual(_strip_ansi(self.render(g, md, width=100)).strip(), want)
        self.assertNotIn("```", plain)
        self.assertIn("find / -name *log* -o -name *old files* and logs/**/a or b/**/c", " ".join(plain.split()))

    def test_no_trailing_spaces_and_no_slow_links(self):
        g = self.load()
        out = _strip_ansi(self.render(g, "| A | B |\n|---|---|\n| long text | x |\n| y | z |", width=80))
        self.assertEqual(out, "\n".join(l.rstrip() for l in out.split("\n")))
        start = time.monotonic()
        self.render(g, "[a](" * 25000, width=80)
        self.assertLess(time.monotonic() - start, 5)

    def test_table_pipe_inside_code_and_escaped_pipe(self):
        g = self.load()
        md = (
            "| Command | Result |\n"
            "| --- | --- |\n"
            "| `ps aux \\| grep nginx` | ok |\n"
            "| `a | b` | passed |"
        )
        out = _strip_ansi(self.render(g, md, width=80))
        lines = out.split("\n")
        self.assertEqual(4, len(lines))
        self.assertIn("ps aux", lines[2])
        self.assertIn("a | b", lines[3])
        self.assertIn("passed", lines[3])


class GateFixTests(Act0703Base):
    def test_emphasis_boundaries_and_code(self):
        g = self.load()
        for md, want in (("**Use `2**8` bytes**", "Use 2**8 bytes"),
                         ("**Use ``a** b`` here**", "Use a** b here"),
                         ("__Use `x__ y` here__", "Use x__ y here"),
                         ("__init__.py and __bold__", "__init__.py and bold"),
                         ("(__bold__) -**bold**: _(note)_ *(note)*", "(bold) -bold: (note) (note)")):
            self.assertEqual(want, _strip_ansi(self.render(g, md)))
        for text in (r"C:\Logs\**\a and C:\Temp\**\b", "2**3 + 2**4",
                     "**/a.log and /var/log/**", r"C:\*(foo)*\bar", r"C:\_(foo)_\bar",
                     "a__b__c", "a_b_c", "**.log**", "**x/**", "x**a**", "**a**b"):
            self.assertEqual(text, self.render(g, text))

    def test_cron_indented_code_and_nested_lists(self):
        g = self.load()
        for raw in ("    * * * * * /bin/job", "\t* * * * * /bin/job", "* * * * * /bin/job",
                    "  * */2 1,3 JAN MON-FRI /bin/job", "    * **raw**", "\t1. **raw**"):
            md = "Before\n\n" + raw
            self.assertEqual(md, self.render(g, md))
        self.assertEqual("\u2022 parent\n    \u2022 child\n    * * * * * /bin/job",
                         self.render(g, "- parent\n    * child\n    * * * * * /bin/job"))

    def test_inline_triple_backticks_are_not_a_fence(self):
        g = self.load()
        self.assertEqual("`x` ok\n\nH", _strip_ansi(self.render(g, "``` `x` ``` ok\n### H")))

    def test_punctuation_and_single_line_blocks(self):
        g = self.load()
        path = "/long/" + "a" * 80 + ".log"
        for punct in ".,":
            self.assertEqual(path + punct, _strip_ansi(self.render(g, "`" + path + "`" + punct)))
        sp = g["_parse_inline"]("`abcdefghij`,", True)
        self.assertEqual(11, g["_min_word_width"](sp))
        value = "x" * 90
        self.assertEqual("H: " + value, _strip_ansi(self.render(g, "| H |\n|---|\n| " + value + " |")))

    def test_marker_no_color(self):
        with mock.patch.dict(os.environ, {"NO_COLOR": "1"}), mock.patch.object(sys, "stdout", _FakeTTY()):
            g = self.load()
            marker = g["green"]("\n\u23fa ")
            self.assertEqual("\n\u23fa Use `2**8` bytes", marker + self.render(
                g, "**Use `2**8` bytes**", no_color=True, lead=2))

    def test_empty_number_and_header_only_table(self):
        g = self.load()
        self.assertEqual("1. ", self.render(g, "1. "))
        header = "H" * 90
        self.assertEqual(header, self.render(g, "| " + header + " |\n|---|"))

    def test_literal_commands_in_prose_lists_and_tables(self):
        g = self.load()
        commands = [
            r"*.log",
            r"find -name '*.log' -o -name '*.gz'",
            r"find / -name *log* -o -name *old*",
            r"logs/**/a and b/**/c",
            r"**/a.log and /var/log/**",
            r"/var/log/* /var/tmp/*.gz",
            r"printf '%s\n' *.* 2>&1",
            r"2>&1",
            r"awk '{print $1}'",
            r"sed 's/\*//'",
            r"$env:X",
            r"C:\a\*_*\b",
            r"C:\Logs\**\a and C:\Temp\**\b",
            r"C:\*(foo)*\bar",
            r"C:\Users\*\AppData",
            r"Get-Item -Path C:\Temp\*.log",
            r"Get-ChildItem -Filter '*_*.txt'",
            r"\\server\share\**\*.bak",
            r"__init__.py",
            r"python3 -m pkg.__init__",
            r"2**3 + 2**4",
            r"2**8",
            r"echo $((2**3 + 2**4))",
            r"kernel ** versions",
            r"kernel-6.12.** kernel-6.13.**",
            r"rpm -q kernel-6.12.3-1.x86_64",
            r"ls -ld /boot/vmlinuz-6.* /lib/modules/*/",
            r"tar -tf backup-2026-12-28.tar.gz",
            r"grep -E 'a.*b' file_name",
            r"du -sh /var/log/** /tmp/**",
        ]
        for cmd in commands:
            with self.subTest(cmd=cmd):
                self.assertEqual(cmd, self.render(g, cmd))
                self.assertEqual("\u2022 " + cmd, self.render(g, "- " + cmd))
                table = self.render(g, "| Command |\n|---|\n| " + cmd + " |")
                self.assertEqual(cmd, _strip_ansi(table).split("\n", 2)[2])

    def test_gate_openers_under_three_seconds(self):
        g = self.load()
        for pattern, tail in (("**a ", "**a"), ("*(", ")*"), ("[a](", ""), ("[a](", ")")):
            for count in (1, 2000):
                with self.subTest(pattern=pattern, tail=tail, lines=count):
                    line = pattern * (200000 // count // len(pattern)) + tail
                    payload = "\n".join([line] * count)
                    start = time.monotonic()
                    out = self.render(g, payload)
                    self.assertLess(time.monotonic() - start, 3)
                    self.assertTrue(out)


class ContentPreservationAndPerfTests(Act0703Base):
    def test_never_damages_literals_globs_pipes_unclosed(self):
        g = self.load()
        cases = [
            "Code has `* _ # |` literally.",
            "Remove *.log and *.txt files now.",
            "Check *.log, foo*.txt and /var/log/* carefully.",
            "Module __init__ uses snake_case and another_var_name.",
            "Compute 2 * 3 * 4 and 2 ** 3 ** 4.",
            "Run ps aux | grep nginx on the host.",
            "Unclosed **bold stays literal.",
            "Unclosed `code stays literal.",
            "col1 | col2\nval1 | val2",
            "Before\n```bash\necho hi\nstill unclosed",
        ]
        for text in cases:
            with self.subTest(text=text):
                plain = _strip_ansi(self.render(g, text, width=120))
                if text.startswith("Code has"):
                    self.assertEqual("Code has * _ # | literally.", plain)
                else:
                    self.assertEqual(text, plain)

    def test_200kb_normal_and_adversarial_under_one_second(self):
        g = self.load()
        normal_block = (
            "### Section\n"
            "Status is **running** with `systemctl status nginx` and "
            "[docs](https://example.invalid/doc).\n"
            "- bullet item with *.log and snake_case and /var/log/*\n"
            "| svc | st | Used% |\n"
            "| --- | --- | ---: |\n"
            "| nginx | ok | 45% |\n\n"
        )
        big_normal = normal_block * (205000 // len(normal_block) + 1)
        adversarial = [
            big_normal,
            "**a " * 52000,
            "`a " * 70000,
            "*a*b " * 42000,
            "[a " * 70000,
            "a | b | c\n" * 21000,
        ]
        for idx, payload in enumerate(adversarial):
            with self.subTest(case=idx, size=len(payload)):
                t0 = time.monotonic()
                res = self.render(g, payload, width=80)
                dt = time.monotonic() - t0
                self.assertLess(dt, 1.0, "case {0} took {1:.3f}s".format(idx, dt))
                self.assertTrue(len(res) > 0)

    def test_first_line_keeps_clear_of_the_marker(self):
        g = self.load()
        prose = "word " * 60
        first = self.render(g, prose, width=80, lead=2).split("\n")[0]
        self.assertLessEqual(len("* " + first), 80)
        for block in ("| a | b |\n|---|---:|\n| x | 1 |", "- one\n- two", "1. one\n2. two",
                      "```\ncode\n```", "    code", "---"):
            with self.subTest(block=block):
                self.assertTrue(self.render(g, block, width=80, lead=2).startswith("\n"))
        for text in ("Done.", "### Disks\ntext", "a | b", "\ntext"):
            with self.subTest(text=text):
                self.assertEqual(self.render(g, text, width=80, lead=2), self.render(g, text, width=78))


class LoopTests(Act0703Base):
    def setUp(self):
        super().setUp()
        self.g = self.load()
        self.g.update(AUTO=True, NONINTERACTIVE=False, AUTOHEAL=False,
                      _FALLBACK_DIR=str(self.home / "spill"))
        self.log = Path(self.g["AUDIT_PATH"])
        self.err = io.StringIO()
        for redirect in (contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(self.err)):
            redirect.__enter__()
            self.addCleanup(redirect.__exit__, None, None, None)

    @staticmethod
    def plan(*steps):
        return dict(action="plan", requires_host=True, goals=[dict(id="g", description="app.conf")],
                    steps=[dict(id=sid, description=desc, goal_ids=["g"]) for sid, desc in steps])

    def turn(self, replies, answers=(), outputs=(), task="Change app.conf. Ask me before changing it."):
        g = self.g
        session = g["Session"]()
        session.cwd = str(self.home)
        g.update(complete_cancellable=mock.Mock(side_effect=[json.dumps(r) for r in replies]),
                 run_command=mock.Mock(side_effect=(g["CommandResult"](0, stdout=x)
                                                    if isinstance(x, str) else x for x in outputs)),
                 read_tty=mock.Mock(side_effect=answers))
        rc = g["run_turn"](session, task, max_steps=len(replies))
        self.notes = "\n".join(m["content"] for m in session.messages if m["role"] == "user")
        self.commands = [c[0][0] for c in g["run_command"].call_args_list]
        return rc

    ask = dict(action="ask", message="Approve this change?")
    finish = dict(action="finish", message="Finished.")
    change = dict(action="run", step_id="change", command="touch app.conf")
    verify = dict(action="run", step_id="change", command="test -f app.conf", expect_exit_code=0)

    def approval(self):
        return self.plan(("approval", "Ask the user to approve the app.conf change"),
                         ("change", "Change app.conf"))

    def test_gate_seven(self):
        requests = (
            'clean up /var/log, it is 100% full',
            'clean up /var/log, it is 100% full. ask me for approval before you delete anything',
            '/var/log partition is at 100%. find out what is filling it, ask me for approval and then clean it up',
            'free up space on /var/log, the partition is 100% full',
            'clean up the full partition /var/log and ask for my approval first',
            '/var/log partition is at 100%. find out what is filling it, ask me for approval and then clean it up',
            '/var/log is at 100%, please fix it'
        )
        df = dict(action="run", command="df -h /var/log 2>/dev/null")
        change = dict(self.change, command=": > /var/log/big.log")
        for i, task in enumerate(requests):
            with self.subTest(task=task, manual=i == 5):
                self.g["AUTO"] = i != 5
                plan = self.plan(("look", "Inspect /var/log"), ("change", "Clean up /var/log"))
                replies = [plan, df]
                if i in (1, 2, 4):
                    plan["steps"].insert(1, dict(id="ask", kind="ask", description="Get approval", goal_ids=["g"]))
                    replies.append(dict(self.ask, message="Should I truncate /var/log/big.log?"))
                self.assertEqual(0, self.turn(replies + [change, df, self.finish], ["yes"],
                    ["dev 20M 20M 0 100% /var/log", "", "dev 20M 5M 15M 25% /var/log"], task), self.notes)
                self.assertEqual(int(i in (1, 2, 4, 5)), self.g["read_tty"].call_count)
                self.assertEqual(3, len(self.commands))

    def test_gate_generic_approval(self):
        plan = self.approval()
        plan["steps"].insert(1, dict(plan["steps"][0], id="again"))
        q = dict(self.ask, message="Confirm? (yes/no)")
        self.assertEqual(0, self.turn([plan, q, q, self.change, self.finish], ["yes", "n"]))
        self.assertFalse(self.commands)
        self.assertIn("run?", self.g["read_tty"].call_args[0][0])

    def test_gate_manual_decline(self):
        self.g["AUTO"] = False
        self.assertEqual(0, self.turn([self.plan(("change", "Change app.conf")), self.change,
                                      self.finish], ["n"], task="Change app.conf"))
        self.assertEqual(2, self.g["complete_cancellable"].call_count)

    def test_gate_scope(self):
        for first, answer, second in (
                ("Should I delete /var/log/app.log.1?", "yes", "Should I delete all logs?"),
                ("Should I delete /var/log/a.log and /var/log/b.log?", "yes, but only /var/log/a.log",
                 "Should I delete /var/log/b.log?")):
            with self.subTest(second=second):
                self.turn([self.approval(), dict(self.ask, message=first), dict(self.ask, message=second),
                           self.finish], [answer, "no"])
                self.assertEqual(2, self.g["read_tty"].call_count)

    def test_gate_guard(self):
        task = "Clean /var/log and restart nginx; ask me for approval before changing anything"
        plan = self.plan(("change", "Clean /var/log"), ("restart", "Restart nginx"))
        for question, answer in (
                ("Please confirm if /var/log/app is the folder to inspect? (yes/no)", "yes"),
                ("Approve deleting /var/log/a.log and /var/log/b.log?", "yes, but only /var/log/a.log")):
            with self.subTest(question=question):
                q = dict(self.ask, message=question)
                before = [q, plan] if answer == "yes" else [self.approval(), q]
                self.turn(before + [dict(self.change, command="rm /var/log/b.log"), self.finish],
                          [answer, "n"], [""], task)
                self.assertFalse(self.commands)
                self.assertIn(answer, self.notes)
        self.turn([plan, dict(self.ask, message="Should I delete /var/log/a.log?"),
                   self.change, self.verify, dict(action="run", command="systemctl restart nginx"),
                   self.finish], ["yes", "n"], [""] * 3, task)
        self.assertEqual(2, len(self.commands))

    def test_gate_no(self):
        plan = self.plan(("s1", "Get user input on deleting /var/log/app.log"),
                         ("s2", "Delete /var/log/app.log"))
        plan["steps"][0].update(kind="ask", verification="user answers")
        plan["steps"][1].update(verification="file removed")
        for p, q in ((plan, "Do you approve deleting /var/log/app.log?"),
                     (self.plan(("s2", "Delete /var/log/app.log")),
                      "Would you like me to delete /var/log/app.log?")):
            with self.subTest(q=q):
                self.turn([p, dict(self.ask, message=q), dict(action="run", command="rm /var/log/app.log")],
                          ["no"], [""], "Delete /var/log/app.log")
                self.assertFalse(self.commands)
                self.assertEqual(2, self.g["complete_cancellable"].call_count)
        self.turn([plan, dict(self.ask, message="Is this a test server?"), self.finish], ["no"])
        self.assertNotIn("Approval declined", self.notes)

    def test_gate_task(self):
        for task in ("Ask for my approval before cleaning up /var/log", "Ask me before deleting /var/log/app.log"):
            with self.subTest(task=task):
                self.assertTrue(self.g["TaskPlan"](task).task_mutation_intent)

    def test_gate_space(self):
        read, proof = self.g["_space_readings"], self.g["_space_proof"]
        df = "df -h /var/log"
        before = read(df, "dev 20G 19G 1.2G 94% /var/log", "/")
        for cmd, output in (("df -k /var/log", "dev 20000000 18700000 1300000 94% /var/log"),
                            (df, "dev 20G 18G 1.2G 93% /var/log")):
            with self.subTest(cmd=cmd):
                self.assertTrue(proof(dict(space_before=before), read(cmd, output, "/")))
        old = "root 100 90 10 90% /\ndev 100 100 0 100% /var/log"
        with self.subTest("other mount drift"):
            self.assertTrue(proof(dict(space_before=read("df", old, "/"), description="Clean up /var/log"),
                                  read("df", old.replace("90 10", "86 14"), "/")))
        for description in ("Verify /var/log disk usage is below 80% and rsyslog is active",
                            "Verify /var/log disk usage is below 80%", "Verify space and rsyslog"):
            with self.subTest(description=description):
                self.assertFalse(self.g["TaskPlan"].space_check(
                    dict(description=description, kind="host", expected_mutation=False), df))
        plan = self.plan(("look", "Check /var/log"), ("change", "Clean up /var/log"))
        query = dict(action="run", command=df)
        bad = dict(query, expect_contains="missing text")
        self.assertEqual(4, self.turn([plan, query, dict(self.change, command="truncate -s +10M /var/log/app.log"),
                                      bad, self.finish], ["yes"], outputs=["dev 20G 20G 0 100% /var/log", "",
                                      "dev 20G 10G 10G 50% /var/log"], task="Clean up /var/log"))
        # The space was measured, so a text that was there before or a short one is fine: one check, no repeats.
        for text in ("/var/log", "50%"):
            with self.subTest(text=text):
                self.commands.clear()
                self.assertEqual(0, self.turn([plan, query, dict(self.change, command="truncate -s 0 /var/log/app.log"),
                                              dict(query, expect_contains=text), self.finish], ["yes"],
                                              outputs=["dev 20G 20G 0 100% /var/log", "", "dev 20G 10G 10G 50% /var/log"],
                                              task="Clean up /var/log"), self.notes)
                self.assertEqual(3, len(self.commands))

    def test_gate_no_file_growth_proof(self):
        path = self.home / "app.conf"
        path.write_text("mode=old")
        plan = self.plan(("change", "Edit app.conf"))
        edit = dict(action="edit", path=str(path), find="mode=old", replace="mode=larger")
        query = dict(action="run", command="df -h /tmp")
        self.assertEqual(4, self.turn([plan, edit, query, self.finish], ["yes"], outputs=["dev 10G 5G 5G 50% " + str(self.home)],
                                      task="Edit app.conf"), self.notes)
        self.assertIn("VERIFYING", self.notes)

    def test_gate_six(self):
        for unique in (False, True):
            with self.subTest(unique=unique):
                read = dict(action="run", command="df -h /var/log")
                replies = [self.plan(("look", "Check /var/log"), ("cleanup", "Clean up /var/log")), read]
                full = "dev 20G 20G 0 100% /var/log"
                for i in range(10):
                    cmd = ("journalctl --vacuum-size=%dM" % (i+1) if unique else
                           ("journalctl --rotate" if i % 2 else "journalctl --vacuum-size=1M"))
                    replies.extend([dict(action="run", command=cmd), read])
                self.turn(replies, ["yes"]*10, [full]+["Freed 0B", full]*10, "Clean up /var/log")
                if unique:
                    self.assertEqual(len(self.commands), 13)
                    self.assertIn("six changes", self.log.read_text().splitlines()[-1])
                else:
                    self.assertLess(len(self.commands), 13)
                self.assertLess(self.g["complete_cancellable"].call_count, len(replies))

    def test_gate_normal_proof(self):
        self.assertEqual(0, self.turn([self.plan(("s1", "Mount /dev/sdb1 at /mnt/data")),
                            dict(action="run", command="mount /dev/sdb1 /mnt/data", risk="mutating"),
                            dict(action="run", step_id="s1", command="df -h /mnt/data", expect_contains="/mnt/data"),
                            self.finish], ["yes"], ["", "dev 20G 10G 10G 50% /mnt/data"],
                            "Mount /dev/sdb1 at /mnt/data and verify it is mounted"), self.notes)

    def test_gate_job_proof(self):
        job = dict(id=1, pid=42, cmd="mount /dev/sdb1 /mnt/data", step_id="s1")
        self.g.update(launch_background=mock.Mock(return_value=(job, "")), _find_job=lambda _: job,
                      wait_for_job=mock.Mock(return_value=(dict(cancelled=False, state="exited",
                          exit_code=0, timed_out=False, duration=30, output=""), "")))
        plan = self.plan(("s1", "Mount /dev/sdb1 at /mnt/data"))
        wait = dict(action="wait_job", job_id=1, step_id="s1", verify_command="df -h /mnt/data",
                    expect_contains="/mnt/data")
        self.assertEqual(0, self.turn([plan, dict(action="run", command=job["cmd"], background=True),
                                      wait, self.finish], ["yes"], ["dev 20G 10G 10G 50% /mnt/data"],
                                     "Mount /dev/sdb1 at /mnt/data and verify it is mounted"), self.notes)

    def test_gate_conditional(self):
        self.assertEqual(0, self.turn([self.plan(("inspect", "Check /var/log"), ("cleanup", "Clean up old logs")),
                    dict(action="run", command="df -h /var/log"),
                    dict(self.finish, message="Nothing was changed: /var/log is only 10% full.")],
                    outputs=["dev 10G 1G 9G 10% /var/log"], task="Check /var/log and clean up old logs if needed"))

    def test_gate_poll(self):
        self.g.update(_find_job=lambda _: dict(id=1, cmd="touch app.conf", step_id="s1"),
                      wait_for_job=mock.Mock(return_value=(dict(cancelled=False, state="running",
                          exit_code=None, timed_out=True, duration=30, output=""), "")))
        poll = dict(action="wait_job", job_id=1, step_id="s1", timeout=30)
        self.turn([self.plan(("s1", "Change app.conf"))] + [poll]*9)
        self.assertEqual(9, self.g["wait_for_job"].call_count)
        self.assertNotIn("No progress", self.notes)

    def test_gate_double_ask(self):
        for descriptions in [("Ask user approval to clean /var/log/a.log", "Confirm to proceed with /var/log/a.log"),
                             ("Ask user for approval to delete old logs and truncate app.log",)]:
            with self.subTest(descriptions=descriptions):
                plan = self.approval()
                plan["steps"][:1] = [dict(id="ask%d"%i, kind="ask", description=d, verification="user approves",
                                          goal_ids=["g"]) for i,d in enumerate(descriptions)]
                q = dict(self.ask, message="Should I delete old logs and truncate app.log?")
                self.assertEqual(0, self.turn([plan]+[q]*len(descriptions)+[self.change,self.verify,self.finish],
                                              ["yes"], ["", ""]), self.notes)
                self.assertEqual(1, self.g["read_tty"].call_count)

    def test_gate_short_and_alternate(self):
        g = self.g
        g["emit_event"]("original")
        write = os.write
        def short(fd, data):
            return write(fd, data[:50] if os.fstat(fd).st_ino == self.log.stat().st_ino else data)
        with mock.patch.dict(g, {"_same_filesystem": lambda a, b: False}):
            with mock.patch.object(os, "write", side_effect=short):
                with self.subTest("short"):
                    self.assertTrue(g["_audit_change"]("touch marker", "mutating", "auto"))
            def full(fd, data):
                if os.fstat(fd).st_ino == self.log.stat().st_ino:
                    raise OSError(errno.ENOSPC, "full")
                return write(fd, data)
            with mock.patch.object(os, "write", side_effect=full):
                g["emit_event"]("queued")
            with mock.patch.dict(g, AUDIT_PATH=str(self.home / "other.jsonl")):
                self.assertTrue(g["_audit_change"]("touch marker", "mutating", "auto"))

    def test_gate_redirects(self):
        read = self.g["_space_readings"]
        for cmd, output in (("df -h /var/log 2>/dev/null", "dev 20G 20G 0 100% /var/log"),
                            ("du -sh /var/log 2>/dev/null", "20G /var/log"),
                            ("df -h /var/log 2>&1", "dev 20G 20G 0 100% /var/log"),
                            ("df -h /var/log", "/dev/mapper/rhel_server01-var_log\n 20G 20G 0 100% /var/log")):
            with self.subTest(cmd=cmd):
                self.assertTrue(read(cmd, output, "/"))
        old = read("df -h /var/log", "dev 20G 20G 0 100% /var/log", "/")
        new = read("df -h /var/log", "dev 20G 10G 10G 50% /var/log", "/")
        cmd = "rm -f /var/log/big.log && echo ok > /tmp/done"
        files = self.g["_space_files"](cmd, "/")
        files["/tmp/done"] = (42, 7, 10)
        self.assertEqual("", self.g["_space_proof"](dict(space_before=old, space_files=files), new))

    def test_gate_compress(self):
        for tool, flag in (("gzip", "-9"), ("bzip2", "-v"), ("xz", "-r")):
            with self.subTest(tool=tool):
                self.assertEqual("mutating", self.g["classify"](tool + " " + flag + " /var/log/app.log.1")[0])
                for read in ("-t", "-c", "-l", "--help", "--version"):
                    self.assertNotEqual("mutating", self.g["classify"](tool + " " + read)[0])

    def test_gate_decline(self):
        for stalls in (0, 7):
            with self.subTest(stalls=stalls):
                plan = self.plan(("look", "Check logs"), ("change", "Clean /var/log"))
                replies = [plan, dict(action="run", command="ls /var/log")] + [self.finish]*stalls
                replies += [dict(self.change, command="rm /var/log/a.log"), self.finish]
                self.assertEqual(0, self.turn(replies, ["n"], ["a.log"], "Clean /var/log. Ask me before changing it."))
                self.assertEqual(len(replies)-1, self.g["complete_cancellable"].call_count)
                self.assertIn("a.log", self.log.read_text().splitlines()[-1])

    def test_distinct_read_intents(self):
        signature = self.g["command_intent"]
        for left, right in (
                ("df -h /var/log", "df -i /var/log"),
                ("grep 'one two' app.conf", "grep 'one  two' app.conf"),
                ("du --max-depth=1 /var", "du --max-depth=2 /var"),
                ("du -sh /var", "du -sh /var/log"),
                ("ls -la /var", "ls -ltr /var"),
                ("find /var -empty", "find /var -readable"),
                ("find /var -mtime 1", "find /var -mmin 1"),
                ("ps -ef", "ps -eF"), ("ss -ltn", "ss -lun"),
                ("ip -4 route show", "ip -6 route show"),
                ("ip addr show", "ip link show"),
                ("systemctl status demo", "systemctl is-active demo"),
                ("journalctl -k", "journalctl --disk-usage"),
                ("journalctl -u demo -n 10", "journalctl -u other -n 10"),
                ("rpm -qi demo", "rpm -ql demo"),
                ("dnf list demo", "dnf info demo"),
                ("podman logs demo", "podman inspect demo"),
                ("podman ps", "podman ps -a"),
                ("du -ah /var | head -10", "du -ah /var | head -20"),
                ("ls /var; df -h", "ls /var; df -i")):
            self.assertNotEqual(signature(left), signature(right), (left, right))
        self.assertEqual(signature("ping -c 1 sitea"), signature("ping -c 2 sitea"))

    def test_content_only(self):
        content = self.g["_content_reads"]
        cwd = str(self.home)
        (self.home / "logs").mkdir()
        for tool in ("df", "du", "ls", "find", "stat", "findmnt", "wc -c", "lsof", "file"):
            self.assertFalse(content(tool + " ./app.conf", cwd), tool)
        for tool in ("cat", "head", "tail", "less", "sed -n 1p", "awk '1'", "grep x"):
            self.assertFalse(content(tool + " ./logs", cwd), tool)
            self.assertTrue(content(tool + " ./app.conf", cwd), tool)
        self.assertEqual(content("cat app.conf", cwd),
                         content('python -c "print(open(\'./app.conf\').read())"', cwd))
        tools = ["df -h", "du -ah", "ls -la", "find", "findmnt", "df -i"]
        cmds = [tool + " /var/log" for tool in tools]
        plan = self.plan(("look", "Inspect /var/log"))
        replies = [dict(action="run", command=c) for c in cmds + [cmds[2]]]
        self.assertEqual(0, self.turn([plan] + replies + [self.finish],
                                      outputs=list("abcdef"), task="Inspect /var/log"), self.notes)
        self.assertEqual(cmds, self.commands)
        self.assertIn("already in obs-003, use it", self.notes)
        self.assertIn("Next step: Return a finish", self.notes)

    def test_content_views(self):
        for tool in ("grep {}", "head -{}", "tail -n {}", "sed -n {}p"):
            plan = self.plan(("look", "Inspect app.conf"))
            cmds = [tool.format(n) + " ./app.conf" for n in (1, 2)]
            replies = [dict(action="run", command=c) for c in cmds + [cmds[0]]]
            self.assertEqual(0, self.turn([plan] + replies + [self.finish],
                                          outputs=["one", "two"], task="Read app.conf"))
            self.assertEqual(cmds, self.commands)
        plan = self.plan(("change", "Change app.conf"))
        reads = [dict(action="run", command=c) for c in
                 ("cat ./app.conf", "less app.conf", "stat ./app.conf", "wc -c ./app.conf")]
        self.turn([plan] + reads, outputs=["one", "two", "three"], task="Change app.conf")
        self.assertEqual(["cat ./app.conf", "stat ./app.conf", "wc -c ./app.conf"], self.commands)
        self.assertIn("already in obs-001, use it", self.notes)

    def test_diagnostic_compounds(self):
        for cmd in (
                "grep -rn 'var/log' /etc/logrotate.conf /etc/logrotate.d/ 2>/dev/null; echo '---'; ls -la /var/log/app/",
                "journalctl --disk-usage; ls -la /var/log/app; ls -la /var/log/messages*; "
                "(command -v lsof >/dev/null && lsof +L1 /var/log 2>/dev/null) || true",
                "ls /etc/logrotate.conf /etc/logrotate.d/ && logrotate -d /etc/logrotate.conf 2>&1 | tail -40; echo LR_DONE",
                "du -ah /var/log 2>/dev/null | sort -rh | head -n 20; echo ---; journalctl --disk-usage",
                "stat -c '%s %n' /var/log/* /var/log/.[!.]* 2>/dev/null | sort -rn | head -15",
                "(df -h /var/log; du -x -d 1 /var/log) | head", "logrotate --debug /etc/logrotate.conf",
                "(stat /var/log/*.log 2>&1) | head"):
            self.assertEqual("safe", self.g["classify"](cmd)[0], cmd)
            self.assertFalse(self.g["_writes_file"](cmd), cmd)
        for cmd in ("logrotate -d -f conf", "logrotate --debug --force conf", "logrotate -d -l out conf",
                    "logrotate -d $flags", "(ls; touch marker)", "(ls && rm x) || true",
                    "ls | xargs stat", "find /var -exec touch {} +", "stat /var/* >out",
                    "stat /var/*$(id)", "ls | (command echo test)", "(ls; ls >out)"):
            risk = self.g["classify"](cmd)[0]
            self.assertFalse(self.g["_proven_read"](risk, cmd), cmd)
        self.assertTrue(self.g["synthetic_verification_reason"]("( echo verified-ok )", "verified-ok"))
        for cmd in ("journalctl --vacuum-size=1M", "(ls; rm -rf /tmp/demo)", "ls | xargs rm"):
            self.assertTrue(self.g["needs_confirm"](self.g["classify"](cmd)[0], cmd), cmd)

    def test_opaque_inspection_still_prompts(self):
        self.g.update(AUTO=False, review_command=mock.Mock(side_effect=lambda cmd, *_: ("run", cmd)))
        plan = self.plan(("change", "Change app.conf"))
        look = dict(self.change, command="vendor-query app.conf", risk="safe")
        change = dict(self.change, command="vendor-apply app.conf", risk="mutating")
        self.assertEqual(0, self.turn([plan, look, change, self.verify, self.finish],
                                      outputs=["report", "", ""], task="Change app.conf"), self.notes)
        self.assertEqual(2, self.g["review_command"].call_count)
        self.assertIn("status: pending", self.notes)
        self.assertIn("obs-002 recorded for step change", self.notes)

    def cleanup_sequence(self, fixture=None):
        # The scripted executor never interprets a proposal. Only the sixth
        # response removes our own fixture, by its known private path.
        cmds = ["df -h /var/log", "du -ah /var/log", "find /var/log -type f",
                "journalctl --vacuum-size=1M", "du -ah /var/log",
                "rm /var/log/app.log.1", "df -h /var/log"]
        plan = self.plan(("look", "Check /var/log"), ("change", "Clean up /var/log"))
        def responses():
            for i, output in enumerate(["", "20M /var/log", "/var/log/app.log.1",
                                        "Freed 0B", "20M /var/log", "", ""]):
                if fixture:
                    if i == 5:
                        fixture.unlink()
                    fs = os.statvfs(str(fixture.parent))
                    self.assertEqual(i < 5, fs.f_bavail == 0)
                if i in (0, 6):
                    free = fs.f_bavail * fs.f_frsize // 1024 if fixture else (20480 if i else 0)
                    output = "tmpfs 20480K {}K {}K {}% /var/log".format(
                        20480 - free, free, 0 if free else 100)
                yield self.g["CommandResult"](0, stdout=output)
        replies = [dict(action="run", command=c, risk="safe") for c in cmds]
        self.assertEqual(0, self.turn([plan] + replies + [self.finish], ["yes", "yes"],
                                      responses(), task="Clean up /var/log"), self.notes)
        self.assertEqual(cmds, self.commands)
        self.assertIn("Inspection obs-005", self.notes)
        self.assertNotRegex(self.notes, r"BLOCKED|REJECTED|Verification attempt|No space was freed")

    def test_retry_after_vacuum(self):
        self.cleanup_sequence()

    def test_inspections_never_spend_proof_attempts(self):
        plan = self.plan(("look", "Check disk usage"), ("change", "Clean up /var/log"))
        cmds = ["df -h /var/log", "du -sh /var/log", "journalctl --vacuum-size=1M",
                "du -sh /var/log", "find /var/log", "ls /var/log", "stat /var/log",
                "df -h /var/log", "rm /var/log/app.log.1", "df -h /var/log"]
        before = "tmpfs 20M 20M 0 100% /var/log"
        outputs = [before, "20M /var/log", "", "19M /var/log",
                   self.g["CommandResult"](1), "files", "stats", before, "", "tmpfs 20M 10M 10M 50% /var/log"]
        replies = [dict(action="run", command=c) for c in cmds]
        self.assertEqual(0, self.turn([plan] + replies + [self.finish], ["yes", "yes"],
                                      outputs, task="Clean up /var/log"), self.notes)
        self.assertEqual(cmds, self.commands)
        self.assertIn("No space was freed", self.notes)
        self.assertNotIn("attempt 2/", self.notes)

    def test_unset_optional_fields(self):
        normalize = self.g["normalize_step"]
        for code in (None, ""):
            read = dict(action="run", step_id=None, command="pwd", risk=None, reason=None,
                        expect_exit_code=code, expect_contains=None, background=None,
                        thought=None, verify_command=None, job_id=None)
            self.assertEqual(normalize(dict(action="run", command="pwd")), normalize(read))
            plan = dict(action="plan", goals=None, requires_host=True, next_action=read,
                        steps=[dict(id="look", description="Check path", goal_ids=None,
                                    kind=None, verification=None)])
            self.assertEqual(0, self.turn([plan, self.finish], outputs=["here"], task="Check path"))
        for code in (300, "abc", True, False, -1, 0.0, "0"):
            self.assertIn("integer", normalize(dict(self.verify, expect_exit_code=code))["schema_error"])
        self.assertEqual(0, normalize(self.verify)["expect_exit_code"])
        self.assertEqual(300, normalize(dict(action="wait_job", job_id=1, timeout=None))["wait_timeout"])
        self.assertTrue(normalize(dict(action="write", path="a", content=None))["schema_error"])

    def test_grouped_batch_order(self):
        plan = self.plan(("look", "Check time and directory"), ("more", "Read kernel"),
                         ("change", "Truncate the largest active log"))
        items = [dict(step_id="look", command="pwd", expect_exit_code=None),
                 dict(step_id="look", command="date"), dict(step_id="more", command="uname -r")]
        for bad in ([items[0], dict(items[1], step_id="change")],
                    items + [items[0]], items + [dict(command="id", step_id="change")],
                    [items[0], dict(items[1], command="touch app.conf")],
                    [items[0], dict(items[1], expect_exit_code=True)]):
            self.assertEqual(4, self.turn([plan, dict(action="batch", commands=bad)],
                                          task="Truncate a log"))
            self.assertFalse(self.commands)
        self.assertEqual(0, self.turn([plan, dict(action="batch", commands=items),
                                      self.change, self.verify, self.finish],
                                     outputs=["here", "now", "version", "", ""], task="Truncate a log"))
        self.assertCountEqual([i["command"] for i in items], self.commands[:3])

    def test_failed_sibling_blocks_change(self):
        plan = self.plan(("look", "Check time and directory"), ("change", "Change app.conf"))
        batch = dict(action="batch", commands=[dict(step_id="look", command=cmd)
                                              for cmd in ("date", "pwd")])
        self.assertEqual(4, self.turn([plan, batch, self.change], task="Change app.conf",
                                      outputs=["now", self.g["CommandResult"](1)]))
        self.assertEqual(2, len(self.commands))
        self.assertIn("run in order", self.notes)

    def test_cleanup_vocabulary(self):
        for text in ("Clean up old logs in /var/log", "Clean /var/log", "Free up space on /var/log",
                     "Free space by removing rotated logs", "Truncate the largest active log",
                     "Purge old journal files", "Vacuum the systemd journal", "Force log rotation",
                     "Compress old logs", "Empty the log file", "Reclaim space", "Perform the cleanup",
                     "Reduce /var/log usage below 80%"):
            plan = self.g["TaskPlan"](text)
            self.assertTrue(plan.task_mutation_intent, text)
            self.assertTrue(plan.declare(self.plan(("change", text)))[0], text)
            plan.add_evidence(plan.steps[0], "command", False, "read")
            self.assertFalse(plan.is_complete(), text)
        for text in ("Identify which logs are safe to delete", "List files that can be removed",
                     "Check whether log rotation works", "Find what is filling /var/log"):
            self.assertFalse(self.g["step_mutation_intent"](text), text)
        for text in ("Ask the user for approval to delete the files", "Request approval before cleanup",
                     "Get confirmation"):
            self.assertTrue(self.g["_ask_description"](text), text)
            self.assertFalse(self.g["step_mutation_intent"](text), text)

    def test_mixed_approval_and_reasks(self):
        mixed = self.plan(("change", "Propose cleanup, ask for approval, then delete"))
        proposal = dict(action="ask", message="I would delete A, B, C - do you approve?")
        retry = dict(action="ask", message="  i WOULD   delete A, B, C - do you approve!")
        for plan in (mixed, self.approval()):
            for answer in ("yes", "y", "ok", "go ahead"):
                self.assertEqual(0, self.turn([plan, proposal, retry, proposal, self.finish,
                                               self.change, self.verify, self.finish],
                                              [answer], ["", ""]), self.notes)
                self.assertEqual(1, self.g["read_tty"].call_count)
                self.assertIn("approves everything proposed", self.notes)
                self.assertIn("Already approved", self.notes)
                self.assertIn("FINISH REJECTED", self.notes)
                self.assertEqual(2, len(self.commands))
        new = dict(action="ask", message="May I also delete D?")
        self.assertEqual(0, self.turn([mixed, proposal, new, self.finish], ["yes", "no"]))
        self.assertEqual(2, self.g["read_tty"].call_count)
        self.assertIn("Approval declined", self.notes)
        self.assertEqual(0, self.turn([mixed, proposal, self.change], ["no"]))
        self.assertFalse(self.commands)
        self.assertIn("Approval declined", self.notes)

    def test_no_change_requires_explanation_and_evidence(self):
        plan = self.plan(("look", "Find what fills /var/log"), ("consent", "Get confirmation"),
                         ("change", "Clean /var/log"))
        reason = dict(action="finish", message="Nothing was changed: No old logs remain.")
        task = "Clean up /var/log and ask for my approval first"
        read = dict(action="run", command="ls /var/log")
        self.assertEqual(4, self.turn([plan, reason], task=task))
        failure = dict(action="finish", message="Nothing was changed: Permission denied.")
        self.assertEqual(4, self.turn([plan, read, failure], outputs=["files"], task=task))
        self.assertEqual(0, self.turn([plan, read, self.ask, self.finish, reason],
                                      ["yes"], ["no files"], task=task))
        self.assertIn("FINISH REJECTED", self.notes)
        self.assertIn(reason["message"], self.log.read_text().splitlines()[-1])
        self.assertEqual(4, self.turn([plan, read, self.ask, self.change, reason],
                                      ["yes"], ["files", ""], task=task))

    def check_cleanup_proof(self, before, after):
        task = "Clean up /var/log"
        read = dict(action="run", command="df -h /var/log", step_id="look", expect_exit_code=None)
        change = dict(self.change, command=": > /var/log/big.log")
        for sid in ("look", "change", "proof", None):
            plan = self.plan(("look", "Check disk usage"), ("change", "Clean /var/log"),
                             ("proof", "Verify free space on /var/log"))
            replies = [plan, read, change, dict(read, step_id=sid), self.finish]
            self.assertEqual(0, self.turn(replies, outputs=[before, "", after], task=task), self.notes)
            self.assertEqual([read["command"], change["command"], read["command"]], self.commands)

    def test_one_space_proof(self):
        self.check_cleanup_proof("tmpfs 1G 1G 0 100% /var/log", "tmpfs 1G 700M 324M 69% /var/log")

    def test_private_full_tmpfs(self):
        import shutil
        import subprocess
        if not all(shutil.which(x) for x in ("mount", "unshare")):
            self.skipTest("mount namespaces unavailable")
        result = subprocess.run(["unshare", "-Urnm", "--propagation", "private",
                                 sys.executable, __file__, "--tmpfs-readings"],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        if result.returncode == 77 or result.stderr.startswith("unshare:"):
            self.skipTest("private tmpfs unavailable")
        self.assertEqual(0, result.returncode, result.stderr)
        self.check_cleanup_proof(*json.loads(result.stdout))
        retry = subprocess.run(result.args[:-1] + ["--tmpfs-cleanup"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, universal_newlines=True)
        self.assertEqual(0, retry.returncode, retry.stderr)

    def test_stalls_mix_and_recover(self):
        plan = self.plan(("change", "Change app.conf"))
        read = dict(action="run", command="pwd")
        bad = dict(read, expect_exit_code=300)
        pattern = [bad, read, read, self.finish]
        task = "Change app.conf"
        self.assertEqual(0, self.turn([plan] + pattern + [self.change, self.verify, self.finish],
                                      outputs=["here", "", ""], task=task))
        self.assertEqual(1, self.notes.count("No progress. Next step only:"))
        self.assertIn("Make the change for change", self.notes)
        self.assertEqual(4, self.turn([plan] + pattern * 2 + [self.change], outputs=["here"], task=task))
        self.assertEqual(9, self.g["complete_cancellable"].call_count)
        self.assertEqual(1, self.notes.count("No progress. Next step only:"))
        self.assertIn("Type :model", self.log.read_text().splitlines()[-1])

    def test_inference(self):
        for text in ("Ask the user to approve the app.conf change", "Wait for my OK",
                     "Get operator input", "Ask me for confirmation", "Obtain permission",
                     "Wait for the user's go-ahead",
                     "Ask the user for approval for the change: delete the old logs and truncate app.log"):
            self.assertTrue(self.g["_ask_description"](text), text)
        for text in ("Approve the package in the store", "Ask the DNS server",
                     "Ask for approval and then edit app.conf", "Read user input file",
                     "Ask for approval and delete the old logs",
                     "Ask for approval to delete the old logs and then delete them"):
            self.assertFalse(self.g["_ask_description"](text), text)
        for text in ("ask me before editing", "ask for my approval", "ask for permission",
                     "ask for confirmation", "wait for my ok", "wait for my go",
                     "don't change anything without my ok"):
            self.assertTrue(self.g["_approval_requested"](text), text)
        for text in ("do not ask me before editing", "change it without asking me"):
            self.assertFalse(self.g["_approval_requested"](text))

    def test_approval_and_forced_question(self):
        for answer, action in zip(("y", "yes", "ok", "approved", "okay", "yes please"),
                                  (self.ask, self.change, dict(action="run", command="cat approval.txt"),
                                   dict(action="write", path="test", content="abc"),
                                   dict(action="wait_job", job_id=1),
                                   dict(action="batch", commands=[dict(command="date"), dict(command="pwd")]))):
            rc = self.turn([self.approval(), action, self.change, self.verify, self.finish],
                           [answer], ["", ""])
            self.assertEqual(0, rc, self.notes)
            self.assertEqual(["touch app.conf", "test -f app.conf"], self.commands)
            self.assertIn("Go on with step change", self.notes)
            self.assertIn("Auto mode: on", self.notes)
        self.assertIn('"evidence_kind": "user_answer"', self.log.read_text())

    def test_only_a_proposal_is_approved(self):
        for text in ("Delete the old logs?", "Shall I truncate app.log?", "Is it ok to delete /tmp/a.log?",
                     "The disk is full. May I delete the old logs?", "Do you want me to restart httpd?"):
            self.assertTrue(self.g["_proposes_change"](text), text)
        for text in ("Do you wish me to update marker.txt?", "I will delete /tmp/old.log. Is that fine?",
                     "I will delete /tmp/old.log. Does that work for you?"):
            self.assertTrue(self.g["_proposes_change"](text), text)
        self.assertFalse(self.g["_proposes_change"]("Check complete. The update is pending. Is marker.txt empty?"))
        for text in ("Is marker.txt empty?", "Does the log need a restart to rotate?", "Which name?", "Proceed?"):
            self.assertFalse(self.g["_proposes_change"](text), text)
        # A yes to a plain question leaves the change unapproved.
        self.turn([self.plan(("change", "Update app.conf")), dict(self.ask, message="Is app.conf empty?"),
                   self.change, self.finish], ["yes", "no"], task="Update app.conf. Ask me first.")
        self.assertEqual([], self.commands)
        # A no to "Proceed?" is respected without an approval rule in the task.
        self.assertEqual(0, self.turn([self.plan(("change", "Update app.conf")), dict(self.ask, message="Proceed?"),
                                       self.change, self.verify, self.finish], ["no"], task="Update app.conf"))
        self.assertEqual([], self.commands)
        self.assertIn("Approval declined", self.notes)

    def test_reading_an_archive_is_no_change(self):
        def kind(command):
            return self.g["_mutating_reason"]([command])
        for command in ("gzip --test a.gz", "gzip -tv a.gz", "gzip -dc a.gz", "xz --list a.xz"):
            self.assertFalse(kind(command), command)
        for command in ("gzip a.log", "gzip -9 a.log", "gzip -S --test a.log", "gzip --suffix --test a.log", "xz -S .old a.log"):
            self.assertTrue(kind(command), command)

    def test_declined(self):
        for answers in (["n"], ["no"], ["stop"], [""], [EOFError()], ["later", "maybe"]):
            rc = self.turn([self.approval(), self.ask, self.change, self.finish], answers)
            self.assertEqual(0, rc, self.notes)
            self.assertEqual([], self.commands)
            self.assertIn("Approval declined", self.notes)
            self.assertIn("Approval declined", self.log.read_text().splitlines()[-1])
        self.assertIn("later", self.notes)
        self.assertIn("yes or no?", self.g["read_tty"].call_args[0][0])

    def test_input_and_noninteractive(self):
        plan = self.plan(("pick", "Which name?"))
        plan["steps"][0]["kind"] = "ask"
        self.assertEqual(0, self.turn([plan, dict(self.ask, message="Which name?"), self.finish], ["blue"], task="Pick a name"))
        self.assertIn("blue", self.notes)
        self.g["NONINTERACTIVE"] = True
        self.assertEqual(4, self.turn([self.approval(), self.change]))
        self.g["complete_cancellable"].assert_called_once()
        self.g["read_tty"].assert_not_called()

    def test_guard_and_danger(self):
        plan = self.plan(("change", "Change app.conf"))
        self.g["PREAPPROVED"] = self.g["compile_preapproved"](["touch app.conf"])[0]
        self.assertEqual(0, self.turn([plan, self.change, self.finish], ["n"]))
        self.assertFalse(self.commands)
        danger = dict(self.change, command="passwd root")
        self.turn([self.approval(), self.ask, danger], ["yes", "no"])
        self.assertEqual(2, self.g["read_tty"].call_count)
        self.assertFalse(self.commands)

    def test_space_loop_and_extra_checks(self):
        before = "tmpfs 1G 1G 0 100% /mnt"
        after = "tmpfs 1G 800M 224M 79% /mnt"
        plan = self.plan(("look", "Find what fills /mnt"), ("change", "Clean up big.log on /mnt"))
        read = dict(action="run", command="df -h /mnt")
        change = dict(self.change, command=": > /mnt/big.log")
        rc = self.turn([plan, read, change, read, read, dict(action="run", command="pwd"),
                        dict(action="run", step_id="look", command="date"), self.finish],
                       outputs=[before, "", before, after, "here", "now"], task="Clean up /mnt")
        self.assertEqual(0, rc, self.notes)
        self.assertEqual(6, len(self.commands))
        self.assertIn("lsof +L1", self.notes)
        self.assertIn("COMPLETE", self.notes)

    def test_verification_repeat(self):
        plan = self.plan(("change", "Change app.conf"))
        read = dict(action="run", command="cat ./app.conf")
        result = "app.conf now contains mode=new"
        rc = self.turn([plan, self.change, read, dict(read, expect_contains="mode=new"), self.finish],
                       outputs=["", result, result], task="Change app.conf")
        self.assertEqual(0, rc, self.notes)
        self.assertEqual(3, len(self.commands))

    def test_readings(self):
        for tool, old, new in (("du -sh /mnt", "1G /mnt", "200M /mnt"),
                               ("journalctl --disk-usage", "Journals take up 1.2G in the file system.",
                                "Journals take up 1.1G in the file system.")):
            read = self.g["_space_readings"]
            step = dict(space_before=read(tool, old, "/"))
            self.assertTrue(step["space_before"])
            self.assertIsNone(self.g["_space_proof"](step, read(tool, new, "/")))
        for text in ("Clean up", "Free disk space", "Vacuum journals", "Purge files", "Rotate logs"):
            self.assertTrue(self.g["step_mutation_intent"](text))
        self.assertFalse(self.g["step_mutation_intent"]("Check what fills the disk"))
        mount = str(self.home)
        values = read("df -h " + mount, "tmpfs 10G 5G 5G 50% " + mount, "/")
        self.assertIsNone(self.g["_space_proof"]({}, values))
        path = self.home / "log"
        path.write_text("before")
        step = dict(space_files=self.g["_space_files"]("rm log", mount))
        path.write_text("larger text")
        self.assertIsNone(self.g["_space_proof"](step, values))
        path.write_text("x")
        self.assertEqual("", self.g["_space_proof"](step, values))
        # Several mounts and none named: nothing grew, so nothing was freed.
        many = {("df", "/dev/a", "/"): (5, 9, 1), ("df", "/dev/b", "/var"): (7, 9, 1)}
        self.assertIn("No space was freed", self.g["_space_proof"](
            dict(description="Free disk space", space_before=dict(many)), many))
        self.assertIsNone(self.g["_space_proof"](
            dict(description="Free disk space", space_before=dict(many)), {**many, ("df", "/dev/b", "/var"): (90, 1, 1)}))
        # A deleted log frees nothing while a program still has it open.
        listdir = os.listdir
        mine = mock.patch.object(os, "listdir", side_effect=lambda p: [str(os.getpid())] if p == "/proc" else listdir(p))
        full = dict(step, space_before=values)
        with path.open(), mine:
            path.unlink()
            self.assertIsNone(self.g["_space_proof"](step, values))
            self.assertIn("No space was freed", self.g["_space_proof"](full, values))
        with mine:
            self.assertEqual("", self.g["_space_proof"](full, values))
        with mock.patch.object(os, "listdir", side_effect=PermissionError):
            self.assertIn("No space was freed", self.g["_space_proof"](full, values))

    def test_edit_repro(self):
        target = self.home / "app.conf"
        target.write_text("mode=old\n")
        plan = self.approval()
        plan["steps"].insert(0, dict(id="check", description="Read app.conf", goal_ids=["g"]))
        read = dict(action="run", step_id="check", command="cat ./app.conf")
        edit = dict(action="edit", path=str(target), step_id="change", find="mode=old", replace="mode=new")
        verify = dict(read, step_id="change", expect_contains="mode=new")
        self.assertEqual(0, self.turn([plan, read, self.ask, edit, verify, self.finish],
                                      ["yes"], ["mode=old", "mode=new"]), self.notes)
        self.assertEqual("mode=new\n", target.read_text())

    def test_fallback_repair_partial_merge_and_corruption(self):
        g = self.g
        g["_check_audit"]()
        self.log.write_bytes(b'{"broken":')
        spill = Path(g["_FALLBACK_DIR"]) / ("audit-" + g["sha256_text"](str(self.log))[:12] + ".jsonl")
        write = os.write
        def quota(fd, data):
            if os.fstat(fd).st_ino == self.log.stat().st_ino:
                raise OSError(errno.EDQUOT, "full")
            return write(fd, data)
        with mock.patch.dict(g, {"_same_filesystem": lambda a, b: False}):
            with mock.patch.object(os, "write", side_effect=quota):
                g["emit_event"]("queued")
            data = spill.read_bytes()
            g["_AUDIT_TIPS"].clear()
            spill.write_bytes(data.replace(b"queued", b"edited"))
            self.assertFalse(g["_audit_change"]("touch marker", "mutating", "auto"))
            self.assertEqual(b'{"broken":', self.log.read_bytes())
            spill.write_bytes(data)
            with self.log.open("ab") as stream:
                stream.write(b"\n{")
            g["_check_audit"]()
            self.assertFalse(spill.exists(), self.err.getvalue())
            lines = self.log.read_bytes().splitlines(True)
            self.assertEqual(["audit_repaired", "audit_fallback", "queued"],
                             [json.loads(row)["event"] for row in lines[1:]])
            for i, line in enumerate(lines[1:]):
                self.assertEqual(hashlib.sha256(lines[i]).hexdigest(), json.loads(line)["prev_sha256"])

    def test_disk_errors_stay_local(self):
        g = self.g
        full = OSError(errno.ENOSPC, "full")
        with mock.patch.object(tempfile, "mkstemp", side_effect=full):
            self.assertFalse(g["write_result_file"](str(self.home / "result"), {}))
        self.assertIn("ACT-SPACE", self.err.getvalue())
        g["_check_audit"]()
        with mock.patch.object(os, "write", side_effect=OSError(errno.EIO, "io")):
            self.assertFalse(g["_audit_change"]("touch marker", "mutating", "auto"))
        self.assertFalse(Path(g["_FALLBACK_DIR"]).exists())

    def test_torn_and_short(self):
        g = self.g
        g["emit_event"]("original")
        saved = self.log.read_bytes()
        write = os.write
        with mock.patch.object(os, "write", side_effect=lambda fd, data: write(fd, data[:7])):
            self.assertFalse(g["_audit_change"]("touch marker", "mutating", "auto"))
        self.assertEqual(saved, self.log.read_bytes())
        with self.log.open("ab") as stream:
            stream.write(b'{"partial":')
        g["_check_audit"]()
        g["emit_event"]("after")
        lines = self.log.read_bytes().splitlines(True)
        self.assertEqual(b'{"partial":\n', lines[1])
        self.assertEqual("audit_repaired", json.loads(lines[2])["event"])
        for i in (2, 3):
            self.assertEqual(hashlib.sha256(lines[i-1]).hexdigest(), json.loads(lines[i])["prev_sha256"])

    def test_fallback_merge_and_crash(self):
        g = self.g
        g["emit_event"]("original")
        saved = self.log.read_bytes()
        spill = Path(g["_FALLBACK_DIR"]) / ("audit-" + g["sha256_text"](str(self.log))[:12] + ".jsonl")
        write = os.write
        main = self.log.stat().st_ino
        def full(fd, data):
            if os.fstat(fd).st_ino == main:
                write(fd, data[:3])
                raise OSError(errno.ENOSPC, "full")
            return write(fd, data)
        # Both temporary directories may be on one test volume.
        with mock.patch.dict(g, {"_same_filesystem": lambda a, b: False}):
            with mock.patch.object(os, "write", side_effect=full):
                self.assertTrue(g["_audit_change"]("touch marker", "mutating", "auto"), self.err.getvalue())
                g["emit_event"]("after")
            self.assertEqual(saved, self.log.read_bytes())
            self.assertEqual(0o700, spill.parent.stat().st_mode & 0o777)
            self.assertEqual(0o600, spill.stat().st_mode & 0o777)
            body = spill.read_bytes()
            header = json.loads(body.splitlines()[0])
            self.assertEqual(str(self.log), header["main_log"])
            self.assertEqual(hashlib.sha256(saved).hexdigest(), header["main_sha256"])
            self.assertEqual(1, self.err.getvalue().count(str(spill)))
            with mock.patch.object(os, "unlink", side_effect=OSError("interrupted")):
                g["_check_audit"]()
            self.assertEqual(saved + body, self.log.read_bytes())
            g["_AUDIT_TIPS"].clear()
            g["_check_audit"]()
            self.assertFalse(spill.exists())
            self.assertEqual(saved + body, self.log.read_bytes())
            g["emit_event"]("back")
            lines = self.log.read_bytes().splitlines(True)
            for i, line in enumerate(lines[1:]):
                self.assertEqual(hashlib.sha256(lines[i]).hexdigest(), json.loads(line)["prev_sha256"])

    def test_fallback_torn_tail(self):
        g = self.g
        g["_check_audit"]()
        log = Path(g["_FALLBACK_DIR"]) / ("audit-" + g["sha256_text"](str(self.log))[:12] + ".jsonl")
        with mock.patch.dict(g, {"_same_filesystem": lambda a, b: False}):
            with self.log.open("r+b") as main:
                g["_fallback"](main.fileno(), dict(event="waiting"), create=True)
            with log.open("ab") as out:
                out.write(b'{"broken":')
            g["_check_audit"]()
            self.assertFalse(log.exists(), self.err.getvalue())
            lines = self.log.read_bytes().splitlines(True)
            self.assertEqual(b'{"broken":\n', lines[-2])
            self.assertEqual("audit_repaired", json.loads(lines[-1])["event"])
            self.assertEqual(hashlib.sha256(lines[-2]).hexdigest(), json.loads(lines[-1])["prev_sha256"])

    def test_refuse_unsafe_fallback_and_backup_failure(self):
        g = self.g
        g["emit_event"]("original")
        spill = Path(g["_FALLBACK_DIR"])
        spill.symlink_to(self.home)
        full = OSError(errno.EDQUOT, "quota")
        with mock.patch.object(os, "write", side_effect=full):
            self.assertFalse(g["_audit_change"]("touch marker", "mutating", "auto"))
        target = self.home / "config"
        target.write_text("before")
        with mock.patch.dict(g, {"_secure_backup": mock.Mock(side_effect=full)}):
            ok, why, _ = g["apply_file_edit"](dict(action="edit", path=str(target),
                                                   find="before", replace="after"), str(self.home))
        self.assertFalse(ok)
        self.assertIn("ACT-SPACE", why)
        self.assertEqual("before", target.read_text())


def tmpfs_readings(cleanup=False):
    # Fixed mount arguments in a new mount/user namespace. The only file
    # touched is our fixture. No model command is submitted to a shell.
    import subprocess
    with tempfile.TemporaryDirectory() as root:
        size = "size=20m" if cleanup else "size=128k"
        if subprocess.call(["mount", "-t", "tmpfs", "-o", size, "tmpfs", root]):
            sys.exit(77)
        try:
            if cleanup:
                fixture = Path(root) / "app.log.1"
                fixture.write_bytes(b"x" * (20 * 1024 * 1024))
                case = LoopTests("test_retry_after_vacuum")
                try:
                    case.setUp()
                    case.cleanup_sequence(fixture)
                finally:
                    case.doCleanups()
                return
            path = Path(root) / "fixture"
            path.write_bytes(b"x" * (128 * 1024))
            def reading():
                state = os.statvfs(root)
                free = state.f_bavail * state.f_frsize // 1024
                return "tmpfs 128K {0}K {1}K {2}% /var/log".format(128-free, free, (128-free)*100//128)
            before = reading()
            assert os.statvfs(root).f_bavail == 0
            path.write_bytes(b"")
            assert os.statvfs(root).f_bavail > 0
            print(json.dumps([before, reading()]))
        finally:
            subprocess.check_call(["umount", root])


if __name__ == "__main__":
    if sys.argv[1:] in (["--tmpfs-readings"], ["--tmpfs-cleanup"]):
        tmpfs_readings(sys.argv[1] == "--tmpfs-cleanup")
    else:
        unittest.main()
