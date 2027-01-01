"""Document runbooks. Synthetic and real fixtures, with optional local Poppler."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest import mock

from test_0700 import ActTest


PDF = b"%PDF-1.6\n"
BODY = b"Review all the deployment instructions carefully"


class FixtureTests(ActTest):
    fixtures = Path(__file__).resolve().parent / "fixtures"

    def test_poppler_pdfs(self):
        if not shutil.which("pdftotext"):
            self.skipTest("pdftotext unavailable")
        for writer, pages, count in (("chrome", 1, 30), ("libreoffice", 1, 38), ("reportlab", 2, 58)):
            name = "runbook-%s.pdf" % writer
            with self.subTest(name=name):
                path = self.home / name
                shutil.copyfile(str(self.fixtures / name), str(path))
                result = self.g["load_runbook_file"](str(path))
                lines = [line.strip() for line in result.splitlines()]
                self.assertEqual(count, len(lines))
                self.assertFalse(any(len(line) == 1 and line.isalpha() for line in lines))
                for title in ("Runbook: time service on app servers", "1. Before you start",
                              "2. Change the time source", "3. Check", "4. If it goes wrong", "5. By hand"):
                    self.assertTrue(any(line.startswith(title) for line in lines), title)
                for text in ("rpm -q chrony", "systemctl restart chronyd"):
                    self.assertTrue(any(text in line for line in lines), text)
                cells = ["server", "192.0.2.1", "192.0.2.53"]
                if writer == "reportlab":
                    rows = [line for line in lines if line]
                    start = rows.index("server")
                    self.assertEqual(cells, rows[start:start + 3])
                else:
                    self.assertIn(cells, [line.split() for line in lines])
                state = self.g["new_runbook_state"](name, result, dict(steps=[]))
                self.g["_USE_COLOR"] = True
                os.environ.pop("NO_COLOR", None)
                note = ("Read from %s (%d pages, pdftotext). Check the steps against the document "
                        "before you start." % (name, pages))
                overview = self.g["render_runbook_overview"](state, width=160)
                self.assertIn(self.g["grey"](note), overview.splitlines())

    def check_unreadable_pdf(self, path):
        with mock.patch.object(sys, "argv", ["act", "--runbook", str(path)]), \
                mock.patch.object(sys.stdin, "isatty", return_value=True):
            self.assertEqual(2, self.g["main"]())
        self.assertEqual(["ACT-RUNBOOK: %s is not readable (damaged or password protected) "
                          "- save it as text or paste it." % path.name], self.err.getvalue().splitlines())
        self.assertEqual("", self.out.getvalue())

    @unittest.skipUnless(shutil.which("pdftotext"), "pdftotext unavailable")
    def test_damaged_pdf(self):
        path = self.home / "damaged.pdf"
        path.write_bytes(PDF)
        self.check_unreadable_pdf(path)

    @unittest.skipUnless(shutil.which("pdftotext") and shutil.which("qpdf"), "needs pdftotext and qpdf")
    def test_password_required(self):
        source = self.home / "source.pdf"
        path = self.home / "locked.pdf"
        shutil.copyfile(str(self.fixtures / "runbook-chrome.pdf"), str(source))
        subprocess.check_call([shutil.which("qpdf"), "--encrypt", "reader", "owner", "256", "--",
                               str(source), str(path)], stdin=subprocess.DEVNULL, timeout=30)
        self.check_unreadable_pdf(path)


class DocumentTests(ActTest):
    def setUp(self):
        super().setUp()
        self.g.update(run_command=mock.Mock(side_effect=AssertionError("unexpected command")),
                      complete=mock.Mock(side_effect=AssertionError("unexpected model call")))
        self.which = self.patch("shutil.which", return_value=None)
        self.popen = self.patch("subprocess.Popen", side_effect=AssertionError("unexpected subprocess"))

    def patch(self, target, **kwargs):
        patcher = mock.patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def read(self, raw, name="guide.pdf"):
        path = self.home / name
        path.write_bytes(raw)
        return self.g["load_runbook_file"](str(path))

    def refused(self, raw, reason, name="guide.pdf"):
        with self.assertRaises(self.g["_DocumentError"]) as err:
            self.read(raw, name)
        self.assertEqual("ACT-RUNBOOK: %s %s - save it as text or paste it." % (name, reason),
                         str(err.exception))

    def test_missing_pdftotext(self):
        path = FixtureTests.fixtures / "runbook-chrome.pdf"
        expected = ("ACT-RUNBOOK: runbook-chrome.pdf needs pdftotext to read a PDF "
                    "(package poppler-utils) - or save it as text or paste it.")
        with mock.patch.object(sys, "argv", ["act", "--runbook", str(path)]), \
                mock.patch.object(sys.stdin, "isatty", return_value=True):
            self.assertEqual(2, self.g["main"]())
        self.assertEqual([expected], self.err.getvalue().splitlines())
        self.assertEqual("", self.out.getvalue())
        self.popen.assert_not_called()

    def test_poppler_decides_whether_pdf_opens(self):
        self.poppler(BODY)
        self.assertEqual(BODY.decode(), self.read(PDF + b"trailer << /Encrypt 9 0 R >>"))
        self.popen.assert_called_once()

    def test_replacement_character(self):
        reason = "has characters ACT cannot read"
        self.poppler(BODY + b" \xef\xbf\xbd\f")
        self.refused(PDF, reason)
        # A repeated margin must not hide a decoding error.
        self.poppler((b"Header \xef\xbf\xbd\n" + BODY + b"\nFooter\f") * 3)
        self.refused(PDF, reason)

    def test_document_spacing(self):
        spaces = "\u00a0\u202f\u3000" + "".join(chr(i) for i in range(0x2000, 0x200b))
        source = "tool" + "x".join(spaces) + "--flag\u2011a\u00adb\u200bc\ufeffd ‘quote’–—"
        expected = "tool " + "x " * (len(spaces) - 1) + "--flag-abcd ‘quote’–—"
        self.poppler(source.encode() + BODY)
        self.assertEqual(expected + BODY.decode(), self.read(PDF))

    def test_coded_reader_failures(self):
        self.poppler(b"", status=1)
        for raw, name, reason in [(b"bad", "book.pdf", "does not match"), (b"%PDF-", "book.pdf", "not readable")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(
                    self.g["_DocumentError"], r"^ACT-RUNBOOK: .*" + reason + r".*$"):
                self.read(raw, name)
        with mock.patch("os.fstat", side_effect=OSError("read failure")):
            self.refused(PDF, "is not readable")

    def test_office_files_refused_before_open_or_model_call(self):
        message = ("cannot read %s: Word and other office files are not read - "
                   "save it as PDF or as text, or paste it.")
        for name in ("guide.docx", "guide.DOCX", "guide.doc", "guide.odt", "guide.xlsx", "guide.xls", "guide.rtf",
                     "guide.ppt", "guide.pptx", ".docx", ".rtf", "a.pdf.docx"):
            path = self.home / name
            for exists in (False, True):
                if exists:
                    path.write_bytes(b"private document text")
                with self.subTest(name=path.name, exists=exists), mock.patch("os.open") as opened, \
                        mock.patch("builtins.open") as builtin_open, mock.patch("io.open") as io_open:
                    with self.assertRaises(ValueError) as err:
                        self.g["load_runbook_file"](str(path))
                    self.assertIs(type(err.exception), ValueError)
                    self.assertEqual(message % path.name, str(err.exception))
                    opened.assert_not_called()
                    builtin_open.assert_not_called()
                    io_open.assert_not_called()

        path = self.home / "guide.docx"
        self.g.update(complete_cancellable=mock.Mock(side_effect=AssertionError("unexpected prompt")),
                      read_tty=mock.Mock())
        with mock.patch.object(sys, "argv", ["act", "--runbook", str(path)]), \
                mock.patch.object(sys.stdin, "isatty", return_value=True):
            self.assertEqual(2, self.g["main"]())
        expected = message % path.name
        self.assertEqual(["act: " + expected], self.err.getvalue().splitlines())
        self.g["read_task"] = mock.Mock(side_effect=[":runbook " + str(path), ":exit"])
        self.repl([])
        self.assertEqual(["  " + expected], [s for s in self.out.getvalue().splitlines() if "cannot read" in s])
        self.assertNotIn("private document text", self.out.getvalue() + self.err.getvalue())
        self.g["complete"].assert_not_called()
        self.g["complete_cancellable"].assert_not_called()
        self.g["read_tty"].assert_not_called()

    def test_signatures_and_unchanged_refusals(self):
        for raw, name in [(b"plain text", "fake.pdf"), (b"PK\x03\x04", "fake.pdf"),
                          (PDF, "fake.txt"), (b"PK\x03\x04", "fake.txt")]:
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "save it as text"):
                self.read(raw, name)
        self.which.assert_not_called()

    def test_regular_and_disk_cap(self):
        path = self.home / "large.pdf"
        with path.open("wb") as fh:
            fh.truncate(10 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(ValueError, "10 MiB"):
            self.g["load_runbook_file"](str(path))
        fifo = self.home / "pipe.pdf"
        os.mkfifo(str(fifo))
        with mock.patch("os.open", wraps=os.open) as opened:
            with self.assertRaisesRegex(ValueError, "not a regular"):
                self.g["load_runbook_file"](str(fifo))
            self.assertTrue(opened.call_args[0][1] & os.O_NONBLOCK)
        self.which.assert_not_called()

    def test_utf8_output_limit(self):
        self.poppler(b"")
        self.patch("os.read", side_effect=[b"A" * 65536] * 4 + [b"A"])
        with self.assertRaises(ValueError) as err:
            self.read(PDF, "book.pdf")
        self.assertEqual("ACT-RUNBOOK: runbook text from book.pdf exceeds the 262144-byte limit - "
                         "split the document.", str(err.exception))

    def poppler(self, output, status=0):
        self.which.return_value = "/mock/pdftotext"
        rd, wr = os.pipe()
        with os.fdopen(wr, "wb") as pipe:
            pipe.write(output)
        proc = mock.MagicMock()
        proc.stdout = os.fdopen(rd, "rb")
        self.addCleanup(proc.stdout.close)
        proc.__enter__.return_value = proc
        proc.wait.return_value = status
        proc.poll.return_value = status
        self.popen.side_effect = None
        self.popen.return_value = proc
        return proc

    def test_poppler_argv_timeout_cleanup_and_metadata(self):
        proc = self.poppler(b"\x1b[31m" + BODY + b"\x1b[0m\x07  \n\n\n\nNext   \f" + BODY + b"\n\f")
        result = self.read(PDF, "-guide with spaces.pdf")
        self.assertEqual(BODY.decode() + "\n\nNext\n\n" + BODY.decode(), result)
        self.assertEqual(dict(reader="pdftotext", pages=2), result.document)
        args, kwargs = self.popen.call_args
        self.assertEqual(["/mock/pdftotext", "-layout", "-enc", "UTF-8", "-q",
                          "/proc/self/fd/%s" % kwargs["pass_fds"][0], "-"], args[0])
        self.assertFalse(kwargs.get("shell"))
        self.assertNotIn("env", kwargs)
        self.assertEqual(subprocess.DEVNULL, kwargs["stdin"])
        self.assertTrue(0 < proc.wait.call_args[1]["timeout"] <= 30)

    def test_poppler_failure_and_timeout_refused(self):
        for status in (1, 3, 99, None):
            proc = self.poppler(b"partial output must be discarded", status)
            if status is None:
                proc.wait.side_effect = subprocess.TimeoutExpired("pdftotext", 30)
            self.refused(PDF, "is not readable (damaged or password protected)")
            if status is None:
                proc.kill.assert_called_once()

    def test_poppler_cap_before_cleanup(self):
        self.g["RUNBOOK_MAX_BYTES"] = 64
        proc = self.poppler(b"A" * 64 + b" " * 100, None)
        with self.assertRaisesRegex(ValueError, "64-byte limit - split"):
            self.read(PDF)
        self.assertEqual(99, len(proc.stdout.read()))
        proc.kill.assert_called_once()

    def test_letter_soup(self):
        self.poppler(b" ".join([b"a"] * 30))
        self.assertEqual(" ".join(["a"] * 30), self.read(PDF))
        self.poppler(b" ".join([b"a"] * 31))
        self.refused(PDF, "uses fonts ACT cannot decode")

    def test_letter_soup_across_lines(self):
        self.poppler("\n".join("reviewthedeploymentstepscarefully").encode())
        self.refused(PDF, "uses fonts ACT cannot decode")
        self.poppler(b"a\n" * 20 + b"Review\n" + b"b\n" * 20)
        self.assertIn("Review", self.read(PDF))

    def test_single_letter_sequences(self):
        for line in ("- A", "a = 0", "a 0"):
            with self.subTest(line=line):
                self.assertFalse(self.g["_pdf_split_letters"]((line + "\n") * 31))
        self.assertTrue(self.g["_pdf_split_letters"]("a\n" * 31))

    def test_pages_without_letters(self):
        marker = "[page %d has no readable text - a picture or scan; check it in the original]"
        for pages, missing, note in [
                ([b"A" * 42, b""], [2], "page 2 has no readable text"),
                ([b"", BODY, b"123", b"Next " + BODY, b"", b"Last " + BODY],
                 [1, 3, 5], "pages 1, 3, 5 have no readable text")]:
            with self.subTest(missing=missing):
                self.poppler(b"\f".join(pages) + b"\f")
                result = self.read(PDF)
                expected = []
                for number, page in enumerate(pages, 1):
                    if page:
                        expected.append(page.decode())
                    if number in missing:
                        expected.append(marker % number)
                self.assertEqual(expected, [line for line in result.splitlines() if line])
                step = dict(kind="CHECK", title="Review", lines=[1], source_text=result.splitlines()[0],
                            status="NOT DONE", attempts=0, what_happened="")
                state = self.g["new_runbook_state"]("guide.pdf", result, dict(steps=[step]))
                self.g["save_runbook_state"](state)
                loaded, error = self.g["load_runbook_state"]()
                self.assertFalse(error)
                for review in (state, loaded):
                    overview = self.g["render_runbook_overview"](review, width=160)
                    self.assertIn(note, " ".join(overview.split()))
                    self.assertEqual(1, overview.count("no readable text"))

    def test_page_markers_count_towards_limit(self):
        self.g["RUNBOOK_MAX_BYTES"] = 64
        self.poppler(BODY + b"\f\f")
        with self.assertRaisesRegex(ValueError, "64-byte limit - split"):
            self.read(PDF)

    def test_page_order_and_margin_threshold(self):
        pages = [b"Guide %d\n%s %s\nPage %d\f" % (i, label, BODY, i)
                 for i, label in enumerate([b"First", b"Second", b"Third"], 1)]
        self.poppler(b"".join(pages[:2]))
        two = self.read(PDF)
        self.assertIn("Page 1\n\nGuide 2", two)
        self.assertIn("Page 2", two)
        self.assertLess(two.index("First"), two.index("Second"))
        self.poppler(b"".join(pages))
        three = self.read(PDF)
        self.assertNotIn("Page", three)
        self.assertNotIn("Guide", three)
        self.assertEqual(3, three.document["pages"])

    def test_quality_and_coded_one_line_errors(self):
        for output, reason in [(b"", "has no text layer (scanned)"),
                               (b"A" * 19, "has no text layer"), (b"A" * 39 + b"\f\f", "has no text layer"),
                               (BODY + b"\xff", "has characters ACT cannot read")]:
            self.poppler(output)
            with self.assertRaises(ValueError) as err:
                self.read(PDF, "bad\nname.pdf")
            self.assertTrue(str(err.exception).startswith("ACT-RUNBOOK: bad name.pdf "))
            self.assertIn(reason, str(err.exception))
            self.assertEqual(1, len(str(err.exception).splitlines()))
        self.poppler(b"A" * 20)
        self.assertEqual("A" * 20, self.read(PDF))

    def test_saved_note_and_legacy_resume(self):
        self.poppler(BODY)
        result = self.read(PDF)
        step = dict(kind="CHECK", title="Review", lines=[1], source_text=result,
                    status="NOT DONE", attempts=0, what_happened="")
        state = self.g["new_runbook_state"]("guide.pdf", result, dict(steps=[step]))
        for legacy in (False, True):
            if legacy:
                del state["document"]
            self.g["save_runbook_state"](state)
            loaded, error = self.g["load_runbook_state"]()
            self.assertFalse(error)
            overview = self.g["render_runbook_overview"](loaded, width=160, resuming=True)
            if legacy:
                self.assertNotIn("Read from", overview)
            else:
                self.assertIn("runbook\nRead from guide.pdf (1 pages, pdftotext). "
                              "Check the steps against the document before you start.", overview)

    def test_cli_and_repl_use_same_untrusted_parse_and_start(self):
        text = "Review all the deployment instructions carefully"
        self.g.update(complete_cancellable=mock.Mock(return_value=json.dumps({
            "steps": [dict(kind="CHECK", title="Review", lines=[1])], "left_out": [], "doubts": []})),
                      read_tty=mock.Mock(return_value="n"), execute_runbook=mock.Mock())
        path = self.home / "guide.pdf"
        self.poppler(BODY)
        path.write_bytes(PDF)
        with mock.patch.object(sys, "argv", ["act", "--runbook", str(path)]), \
                mock.patch.object(sys.stdin, "isatty", return_value=True):
            self.assertEqual(0, self.g["main"]())
        self.poppler(BODY)
        self.g["read_task"] = mock.Mock(side_effect=[":runbook " + str(path), ":exit"])
        self.repl([])
        self.assertEqual(2, self.g["complete_cancellable"].call_count)
        for args, kwargs in self.g["complete_cancellable"].call_args_list:
            self.assertIn("SECURITY RULE", args[0][0]["content"])
            self.assertIn("UNTRUSTED RUNBOOK TEXT", args[0][1]["content"])
            self.assertIn("1: " + text, args[0][1]["content"])
        self.assertEqual(2, self.g["read_tty"].call_count)
        for args, kwargs in self.g["read_tty"].call_args_list:
            self.assertIn("Start?", args[0])
        self.g["execute_runbook"].assert_not_called()
        self.g["run_command"].assert_not_called()

    def test_help_and_readme(self):
        out = io.StringIO()
        self.g["print_repl_help"](out)
        with mock.patch.object(sys, "argv", ["act", "--help"]), self.assertRaises(SystemExit):
            self.g["_main"]()
        for source in (out.getvalue(), self.out.getvalue(),
                       (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")):
            source = " ".join(source.lower().split())
            self.assertIn("text or pdf", source)
            self.assertIn("scanned pdfs cannot be read", source)
            self.assertIn("pdftotext", source)
            self.assertIn("poppler-utils", source)
            self.assertNotIn(".docx", source)


class ProseReplyTests(ActTest):
    def test_empty_prose_replies_never_get_the_action_nudge(self):
        g = self.load()
        sent = []
        replies = ["", "", "plain analysis"]

        def fake_one_call(messages, timeout, use_json_mode, prefill, **kw):
            sent.append((list(messages), use_json_mode, prefill, kw.get("use_tools")))
            return g["ModelReply"](replies[len(sent) - 1]), {}, None, ""

        g["_one_llm_call"] = fake_one_call
        g["TOOLS_MODE"] = g["JSON_MODE"] = g["PREFILL"] = True
        with contextlib.redirect_stderr(io.StringIO()):
            answer = g["call_llm"]([{"role": "user", "content": "evidence"}], expect_action=False)
        self.assertEqual("plain analysis", str(answer))
        self.assertEqual(3, len(sent))
        for messages, use_json_mode, prefill, use_tools in sent:
            self.assertEqual((False, False, False), (bool(use_json_mode), bool(prefill), bool(use_tools)))
            for message in messages:
                self.assertNotIn("JSON", message["content"])
                self.assertNotIn("action", message["content"])
        self.assertEqual(g["_PROSE_NUDGE"], sent[-1][0][-1]["content"])


if __name__ == "__main__":
    unittest.main()
