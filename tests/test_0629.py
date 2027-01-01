"""Audit log searches must also work when Ansible pipes the module over stdin."""
import re
import shlex
import unittest
from pathlib import Path

import yaml


ANSIBLE = Path(__file__).resolve().parents[1] / "ansible"


def audit_searches(value):
    if isinstance(value, dict):
        for key, child in value.items():
            if key == "argv" and isinstance(child, list) and child and Path(child[0]).name == "ausearch":
                yield child
            else:
                yield from audit_searches(child)
    elif isinstance(value, list):
        for child in value:
            yield from audit_searches(child)
    elif isinstance(value, str) and "ausearch" in value:
        # A Jinja filter's pipe is part of an argument, not a shell pipeline.
        command = re.sub(r"{{.*?}}", "placeholder", value, flags=re.DOTALL)
        for line in command.replace("\\\n", " ").splitlines():
            lexer = shlex.shlex(line, posix=True, punctuation_chars="|&;")
            lexer.whitespace_split = True
            args = []
            for token in lexer:
                if re.fullmatch(r"[|&;]+", token):
                    if args:
                        yield args
                        args = []
                elif args or Path(token).name == "ausearch":
                    args.append(token)
            if args:
                yield args


class AuditLogTests(unittest.TestCase):
    def test_ansible_ausearch_reads_log(self):
        for path in sorted(ANSIBLE.rglob("*.yml")):
            with self.subTest(path=path.relative_to(ANSIBLE)):
                for document in yaml.safe_load_all(path.read_text()):
                    for args in audit_searches(document):
                        self.assertIn("--input-logs", args, args)

    def test_detects_old_shell_and_argv(self):
        old = """
evidence:
  - "ausearch -m FANOTIFY -ts {{ since | quote }} -i 2>&1 | tail -n 10"
command:
  argv: [ausearch, -m, FANOTIFY, -ts, today, -i]
"""
        searches = list(audit_searches(yaml.safe_load(old)))
        self.assertEqual(2, len(searches))
        for args in searches:
            self.assertNotIn("--input-logs", args)


if __name__ == "__main__":
    unittest.main()
