#!/usr/bin/env python3
"""Small Python 3.6+ helper for ACT peer-mode checks.

Subcommands:
  snapshot <out.json> <dir>...   Record file list, metadata, and SHA-256 checksums.
  diff <before.json> <after.json> Exit 0 if identical, else print diffs and exit 1.
  scan-secrets <dir>...          Read newline-separated secrets from stdin; scan /proc
                                 and the given directories; exit 1 if any secret found.
  check-audit <expected.json> <audit_glob_or_dir>...
                                 Verify helper audit log contains each expected request
                                 with SUDO_USER matching expected user.
"""
import hashlib
import json
import os
import stat
import sys


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def cmd_snapshot(args):
    out_path = args[0]
    roots = args[1:]
    entries = {}
    for root in roots:
        if not os.path.exists(root):
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames.sort()
            filenames.sort()
            for name in list(dirnames) + list(filenames):
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                mode = stat.S_IMODE(st.st_mode)
                if stat.S_ISLNK(st.st_mode):
                    try:
                        target = os.readlink(full)
                    except OSError:
                        target = "?"
                    entries[full] = ["L", mode, st.st_uid, st.st_gid, target]
                elif stat.S_ISREG(st.st_mode):
                    try:
                        digest = _sha256_file(full)
                    except OSError:
                        digest = "ERR"
                    entries[full] = ["F", mode, st.st_uid, st.st_gid, st.st_size, digest]
                elif stat.S_ISDIR(st.st_mode):
                    entries[full] = ["D", mode, st.st_uid, st.st_gid]
                else:
                    entries[full] = ["O", mode, st.st_uid, st.st_gid, st.st_mode]
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(entries, fh, sort_keys=True)
    return 0


def cmd_diff(args):
    with open(args[0], "r", encoding="utf-8") as fh:
        before = json.load(fh)
    with open(args[1], "r", encoding="utf-8") as fh:
        after = json.load(fh)
    added = sorted(set(after) - set(before))
    removed = sorted(set(before) - set(after))
    changed = sorted(k for k in (set(before) & set(after)) if before[k] != after[k])
    if not added and not removed and not changed:
        return 0
    for k in added[:20]:
        print("ADDED: " + k)
    for k in removed[:20]:
        print("REMOVED: " + k)
    for k in changed[:20]:
        print("CHANGED: " + k)
    print("TOTAL added=%d removed=%d changed=%d" % (len(added), len(removed), len(changed)))
    return 1


def _bytes_contain_any(data, needles):
    for n in needles:
        if n in data:
            return True
    return False


def cmd_scan_secrets(args):
    needles = [line.strip().encode("utf-8") for line in sys.stdin if line.strip()]
    if not needles:
        print("no secrets supplied on stdin", file=sys.stderr)
        return 2
    hits = []
    my_pid = str(os.getpid())

    # Scan process lists via /proc/<pid>/{cmdline,environ}.
    if os.path.isdir("/proc"):
        for pid in os.listdir("/proc"):
            if not pid.isdigit() or pid == my_pid:
                continue
            for leaf in ("cmdline", "environ"):
                p = os.path.join("/proc", pid, leaf)
                try:
                    with open(p, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                if _bytes_contain_any(data, needles):
                    hits.append(p)

    # Scan requested file trees.
    for root in args:
        if os.path.isfile(root):
            try:
                with open(root, "rb") as fh:
                    if _bytes_contain_any(fh.read(), needles):
                        hits.append(root)
            except OSError:
                pass
            continue
        if not os.path.isdir(root):
            continue
        for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
            for name in filenames:
                full = os.path.join(dirpath, name)
                if full in ("/etc/shadow", "/etc/gshadow"):
                    continue
                try:
                    st = os.lstat(full)
                    if not stat.S_ISREG(st.st_mode) or st.st_size > 16 * 1024 * 1024:
                        continue
                    with open(full, "rb") as fh:
                        data = fh.read()
                except OSError:
                    continue
                if _bytes_contain_any(data, needles):
                    hits.append(full)

    if hits:
        for h in hits[:20]:
            print("SECRET_FOUND: " + h)
        return 1
    return 0


def _collect_jsonl_files(paths):
    found = []
    for p in paths:
        if os.path.isfile(p):
            found.append(p)
        elif os.path.isdir(p):
            for dirpath, _dirnames, filenames in os.walk(p):
                for name in sorted(filenames):
                    if name.endswith(".jsonl") or "audit" in name.lower():
                        found.append(os.path.join(dirpath, name))
    return found


def _record_sudo_user(rec):
    for key in ("sudo_user", "SUDO_USER", "user", "operator"):
        val = rec.get(key)
        if isinstance(val, str) and val:
            return val
    nested = rec.get("peer")
    if isinstance(nested, dict):
        for key in ("sudo_user", "SUDO_USER", "user"):
            val = nested.get(key)
            if isinstance(val, str) and val:
                return val
    return ""


def _record_kind(rec):
    for key in ("kind", "peer_kind"):
        val = rec.get(key)
        if isinstance(val, str) and val:
            return val
    nested = rec.get("fields") or rec.get("request")
    if isinstance(nested, dict) and isinstance(nested.get("kind"), str):
        return nested["kind"]
    return ""


def cmd_check_audit(args):
    expected_user = args[0]
    expected_kinds = [k for k in args[1].split(",") if k]
    search_paths = args[2:]

    files = _collect_jsonl_files(search_paths)
    if not files:
        print("no audit jsonl files found under: " + " ".join(search_paths))
        return 1

    records = []
    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except ValueError:
                        continue
                    if isinstance(obj, dict):
                        records.append(obj)
        except OSError:
            continue

    if not records:
        print("audit files contained no JSON records: " + " ".join(files))
        return 1

    matched_kinds = {}
    wrong_user = []
    for rec in records:
        kind = _record_kind(rec)
        if not kind:
            continue
        user = _record_sudo_user(rec)
        if user == expected_user:
            matched_kinds[kind] = matched_kinds.get(kind, 0) + 1
        else:
            wrong_user.append((kind, user))

    missing = [k for k in expected_kinds if k not in matched_kinds]
    if missing:
        print("missing kinds with SUDO_USER=%s: %s" % (expected_user, ",".join(missing)))
        print("seen kinds with matching user: %s" % ",".join(sorted(matched_kinds)))
        if wrong_user:
            print("records with non-matching user: %r" % (wrong_user[:10],))
        return 1
    return 0


def main():
    if len(sys.argv) < 2:
        print("usage: peer_check.py <snapshot|diff|scan-secrets|check-audit> ...", file=sys.stderr)
        return 2
    sub = sys.argv[1]
    rest = sys.argv[2:]
    if sub == "snapshot":
        return cmd_snapshot(rest)
    if sub == "diff":
        return cmd_diff(rest)
    if sub == "scan-secrets":
        return cmd_scan_secrets(rest)
    if sub == "check-audit":
        return cmd_check_audit(rest)
    print("unknown subcommand: " + sub, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
