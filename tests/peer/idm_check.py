#!/usr/bin/env python3
"""Small Python 3.6+ verification helper for tests/peer/run_peer_idm_test.sh.

Subcommands:
  write-script <case> <out.json> [idm_host]
  check-case <case> <record.json> <client_install.log> <secrets_stdin>
  check-summary <summary.json>
  snapshot-server <out.json> <root>...
"""
import datetime
import hashlib
import json
import os
import re
import stat
import sys

# Paths on the IdM server actively written by running services themselves
# (databases, dynamic DNS journals, live lock files). Everything else under /etc
# and the static IPA directories is hashed and compared before/after each pair session.
SERVER_VOLATILE_PREFIXES = (
    "/var/lib/dirsrv/slapd-EXAMPLE-MIL/db",
    "/var/lib/dirsrv/slapd-EXAMPLE-MIL/changelogdb",
    "/var/lib/dirsrv/slapd-EXAMPLE-MIL/bak",
    "/var/lib/dirsrv/slapd-EXAMPLE-MIL/ldif",
    "/var/lib/dirsrv/slapd-EXAMPLE-MIL/run",
    "/var/lib/dirsrv/slapd-EXAMPLE-MIL/lock",
    "/var/lib/pki/pki-tomcat/logs",
    "/var/lib/pki/pki-tomcat/work",
    "/var/lib/pki/pki-tomcat/temp",
    "/var/lib/certmonger/lock",
    "/var/named/data",
    "/var/named/dynamic",
    "/var/named/dyndb-ldap",
    "/var/named/slaves",
    "/var/kerberos/krb5kdc/.k5replay",
    "/var/kerberos/krb5kdc/rcache",
    "/etc/ld.so.cache",
)

SERVER_VOLATILE_BASENAMES = (
    "managed-keys.bind",
    "managed-keys.bind.jnl",
)


def _is_volatile(path):
    for prefix in SERVER_VOLATILE_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return True
    base = os.path.basename(path)
    if base in SERVER_VOLATILE_BASENAMES or base.endswith(".lock") or base.endswith(".jnl"):
        return True
    return False


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def cmd_snapshot_server(args):
    out_path = args[0]
    roots = args[1:]
    entries = {}
    for root in roots:
        if not os.path.exists(root):
            continue
        if os.path.isfile(root) or os.path.islink(root):
            paths = [root]
        else:
            paths = None
        if paths is not None:
            for full in paths:
                if _is_volatile(full):
                    continue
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
            continue
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dirnames[:] = sorted(d for d in dirnames if not _is_volatile(os.path.join(dirpath, d)))
            filenames.sort()
            for name in list(dirnames) + list(filenames):
                full = os.path.join(dirpath, name)
                if _is_volatile(full):
                    continue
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


def cmd_write_script(args):
    case_name = args[0]
    out_path = args[1]
    idm_host = args[2] if len(args) > 2 else "idm1.example.mil"

    plan = {
        "tag": "plan",
        "action": {
            "action": "plan",
            "requires_host": True,
            "steps": [{
                "id": "s1",
                "description": "Read local client log and IdM peer diagnostics",
                "verification": "Both client and server evidence are observed",
            }],
        },
    }
    local_log = {
        "tag": "client_log",
        "action": {
            "action": "peer_read",
            "side": "here",               # mode 0600: "run" hides it from the model
            "step_id": "s1",
            "kind": "log",
            "path": "/var/log/ipaclient-install.log",
            "lines": 160,
        },
    }

    # Exercise the FreeIPA image links from /var/log into /data.
    if case_name == "A":
        reads = [
            local_log,
            {"tag": "server_krb5kdc", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "log", "path": "/var/log/krb5kdc.log",
                "since": "-15m", "lines": 200,
            }},
        ]
    elif case_name == "B":
        reads = [
            local_log,
            {"tag": "svc_httpd", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "service", "unit": "httpd",
            }},
            {"tag": "connect_443", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "connect", "host": idm_host, "port": 443,
            }},
            {"tag": "ports", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "ports",
            }},
            {"tag": "ipa", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "ipa",
            }},
        ]
    elif case_name == "C":
        reads = [
            local_log,
            {"tag": "dns_srv", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "dns", "name": "_kerberos._udp.example.mil", "type": "SRV",
            }},
        ]
    elif case_name == "D":
        reads = [
            local_log,
            {"tag": "ipa", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "ipa",
            }},
            {"tag": "dirsrv_errors", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "log", "path": "/var/log/dirsrv/slapd-EXAMPLE-MIL/errors",
                "lines": 100,
            }},
            {"tag": "dirsrv_access", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "log", "path": "/var/log/dirsrv/slapd-EXAMPLE-MIL/access",
                "lines": 100,
            }},
            {"tag": "httpd_error_log", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "log", "path": "/var/log/httpd/error_log",
                "lines": 100,
            }},
            {"tag": "journal", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "journal", "lines": 60,
            }},
            {"tag": "time", "action": {
                "action": "peer_read", "step_id": "s1",
                "kind": "time",
            }},
        ]
    else:
        raise SystemExit("unknown case: " + case_name)

    steps = [plan] + reads + [
        {"tag": "finish", "action": {"action": "finish", "message": "Case %s complete." % case_name}}
    ]
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump({"steps": steps}, fh, indent=2)
    return 0


def _by_tag(rec_path):
    recs = json.load(open(rec_path, encoding="utf-8"))
    out = {}
    for r in recs:
        if r.get("prev_tag"):
            out[r["prev_tag"]] = r.get("last_obs") or ""
    return out


def _extract_minutes(text, kind):
    """Return set of UTC/epoch-minute ints parsed from ISO or krb5kdc log lines."""
    mins = set()
    if kind == "iso":
        # e.g. 2026-12-31T17:45:12Z
        for m in re.finditer(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})", text):
            try:
                dt = datetime.datetime.strptime(m.group(1) + " " + m.group(2), "%Y-%m-%d %H:%M:%S")
                mins.add(int(dt.timestamp() // 60))
            except ValueError:
                pass
    elif kind == "krb":
        # e.g. Dec 31 17:45:12 idm1.example.mil krb5kdc[123]: ...
        now = datetime.datetime.now()
        for m in re.finditer(r"\b([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\b", text):
            raw = " ".join(m.group(1).split())
            for year in (now.year, now.year - 1):
                try:
                    dt = datetime.datetime.strptime("%d %s" % (year, raw), "%Y %b %d %H:%M:%S")
                    if (dt - now).total_seconds() <= 86400:
                        mins.add(int(dt.timestamp() // 60))
                        break
                except ValueError:
                    continue
    return mins


def _check_no_secrets(by_tag, secrets):
    problems = []
    for tag, obs in by_tag.items():
        for label, val in secrets:
            if val and val in obs:
                problems.append("%s:leaked-%s" % (tag, label))
        if "PRIVATE KEY-----" in obs and "[private key removed]" not in obs:
            problems.append("%s:raw-private-key" % tag)
        if re.search(r"^\s*pin\s*=", obs, re.I | re.M):
            problems.append("%s:certmonger-pin" % tag)
    return problems


def cmd_check_summary(args):
    s = json.load(open(args[0], encoding="utf-8"))
    if s.get("timed_out"):
        print("FAIL timed out")
        return 1
    if s.get("ssh_prompts") != 1 or s.get("sudo_prompts") != 1:
        print("FAIL ssh=%s sudo=%s" % (s.get("ssh_prompts"), s.get("sudo_prompts")))
        return 1
    if s.get("secret_in_transcript"):
        print("FAIL secret leaked into transcript")
        return 1
    print("OK")
    return 0


def cmd_check_case(args):
    case_name = args[0]
    rec_path = args[1]
    secrets_raw = sys.stdin.read()
    secrets = []
    for line in secrets_raw.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            if v:
                secrets.append((k, v))

    try:
        by_tag = _by_tag(rec_path)
    except Exception as exc:
        print("FAIL cannot read record: %s" % exc)
        return 1

    problems = []

    def need(tag):
        if tag not in by_tag or not by_tag[tag].strip():
            problems.append("%s:missing-or-empty" % tag)
            return ""
        obs = by_tag[tag]
        if "ACT-P09" in obs and "unknown kind" in obs.lower():
            problems.append("%s:unknown-kind" % tag)
        return obs

    def _redacted(obs):
        return "[REDACTED" in obs and "sensitive path" in obs

    if case_name == "A":
        cli = need("client_log")
        srv = need("server_krb5kdc")
        if cli:
            if _redacted(cli):
                problems.append("client_log:redacted-by-act")
            else:
                low = cli.lower()
                if not any(w in low for w in ("kinit", "password", "preauth", "failed", "incorrect")):
                    problems.append("client_log:no-auth-failure-text")
        if srv:
            if not any(w in srv for w in ("PREAUTH_FAILED", "Preauthentication failed",
                                          "DECRYPT_INTEGRITY_CHECK_FAILED", "CLIENT_NOT_FOUND")):
                problems.append("server_krb5kdc:missing-PREAUTH_FAILED")
        if cli and srv and not _redacted(cli):
            cli_mins = _extract_minutes(cli, "iso")
            srv_mins = _extract_minutes(srv, "krb") | _extract_minutes(srv, "iso")
            if not cli_mins or not srv_mins:
                problems.append("timestamps:missing(cli=%d,srv=%d)" % (len(cli_mins), len(srv_mins)))
            else:
                if min(abs(c - s) for c in cli_mins for s in srv_mins) > 2:
                    problems.append("timestamps:outside-same-minutes")

    elif case_name == "B":
        cli = need("client_log")
        svc = need("svc_httpd")
        conn = need("connect_443")
        ports = need("ports")
        ipa = need("ipa")
        if cli:
            if _redacted(cli):
                problems.append("client_log:redacted-by-act")
            else:
                low = cli.lower()
                if not any(w in low for w in ("443", "connect", "refused", "failed", "unreachable", "https", "cannot contact")):
                    problems.append("client_log:no-connection-failure-text")
        if svc and "ActiveState=inactive" not in svc and "inactive (dead)" not in svc.lower():
            problems.append("svc_httpd:not-inactive")
        if conn and not re.search(r"\b(refused|timed out|no route)\b", conn):
            problems.append("connect_443:not-closed")
        if ports:
            # Verify no LISTEN socket is bound to port 443.
            for line in ports.splitlines():
                if re.search(r":443\s", line) and "LISTEN" in line.upper():
                    problems.append("ports:443-still-listening")
                    break
        if ipa and not re.search(r"httpd\s+Service:\s*STOPPED", ipa, re.I):
            problems.append("ipa:httpd-not-stopped")

    elif case_name == "C":
        cli = need("client_log")
        dns = need("dns_srv")
        if cli:
            if _redacted(cli):
                problems.append("client_log:redacted-by-act")
            else:
                low = cli.lower()
                if "no-such-idm.example.mil" not in low:
                    problems.append("client_log:missing-bad-server-name")
                if not any(w in low for w in ("resolve", "lookup", "dns", "not found", "cannot", "failed", "could not", "srv", "nxdomain")):
                    problems.append("client_log:no-lookup-failure-text")
        if dns:
            if "ANSWER SECTION" not in dns or "idm1.example.mil" not in dns or " 88 " not in dns:
                problems.append("dns_srv:missing-srv-answer")

    elif case_name == "D":
        cli = need("client_log")
        ipa = need("ipa")
        derr = need("dirsrv_errors")
        dacc = need("dirsrv_access")
        herr = need("httpd_error_log")
        jrn = need("journal")
        tm = need("time")
        if cli:
            if _redacted(cli):
                problems.append("client_log:redacted-by-act")
            elif not any(w in cli.lower() for w in ("configured", "success", "complete", "enrolled", "ipaclient")):
                problems.append("client_log:no-install-text")
        if ipa and not re.search(r"Directory Service:\s*RUNNING", ipa, re.I):
            problems.append("ipa:missing-dirsrv-running")
        if derr and not any(w in derr for w in ("slapd", "INFO", "WARNING", "ERR", "DEBUG", "started")):
            problems.append("dirsrv_errors:no-real-lines")
        if dacc and not any(w in dacc for w in ("conn=", "op=", "RESULT")):
            problems.append("dirsrv_access:no-real-lines")
        if herr and not any(w in herr for w in ("apache", "httpd", "wsgi", "ipa", "mpm", "notice", "error", "[")):
            problems.append("httpd_error_log:no-real-lines")
        if jrn and not re.search(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", jrn):
            problems.append("journal:no-iso-lines")
        if tm and not re.search(r"date:\s*\n\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", tm):
            problems.append("time:no-date-iso")

    else:
        raise SystemExit("unknown case: " + case_name)

    problems.extend(_check_no_secrets(by_tag, secrets))
    if problems:
        print("FAIL " + ",".join(problems))
        return 1
    print("OK")
    return 0


def main():
    if len(sys.argv) < 2:
        print("usage: idm_check.py <write-script|check-case|check-summary|snapshot-server> ...", file=sys.stderr)
        return 2
    sub = sys.argv[1]
    rest = sys.argv[2:]
    if sub == "write-script":
        return cmd_write_script(rest)
    if sub == "check-case":
        return cmd_check_case(rest)
    if sub == "check-summary":
        return cmd_check_summary(rest)
    if sub == "snapshot-server":
        return cmd_snapshot_server(rest)
    print("unknown subcommand: " + sub, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
