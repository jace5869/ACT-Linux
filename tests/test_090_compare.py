"""Unit tests for ACT 0.9.0 piece 3: compare (pure functions)."""
import ast
import csv
import io
import os
import re
import runpy
import stat
import tempfile
import unittest
from pathlib import Path

ACT = str(Path(__file__).resolve().parents[1] / "act")
_MODULE = None


def _load_act():
    global _MODULE
    if _MODULE is None:
        _MODULE = runpy.run_path(ACT)
    return _MODULE


def _compare_block_source():
    text = Path(ACT).read_text(encoding="utf-8")
    start = text.index("# --- compare: begin")
    end = text.index("# --- compare: end") + len("# --- compare: end")
    return text[start:end]


def _write(root, rel, content, mode=0o644):
    full = os.path.join(root, rel.lstrip("/"))
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)
    os.chmod(full, mode)
    return full


def _fake_runner(mapping):
    calls = []

    def run(argv):
        key = tuple(argv)
        calls.append(key)
        if key not in mapping:
            return 127, ""
        val = mapping[key]
        if isinstance(val, Exception):
            raise val
        return val

    run.calls = calls
    return run


def _make_base_root(tmpdir, hostname="web01.example.com", fips="0",
                    cmdline="BOOT_IMAGE=(hd0,gpt2)/vmlinuz-5.14.0 root=UUID=11111111-1111-1111-1111-111111111111 ro fips=0 audit=1",
                    authselect="sssd\nwith-faillock\nwith-pwhistory\n",
                    pam_system="auth required pam_faillock.so preauth\npassword required pam_pwquality.so minlen=14\n",
                    chrony="pool 2.rhel.pool.ntp.org iburst\nbindaddress 10.0.0.1\nbindcmdaddress 127.0.0.1\n",
                    extra_passwd="", extra_group="",
                    limits="* hard core 0\n* hard maxlogins 10\n",
                    audit_rules="-b 8192\n-f 1\n-w /etc/passwd -p wa -k identity\n",
                    sysconfig_sshd=None,
                    machine_id="11111111111111111111111111111111"):
    _write(tmpdir, "/proc/sys/crypto/fips_enabled", fips + "\n")
    _write(tmpdir, "/proc/cmdline", cmdline + "\n")
    if authselect is not None:
        _write(tmpdir, "/etc/authselect/authselect.conf", authselect)
    if pam_system is not None:
        _write(tmpdir, "/etc/pam.d/system-auth", pam_system)
        _write(tmpdir, "/etc/pam.d/password-auth", pam_system)
        _write(tmpdir, "/etc/pam.d/sshd", "auth include password-auth\naccount include password-auth\n")
    _write(tmpdir, "/etc/chrony.conf", chrony)
    _write(tmpdir, "/etc/security/limits.conf", limits)
    _write(tmpdir, "/etc/security/limits.d/99-stig.conf", "* soft core 0\n")
    _write(tmpdir, "/etc/audit/rules.d/10-base.rules", audit_rules)
    _write(tmpdir, "/etc/passwd",
           "root:x:0:0:root:/root:/bin/bash\n"
           "sshd:x:74:74:Privilege-separated SSH:/var/empty/sshd:/sbin/nologin\n"
           + extra_passwd, mode=0o644)
    _write(tmpdir, "/etc/group",
           "root:x:0:\n"
           "sshd:x:74:\n"
           + extra_group, mode=0o644)
    _write(tmpdir, "/etc/shadow", "root:$6$saltsalt$supersecrethashvalue:19000:0:99999:7:::\n", mode=0o600)
    _write(tmpdir, "/etc/machine-id", machine_id + "\n", mode=0o444)
    _write(tmpdir, "/etc/hostname", hostname + "\n", mode=0o644)
    if sysconfig_sshd is not None:
        _write(tmpdir, "/etc/sysconfig/sshd", sysconfig_sshd)
    for d in ("/var/log", "/usr/bin", "/usr/sbin", "/usr/lib64", "/var/spool/cron", "/home", "/root"):
        os.makedirs(os.path.join(tmpdir, d.lstrip("/")), exist_ok=True)


def _rhel8_cmds():
    return {
        ("rpm", "-qa", "--qf", "%{NAME} %{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n"): (0, (
            "gpg-pubkey (none) 0:ced7258b-6525146f\n"
            "gpg-pubkey (none) 0:aaa11111-22222222\n"
            "kernel x86_64 0:4.18.0-553.el8_10\n"
            "kernel x86_64 0:4.18.0-553.8.1.el8_10\n"
            "openssh-server x86_64 0:8.0p1-24.el8_10\n"
            "katello-ca-consumer-web01.example.com noarch 0:1.0-1\n"
        )),
        ("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--full"): (0, (
            "sshd.service enabled\n"
            "auditd.service enabled\n"
            "serial-getty@ttyS0.service enabled\n"
            "run-12345.service transient\n"
        )),
        ("systemctl", "list-units", "--all", "--type=service", "--no-legend", "--no-pager", "--full"): (0, (
            "sshd.service loaded active running OpenSSH server daemon\n"
            "● auditd.service loaded failed failed Security Auditing Service\n"
            "session-42.scope loaded active running Session 42\n"
        )),
        ("sysctl", "-a"): (0, (
            "kernel.hostname = web01.example.com\n"
            "kernel.randomize_va_space = 2\n"
            "kernel.random.entropy_avail = 256\n"
            "net.ipv4.conf.all.accept_redirects = 0\n"
            "net.ipv4.conf.ens192.rp_filter = 1\n"
            "net.ipv4.ip_forward = 0\n"
            "fs.file-nr = 100\t0\t999999\n"
        )),
        ("sshd", "-T"): (0, (
            "permitrootlogin no\n"
            "passwordauthentication no\n"
            "listenaddress 10.0.0.1:22\n"
            "hostkey /etc/ssh/ssh_host_rsa_key\n"
            "hostkey /etc/ssh/ssh_host_ed25519_key\n"
            "pubkeyacceptedkeytypes ssh-ed25519,rsa-sha2-512\n"
        )),
        ("update-crypto-policies", "--show"): (0, "DEFAULT\n"),
        ("getenforce",): (0, "Enforcing\n"),
        ("getsebool", "-a"): (0, "httpd_can_network_connect --> off\n"),
        ("semanage", "export"): (0, (
            "boolean -D\n"
            "boolean -m --off httpd_can_network_connect\n"
            "interface -a -t netif_t -p ipv4 ens192\n"
            "node -a -M 255.255.255.255 -p ipv4 -t node_t 10.0.0.1\n"
        )),
        ("firewall-cmd", "--list-all-zones"): (0, (
            "block\n"
            "  target: %%REJECT%%\n"
            "  services: \n"
            "public (active)\n"
            "  target: default\n"
            "  interfaces: ens192\n"
            "  services: ssh cockpit dhcpv6-client\n"
            "  ports: 443/tcp\n"
            "  rich rules:\n"
            "    rule family=\"ipv4\" source address=\"10.0.0.0/24\" accept\n"
        )),
        ("findmnt", "-rn", "-o", "TARGET,FSTYPE,OPTIONS"): (0, (
            "/ xfs rw,relatime,seclabel,attr2,inode64\n"
            "/dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,seclabel\n"
            "/var/log/audit xfs rw,nosuid,nodev,noexec,relatime,seclabel\n"
            "/proc proc rw,nosuid,nodev,noexec,relatime\n"
            "/sys sysfs rw,nosuid,nodev,noexec,relatime\n"
            "/data/web01 xfs rw,relatime,seclabel\n"
        )),
        ("auditctl", "-l"): (0, (
            "-b 8192\n"
            "-f 1\n"
            "-w /var/lib/app-web01 -p wa -k app\n"
        )),
    }


def _rhel9_cmds():
    cmds = _rhel8_cmds()
    cmds[("rpm", "-qa", "--qf", "%{NAME} %{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n")] = (0, (
        "gpg-pubkey (none) 0:b86b3716-61e69f29\n"
        "kernel x86_64 0:5.14.0-427.el9_4\n"
        "openssh-server x86_64 0:8.7p1-38.el9_4\n"
        "katello-ca-consumer-web02.example.com noarch 0:1.0-1\n"
    ))
    cmds[("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--full")] = (0, (
        "sshd.service enabled enabled\n"
        "auditd.service enabled enabled\n"
        "serial-getty@ttyS1.service enabled disabled\n"
    ))
    cmds[("sshd", "-T")] = (0, (
        "permitrootlogin no\n"
        "passwordauthentication no\n"
        "listenaddress 10.0.0.2:22\n"
        "hostkey /etc/ssh/ssh_host_ecdsa_key\n"
        "pubkeyacceptedalgorithms ssh-ed25519,rsa-sha2-512\n"
    ))
    cmds[("update-crypto-policies", "--show")] = (0, "FIPS\n")
    cmds[("sysctl", "-a")] = (0, (
        "kernel.hostname = web02.example.com\n"
        "kernel.randomize_va_space = 2\n"
        "net.ipv4.conf.all.accept_redirects = 0\n"
        "net.ipv4.conf.eth0.rp_filter = 0\n"
        "net.ipv4.ip_forward = 0\n"
    ))
    cmds[("semanage", "export")] = (0, (
        "boolean -D\n"
        "boolean -m --off httpd_can_network_connect\n"
        "interface -a -t netif_t -p ipv4 eth0\n"
        "node -a -M 255.255.255.255 -p ipv4 -t node_t 10.0.0.2\n"
    ))
    cmds[("firewall-cmd", "--list-all-zones")] = (0, (
        "public (default, active)\n"
        "  target: default\n"
        "  interfaces: eth0\n"
        "  services: ssh\n"
        "  ports: 443/tcp\n"
        "  rich rules:\n"
        "    rule family=\"ipv4\" source address=\"10.0.0.0/24\" accept\n"
    ))
    cmds[("findmnt", "-rn", "-o", "TARGET,FSTYPE,OPTIONS")] = (0, (
        "/ xfs rw,relatime,seclabel,attr2,inode64\n"
        "/dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,seclabel\n"
        "/var/log/audit xfs rw,nosuid,nodev,noexec,relatime,seclabel\n"
        "/data/web02 xfs rw,relatime,seclabel\n"
    ))
    cmds[("auditctl", "-l")] = (0, (
        "-b 8192\n"
        "-f 1\n"
        "-w /var/lib/app-web02 -p wa -k app\n"
    ))
    return cmds


def _rhel10_cmds():
    cmds = _rhel9_cmds()
    cmds[("rpm", "-qa", "--qf", "%{NAME} %{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n")] = (0, (
        "libgcc x86_64 0:14.4.1-5.el10_3\n"
        "openssh-server x86_64 0:9.9p1-7.el10\n"
    ))
    cmds[("systemctl", "list-units", "--all", "--type=service", "--no-legend", "--no-pager", "--full")] = (
        1,
        "System has not been booted with systemd as init system (PID 1). Can't operate.\n"
        "Failed to connect to system scope bus via local transport: Host is down\n",
    )
    cmds[("update-crypto-policies", "--show")] = (0, "DEFAULT\n")
    cmds[("findmnt", "-rn", "-o", "TARGET,FSTYPE,OPTIONS")] = (0, (
        "/ xfs rw,relatime,seclabel,attr2,inode64\n"
        "/dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,context=\"system_u:object_r:container_file_t:s0:c271,c914\",size=64000k,inode64\n"
        "/etc/hosts tmpfs rw,nosuid,nodev,relatime,seclabel,size=2309872k,nr_inodes=577468\n"
        "/run/.containerenv tmpfs rw,nosuid,nodev,relatime,seclabel\n"
        "/run/secrets tmpfs rw,nosuid,nodev,relatime,seclabel\n"
    ))
    return cmds


class TestCompareStructure(unittest.TestCase):
    def test_block_markers_and_no_direct_process_calls(self):
        text = Path(ACT).read_text(encoding="utf-8")
        self.assertEqual(text.count("# --- compare: begin"), 1)
        self.assertEqual(text.count("# --- compare: end"), 1)
        block = _compare_block_source()
        tree = ast.parse(block)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                if isinstance(node.func, ast.Attribute):
                    self.assertNotIn(node.func.attr, ("system", "popen", "Popen", "check_output", "check_call"))
                if isinstance(node.func, ast.Name):
                    self.assertNotEqual(node.func.id, "exec")
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "subprocess")
        self.assertNotIn("compliant", block.lower())


class TestCompareFixtures(unittest.TestCase):
    def setUp(self):
        self.m = _load_act()
        self.topics = list(self.m["COMPARE_TOPICS"])

    def test_ssh_authentication_methods_are_settings(self):
        def facts(methods):
            with tempfile.TemporaryDirectory() as root:
                _write(root, "/etc/ssh/sshd_config",
                       "PreferredAuthentications password key\nMatch User deploy\n"
                       " AuthenticationMethods %s\n PubkeyAuthentication key password\n"
                       " KbdInteractiveAuthentication password\n" % methods)
                run = _fake_runner({("sshd", "-T"): (0, "authenticationmethods %s\n" % methods)})
                return self.m["collect_facts"](["ssh"], run, root)
        here = facts("password publickey")
        items = here["ssh"]["items"]
        self.assertEqual("password key", items["preferredauthentications"])
        self.assertEqual("key password", items["[002] Match User deploy: pubkeyauthentication"])
        self.assertEqual("password", items["[003] Match User deploy: kbdinteractiveauthentication"])
        diff = self.m["diff_facts"](here, facts("password"))
        self.assertEqual({"authenticationmethods", "[001] Match User deploy: authenticationmethods"},
                         {row["key"] for row in diff["ssh"]["differs"]})
        self.assertIn("password publickey", self.m["render_compare"](diff, width=180))

    def test_typed_settings_survive_helper_and_diff(self):
        from unittest import mock
        g = self.m["collect_facts"].__globals__
        topics = ["pam", "selinux", "audit"]
        def facts(flags, retry, state, tag):
            with tempfile.TemporaryDirectory() as root:
                _make_base_root(root, pam_system=(
                    "auth sufficient pam_unix.so try_first_pass %s\n"
                    "password requisite pam_pwquality.so authtok_type= retry=%s\n" % (flags, retry)),
                    audit_rules="-w /etc/passwd -p wa -k %s\n" % tag)
                commands = _rhel8_cmds()
                commands[("getsebool", "-a")] = (0, "ftpd_use_passive_mode --> %s\n" % state)
                commands[("auditctl", "-l")] = (0, "-a always,exit -F key=%s\n" % tag)
                runner = _fake_runner(commands)
                with mock.patch.dict(g, _peer_run=lambda argv: runner(argv) + (False,)):
                    rows = g["_fact_records"](topics, root)
                    return g["_peer_records"]("facts", dict(topics=topics), rows)
        here = facts("nullok", 3, "on", "identity")
        peer = facts("nodelay", 10, "off", "access")
        diff = g["diff_facts"](here, peer)
        for topic in topics:
            self.assertEqual("differs", diff[topic]["status"])
        for value in ("try_first_pass nullok", "try_first_pass nodelay", "authtok_type= retry=3",
                      "authtok_type= retry=10", "-F key=identity", "-k access", "bool.ftpd_use_passive_mode"):
            self.assertIn(value, str(diff))
        self.assertEqual("on", diff["selinux"]["differs"][0]["here"])
        evidence = g["_compare_evidence"](diff, "web02")
        for value in ("retry=3", "retry=10", "nullok", "nodelay", "-F key=access"):
            self.assertIn(value, evidence)
        self.assertIn("retry=10", g["render_compare"](diff, "web02", width=80))

    def test_quoted_credentials_removed_and_boot_last_value_visible(self):
        with tempfile.TemporaryDirectory() as root:
            _make_base_root(root, cmdline='password="alpha bravo" inst.vncpassword="a b" audit=0 audit=1',
                            pam_system='auth required pam_ldap.so bindpw="alpha bravo" retry=3\n',
                            chrony='server "host one" password="alpha bravo" iburst\n',
                            limits='"user one" hard core "zero one" password="alpha bravo"\n')
            here = self.m["collect_facts"](["boot", "pam", "chrony", "limits"], _fake_runner({}), root)
            self.assertEqual({"audit": ["0", "1"]}, here["boot"]["items"])
            self.assertNotIn("bravo", repr(here))
            self.assertIn("retry=3", here["pam"]["items"]["system-auth[01]"])
            self.assertIn("host one", here["chrony"]["items"]["server[01]"])
            self.assertIn("zero one", here["limits"]["items"]["user one hard core"])
            _write(root, "/proc/cmdline", "audit=1 audit=0")
            peer = self.m["collect_facts"](["boot"], _fake_runner({}), root)
            diff = self.m["diff_facts"]({"boot": here["boot"]}, peer)
            self.assertEqual("differs", diff["boot"]["status"])
            screen = self.m["render_compare"](diff, "web02")
            self.assertIn("1 (last of 0, 1)", screen)
            self.assertIn("0 (last of 1, 0)", screen)
            _write(root, "/proc/cmdline", 'audit=1 password="alpha bravo')
            bad = self.m["collect_facts"](["boot"], _fake_runner({}), root)
            self.assertEqual("incomplete", bad["boot"]["status"])
            self.assertNotIn("bravo", str(bad))

    def test_globs_and_unreadable_inputs(self):
        topics = ["chrony", "limits", "ssh", "audit"]
        with tempfile.TemporaryDirectory() as root:
            _make_base_root(root, chrony='include "/etc/chrony.d/*.conf"\n')
            _write(root, "/etc/ssh/sshd_config", "Include sshd_config.d/*.conf\n")
            paths = ["/etc/chrony.d/server.conf", "/etc/security/limits.d/extra.conf",
                     "/etc/ssh/sshd_config.d/login.conf", "/etc/audit/rules.d/extra.rules"]
            def collect():
                return self.m["collect_facts"](topics, _fake_runner(_rhel8_cmds()), root)
            self.assertEqual("incomplete", collect()["chrony"]["status"])
            for i, contents in enumerate((("server one", "* soft nproc 30", "MaxSessions 8", "-f 2"),
                                          ("server two", "* soft nproc 40", "MaxSessions 9", "-f 0"))):
                for path, line in zip(paths, contents):
                    _write(root, path, line)
                if i == 0:
                    here = collect()
            diff = self.m["diff_facts"](here, collect())
            for topic, path in zip(topics, paths):
                self.assertEqual("differs", diff[topic]["status"], topic)
                file = Path(root + path)
                file.unlink()
                file.symlink_to("/etc/shadow")
                data = collect()[topic]
                self.assertEqual("incomplete", data["status"], topic)
                self.assertIn(path, str(data["notes"]))
            _write(root, "/etc/chrony.conf", "include /etc/chrony.keys\n")
            self.assertEqual("incomplete", collect()["chrony"]["status"])

    def test_services_typed_instances_and_shared_missing_runtime(self):
        with tempfile.TemporaryDirectory() as root:
            run = _fake_runner(_rhel8_cmds())
            here = self.m["collect_facts"](["services"], run, root)
            self.assertIn("file:serial-getty@ttyS0.service", here["services"]["items"])
            self.assertEqual("ok", here["services"]["status"])
            files = self.m["collect_facts"](["services"], _fake_runner(_rhel10_cmds()), root)
            both = self.m["diff_facts"](files, files)
            screen = self.m["render_compare"](both, "web02.example.com")
            self.assertIn("web02", screen.splitlines()[0])
            self.assertNotIn("example.com", screen.splitlines()[0])
            self.assertNotIn("incomplete", screen)
            self.assertIn("unit files only", screen)
            self.assertNotIn("redacted or invalid keys", screen)
            partial = self.m["diff_facts"](files, here)
            self.assertEqual("incomplete", partial["services"]["status"])

    def test_rhel8_collect_and_sysconfig_sshd(self):
        with tempfile.TemporaryDirectory() as root:
            _make_base_root(root, sysconfig_sshd="CRYPTO_POLICY='-oCiphers=aes256-ctr'\n# comment\n")
            run = _fake_runner(_rhel8_cmds())
            facts = self.m["collect_facts"](self.topics, run, root)
            self.assertEqual(facts["packages"]["status"], "ok")
            self.assertEqual(len(facts["packages"]["items"]["kernel.x86_64"]), 2)
            self.assertEqual(len(facts["packages"]["items"]["gpg-pubkey"]), 2)
            self.assertEqual(facts["services"]["status"], "ok")
            self.assertEqual(facts["services"]["items"]["file:sshd.service"], "enabled")
            self.assertNotIn("file:run-12345.service", facts["services"]["items"])
            self.assertEqual(facts["services"]["items"]["state:auditd.service"], "loaded/failed/failed")
            self.assertEqual(facts["ssh"]["items"]["sysconfig.CRYPTO_POLICY"], "-oCiphers=aes256-ctr")
            self.assertNotIn("kernel.random.entropy_avail", facts["sysctl"]["items"])
            self.assertNotIn("fs.file-nr", facts["sysctl"]["items"])
            self.assertEqual(facts["firewall"]["status"], "ok")
            self.assertNotIn("zone.block.target", facts["firewall"]["items"])
            self.assertIn("zone.public.rich_rules", facts["firewall"]["items"])
            self.assertIn("/dev/shm", facts["mounts"]["items"])
            self.assertNotIn("/proc", facts["mounts"]["items"])
            self.assertNotIn("/sys", facts["mounts"]["items"])
            # Never ran fips-mode-setup
            self.assertFalse(any(argv[0] == "fips-mode-setup" for argv in run.calls))

    def test_rhel9_vs_rhel8_major_diff_first_no_pkg_versions(self):
        with tempfile.TemporaryDirectory() as r8, tempfile.TemporaryDirectory() as r9:
            _make_base_root(r8, hostname="web01.example.com", fips="0")
            _make_base_root(r9, hostname="web02.example.com", fips="1")
            f8 = self.m["collect_facts"](self.topics, _fake_runner(_rhel8_cmds()), r8)
            f9 = self.m["collect_facts"](self.topics, _fake_runner(_rhel9_cmds()), r9)
            diff = self.m["diff_facts"](f8, f9, {
                "here_host": "web01.example.com",
                "peer_host": "web02.example.com",
                "here_major": 8,
                "peer_major": 9,
            })
            # Same package installed on both sides with different version must NOT differ!
            pkg_keys = [d["key"] for d in diff["packages"]["differs"]]
            self.assertNotIn("kernel.x86_64", pkg_keys)
            self.assertNotIn("openssh-server.x86_64", pkg_keys)
            # Major version notice must be the VERY FIRST line!
            out = self.m["render_compare"](diff, "web02", width=80)
            first_line = out.splitlines()[0]
            self.assertIn("8 vs 9", first_line)
            self.assertIn("package versions not compared", first_line.lower())
            self.assertIn("Your STIG scan is the proof.", out)
            self.assertNotIn("compliant", out.lower())

    def test_rhel10_container_outputs(self):
        with tempfile.TemporaryDirectory() as root:
            _make_base_root(
                root,
                authselect=None,
                pam_system=(
                    "auth sufficient pam_unix.so try_first_pass nullok\n"
                    "password requisite pam_pwquality.so try_first_pass local_users_only retry=3 authtok_type=\n"
                    "password sufficient pam_unix.so try_first_pass use_authtok nullok sha512 shadow\n"
                ),
            )
            run = _fake_runner(_rhel10_cmds())
            facts = self.m["collect_facts"](self.topics, run, root)
            self.assertEqual(facts["services"]["status"], "incomplete")
            self.assertIn("file:sshd.service", facts["services"]["items"])
            self.assertEqual(facts["crypto"]["status"], "ok")
            self.assertEqual(facts["crypto"]["items"]["crypto_policy"], "DEFAULT")
            self.assertEqual(facts["mounts"]["status"], "ok")
            self.assertNotIn("/etc/hosts", facts["mounts"]["items"])
            self.assertNotIn("/run/.containerenv", facts["mounts"]["items"])
            self.assertNotIn("/run/secrets", facts["mounts"]["items"])
            self.assertIn("/dev/shm", facts["mounts"]["items"])
            self.assertIn(":s0:[MCS]", facts["mounts"]["items"]["/dev/shm"])
            self.assertNotIn("c914", facts["mounts"]["items"]["/dev/shm"])
            self.assertEqual(facts["pam"]["status"], "ok")
            self.assertIn("try_first_pass nullok", facts["pam"]["items"]["system-auth[01]"])
            self.assertIn("authtok_type=", facts["pam"]["items"]["system-auth[02]"])
            self.assertIn("try_first_pass use_authtok", facts["pam"]["items"]["system-auth[03]"])
            self.assertFalse(any(argv[0] == "fips-mode-setup" for argv in run.calls))

    def test_stig_preset_ignores_package_versions(self):
        here = {"packages": {"status": "ok", "items": {"openssl.x86_64": "1:3.0.7-1.el9", "vim.x86_64": "2:9.0-1.el9"}}}
        peer = {"packages": {"status": "ok", "items": {"openssl.x86_64": "1:3.0.7-9.el9", "aide.x86_64": "0:0.16-1.el9"}}}
        diff = self.m["diff_facts"](here, peer, {"preset": "stig"})
        keys = [d["key"] for d in diff["packages"]["differs"]]
        self.assertNotIn("openssl.x86_64", keys)
        self.assertIn("vim.x86_64", keys)
        self.assertIn("aide.x86_64", keys)

    def test_missing_tools_distinguish_unavailable_incomplete_equal(self):
        with tempfile.TemporaryDirectory() as root:
            empty_run = _fake_runner({})
            facts_missing = self.m["collect_facts"](self.topics, empty_run, root)
            for t in self.topics:
                if t in ("boot", "pam", "chrony", "limits", "accounts", "files"):
                    status = "ok"
                elif t in ("ssh", "crypto", "audit"):
                    status = "incomplete"
                else:
                    status = "unavailable"
                self.assertEqual(facts_missing[t]["status"], status, t)
                self.assertEqual({}, facts_missing[t]["items"])

            # Partial selinux (semanage missing) + firewalld stopped (rc=252) + equal crypto
            _write(root, "/proc/sys/crypto/fips_enabled", "1\n")
            partial_run = _fake_runner({
                ("getenforce",): (0, "Enforcing\n"),
                ("getsebool", "-a"): (0, "httpd_can_network_connect --> off\n"),
                ("semanage", "export"): (127, ""),
                ("firewall-cmd", "--list-all-zones"): (252, "FirewallD is not running\n"),
                ("update-crypto-policies", "--show"): (0, "FIPS\n"),
            })
            f_here = self.m["collect_facts"](["selinux", "firewall", "crypto"], partial_run, root)
            self.assertEqual(f_here["selinux"]["status"], "incomplete")
            self.assertEqual(f_here["firewall"]["status"], "unavailable")
            self.assertEqual(f_here["crypto"]["status"], "ok")

            f_peer = {
                "selinux": {"status": "ok", "items": {
                    "mode": "Enforcing",
                    "bool.httpd_can_network_connect": "off",
                    "semanage:port:001": "port -a -t http_port_t -p tcp 8080",
                }},
                "firewall": {"status": "ok", "items": {"zone.public.target": "default"}},
                "crypto": {"status": "ok", "items": {"crypto_policy": "FIPS", "fips_enabled": "1"}},
            }
            diff = self.m["diff_facts"](f_here, f_peer, {})
            self.assertEqual(diff["selinux"]["status"], "incomplete")
            # semanage:* must NOT falsely show up as missing!
            self.assertEqual(diff["selinux"]["differs"], [])
            self.assertEqual(diff["firewall"]["status"], "unavailable")
            self.assertEqual(diff["firewall"]["differs"], [])
            self.assertEqual(diff["crypto"]["status"], "equal")

            rendered = self.m["render_compare"](diff, "web02", width=80)
            self.assertIn("incomplete", rendered)
            self.assertIn("not available", rendered)
            self.assertIn("equal", rendered)

    def test_empty_new_server_and_partial_sources(self):
        topics = ["audit", "limits", "chrony", "pam", "ssh", "accounts", "boot", "crypto", "files"]
        with tempfile.TemporaryDirectory() as new, tempfile.TemporaryDirectory() as reference:
            _make_base_root(reference)
            _write(reference, "/etc/ssh/sshd_config", "MaxAuthTries 3\nInclude sshd_config.d/*.conf\n")
            _write(reference, "/etc/ssh/sshd_config.d/site.conf", "MaxSessions 8\n")
            _write(reference, "/etc/audit/rules.d/99-act.rules", "-w /etc/passwd -p wa -k act_identity\n")
            def facts(root):
                return self.m["collect_facts"](topics, _fake_runner({}), root)
            here, peer = facts(new), facts(reference)
            for left, right, side in ((here, peer, "here"), (peer, here, "peer")):
                diff = self.m["diff_facts"](left, right)
                for topic in topics:
                    rows = diff[topic]["differs"]
                    self.assertTrue(rows, topic)
                    self.assertTrue(all(r[side] is None for r in rows), topic)
                self.assertIn("rules.d/99-act.rules[001]", str(diff["audit"]["differs"]))
                self.assertIn("authselect.profile", str(diff["pam"]["differs"]))
                self.assertIn("maxauthtries", str(diff["ssh"]["differs"]))
                self.assertIn("maxsessions", str(diff["ssh"]["differs"]))
                self.assertIn("(missing)", self.m["render_compare"]({"audit": diff["audit"]}))
            for path in ("/etc/audit/rules.d/10-base.rules", "/etc/pam.d/system-auth"):
                link = Path(new + path)
                link.parent.mkdir(parents=True)
                link.symlink_to("/etc/shadow")
            partial = self.m["diff_facts"](facts(new), peer)
            for topic, blocked, visible in (("audit", "10-base.rules", "99-act.rules"),
                                            ("pam", "system-auth", "password-auth")):
                self.assertEqual("incomplete", partial[topic]["status"])
                self.assertIn(blocked, str(partial[topic]["notes"]))
                self.assertNotIn(blocked, str(partial[topic]["differs"]))
                self.assertIn(visible, str(partial[topic]["differs"]))

    def test_empty_dropins_and_ordered_matches(self):
        with tempfile.TemporaryDirectory() as root:
            _write(root, "/etc/chrony.conf", "sourcedir /run/chrony-dhcp\nconfdir /etc/chrony.d\n")
            _write(root, "/etc/ssh/sshd_config", "Include sshd_config.d/*.conf\nPasswordAuthentication no\n")
            def collect():
                return self.m["collect_facts"](["ssh", "chrony"], _fake_runner(_rhel8_cmds()), root)
            for empty in (False, True):
                if empty:
                    for directory in ("run/chrony-dhcp", "etc/chrony.d", "etc/ssh/sshd_config.d"):
                        Path(root, directory).mkdir(parents=True)
                for record in collect().values():
                    self.assertEqual("ok", record["status"], record)
            def scoped(first, last):
                _write(root, "/etc/ssh/sshd_config.d/site.conf",
                       "Match User deploy\n PasswordAuthentication=%s\n"
                       "Match User deploy\n PasswordAuthentication %s\n" % (first, last))
                return collect()
            here = scoped("yes", "no")
            self.assertEqual("no", here["ssh"]["items"]["passwordauthentication"])
            for there in (scoped("no", "no"), scoped("no", "yes")):
                diff = self.m["diff_facts"](here, there)
                self.assertEqual("differs", diff["ssh"]["status"])
                self.assertIn("Match User deploy: passwordauthentication", diff["ssh"]["differs"][0]["key"])
            _write(root, "/etc/chrony.d/extra.conf", "refclock PHC /dev/ptp0 poll 1\n")
            self.assertIn("refclock", collect()["chrony"]["items"])

    def test_each_single_setting_mutation_is_observable(self):
        # Mutate one input at a time, before parsing, filtering and normalization.
        commands = _rhel8_cmds()
        def command(program):
            return next(k for k in commands if k[0] == program)
        fixtures = {
            "packages": (command("rpm"), "app noarch 0:1A-1", [("1A", "1a")]),
            "services": (command("systemctl"), "sshd.service enabled", [("enabled", "disabled")]),
            "sysctl": (command("sysctl"), "net.ipv4.ip_forward = 1", [("1", "0")]),
            "ssh": (command("sshd"), "banner /etc/Banner\nport 22\nport 23",
                    [("Banner", "banner"), ("22", "24"), ("22\nport 23", "23\nport 22")]),
            "crypto": (command("update-crypto-policies"), "DEFAULT", [("DEFAULT", "FIPS")]),
            "selinux": (command("getsebool"), "httpd_can_network_connect --> on", [(" on", " off")]),
            "firewall": (command("firewall-cmd"), "public (active)\n  services: ssh\n  ports: 443/tcp",
                         [("ssh", "http"), ("443", "8443")]),
            "mounts": (command("findmnt"), "/home xfs rw,nodev,nosuid", [("nodev", "dev"), ("rw", "ro")]),
            "boot": ("/proc/cmdline", "ima_hash=sha256 hashdist=1 iommu.passthrough=1",
                     [("sha256", "sha512"), ("hashdist=1", "hashdist=0"), ("through=1", "through=0")]),
            "pam": ("/etc/pam.d/system-auth", "auth required pam_access.so accessfile=/etc/Login",
                    [("Login", "login"), ("required", "optional")]),
            "limits": ("/etc/security/limits.d/site.conf", "* hard core 10\n* hard core 20",
                       [("10", "15"), ("20", "25")]),
            "audit": ("/etc/audit/rules.d/site.rules", "-w /app-web01 -F key=Identity,stig+app",
                      [("Identity", "identity"), ("+app", "+svc"), ("-w ", "-W ")]),
            "chrony": ("/etc/chrony.conf", "refclock PHC /dev/ptp0 poll 2\nrefclock PHC /dev/ptp1 poll 3\n"
                       "ntsserverkey /etc/nts.key", [("poll 2", "poll 4"), ("poll 3", "poll 5"), ("nts.", "Nts.")]),
            "accounts": ("/etc/passwd", "operator:x:0:0::/:/bin/bash", [("x:0", "x:1")]),
            "files": ("/etc/site.conf", 0o600, [(0o600, 0o640)]),
        }
        self.assertEqual(set(self.topics), set(fixtures))
        with tempfile.TemporaryDirectory() as root:
            for topic, (source, base, changes) in fixtures.items():
                def collect(value):
                    if topic == "files":
                        _write(root, source, "", mode=value)
                    elif isinstance(source, tuple):
                        commands[source] = (0, value)
                    else:
                        _write(root, source, value)
                    return self.m["collect_facts"]([topic], _fake_runner(commands), root, salt=b"s" * 32)
                here = collect(base)
                self.assertEqual("ok", here[topic]["status"], topic)
                self.assertEqual("equal", self.m["diff_facts"](here, collect(base))[topic]["status"])
                for old, new in changes:
                    with self.subTest(topic=topic, changed=old):
                        there = collect(new if topic == "files" else base.replace(old, new, 1))
                        result = self.m["diff_facts"](here, there)[topic]
                        self.assertEqual("differs", result["status"], result)
                        self.assertTrue(result["differs"])


class TestHostBoundAllTopics(unittest.TestCase):
    def setUp(self):
        self.m = _load_act()
        self.topics = list(self.m["COMPARE_TOPICS"])

    def test_listen_address_requires_own_ip_and_same_port(self):
        special = ["0.0.0.0", "127.0.0.1", "::", "::1"]
        context = dict(here_ips=special + ["10.0.0.1", "2001:db8::1"],
                       peer_ips=special + ["10.0.0.2", "2001:db8::2"])
        def facts(address):
            return dict(ssh=dict(status="ok", items={"listenaddress": [address]}))
        cases = [
            ("10.0.0.1:22", "10.0.0.2:22", "expected"),
            ("10.0.0.1", "10.0.0.2", "expected"),
            ("[2001:db8::1]:22", "[2001:db8::2]:22", "expected"),
            ("127.0.0.1:22", "0.0.0.0:22", "differs"),
            ("[::]:22", "[::1]:22", "differs"),
            ("10.0.0.1:22", "[::]:22", "differs"),
            ("10.0.0.2:22", "10.0.0.1:22", "differs"),
            ("10.0.0.1:22", "10.0.0.2:23", "differs"),
        ]
        for left, right, category in cases:
            with self.subTest(left=left, right=right):
                result = self.m["diff_facts"](facts(left), facts(right), context)["ssh"]
                self.assertEqual(1, len(result[category]), result)

    def test_boot_and_semanage_normalize_only_own_addresses(self):
        context = dict(here_ips=["10.0.0.1", "2001:db8::1"], peer_ips=["10.0.0.2", "2001:db8::2"],
                       here_host="web01", peer_host="web02")
        def facts(address, dns, gateway, subnet, host):
            with tempfile.TemporaryDirectory() as root:
                _write(root, "/proc/cmdline", "nameserver=%s nameserver=2001:db8::%s "
                       "rd.route=192.0.2.0/24:%s:eth0 ip=%s::10.0.0.254:24:%s:eth0:none"
                       % (dns, address[-1], gateway, address, host))
                cmds = _rhel8_cmds()
                cmds[("semanage", "export")] = (0, "node -a -t node_t %s\n"
                    "node -a -M 255.255.0.0 -t node_t %s\ninterface -a -t netif_t %s\n"
                    % (address, subnet, subnet))
                return self.m["collect_facts"](["boot", "selinux"], _fake_runner(cmds), root)
        here = facts("10.0.0.1", "10.0.0.1", "10.0.0.1", "10.1.0.0", "web01")
        peer = facts("10.0.0.2", "10.0.0.2", "10.0.0.2", "192.168.0.0", "web01")
        diff = self.m["diff_facts"](here, peer, context)
        self.assertEqual({"ip", "nameserver", "rd.route"}, {r["key"] for r in diff["boot"]["expected"]})
        self.assertEqual(["semanage:node:001"], [r["key"] for r in diff["selinux"]["expected"]])
        self.assertEqual({"semanage:node:002", "semanage:interface:001"},
                         {r["key"] for r in diff["selinux"]["differs"]})
        peer = facts("10.0.0.2", "192.0.2.53", "192.0.2.1", "10.1.0.0", "web02")
        diff = self.m["diff_facts"](here, peer, context)
        self.assertEqual({"ip", "nameserver", "rd.route"}, {r["key"] for r in diff["boot"]["differs"]})

    def test_only_the_identity_token_is_expected(self):
        context = dict(here_host="web01", peer_host="web02", here_ips=["10.0.0.1"], peer_ips=["10.0.0.2"])
        cases = [
            ("audit", "runtime[001]", "-w /app-web01 -k Identity", "-w /app-web02 -k identity"),
            ("audit", "runtime[001]", "-w /etc/passwd -k web01", "-w /etc/passwd -k web02"),
            ("pam", "sshd[01]", "auth required /web01/Site", "auth required /web02/site"),
            ("ssh", "listenaddress", ["10.0.0.1:22"], ["10.0.0.2:2222"]),
            ("ssh", "allowusers", ["alice, bob", "eve"], ["alice", "bob, eve"]),
            ("boot", "console", "ttyS0,9600", "ttyS1,115200"),
            ("chrony", "server[01]", "10.0.0.1 iburst", "10.0.0.2 prefer"),
            ("selinux", "semanage:interface:001", "interface -t public_t ens1", "interface -t internal_t ens2"),
        ]
        for topic, key, left, right in cases:
            with self.subTest(topic=topic, key=key):
                here = {topic: dict(status="ok", items={key: left})}
                peer = {topic: dict(status="ok", items={key: right})}
                diff = self.m["diff_facts"](here, peer, context)
                self.assertEqual("differs", diff[topic]["status"])

    def test_host_bound_value_in_every_topic(self):
        with tempfile.TemporaryDirectory() as r1, tempfile.TemporaryDirectory() as r2:
            _make_base_root(
                r1,
                hostname="web01.example.com",
                cmdline="BOOT_IMAGE=(hd0,gpt2)/vmlinuz-1 root=UUID=11111111-1111-1111-1111-111111111111 rd.lvm.lv=vg1/root ro audit=1",
                pam_system="auth required pam_access.so accessfile=/etc/security/access-web01.conf\n",
                chrony="pool 2.rhel.pool.ntp.org iburst\nbindaddress 10.0.0.1\n",
                extra_passwd="WEB01$:x:5001:5001::/:/sbin/nologin\n",
                extra_group="WEB01$:x:5001:\n",
                limits="* hard core 0\n@svc_web01 hard nofile 65536\n",
                audit_rules="-b 8192\n-w /var/lib/app-web01 -p wa -k app\n",
                machine_id="11111111111111111111111111111111",
            )
            _make_base_root(
                r2,
                hostname="web02.example.com",
                cmdline="BOOT_IMAGE=(hd0,gpt2)/vmlinuz-2 root=UUID=22222222-2222-2222-2222-222222222222 rd.lvm.lv=vg2/root ro audit=1",
                pam_system="auth required pam_access.so accessfile=/etc/security/access-web02.conf\n",
                chrony="pool 2.rhel.pool.ntp.org iburst\nbindaddress 10.0.0.2\n",
                extra_passwd="WEB02$:x:5002:5002::/:/sbin/nologin\n",
                extra_group="WEB02$:x:5002:\n",
                limits="* hard core 0\n@svc_web02 hard nofile 65536\n",
                audit_rules="-b 8192\n-w /var/lib/app-web02 -p wa -k app\n",
                machine_id="22222222222222222222222222222222",
            )
            _write(r1, "/etc/sysconfig/network-scripts/ifcfg-ens192", "NAME=ens192\n")
            _write(r2, "/etc/sysconfig/network-scripts/ifcfg-eth0", "NAME=eth0\n")

            c1 = _rhel8_cmds()
            c2 = _rhel8_cmds()
            c2[("rpm", "-qa", "--qf", "%{NAME} %{ARCH} %{EPOCHNUM}:%{VERSION}-%{RELEASE}\n")] = (0, (
                "gpg-pubkey (none) 0:ced7258b-6525146f\n"
                "gpg-pubkey (none) 0:aaa11111-22222222\n"
                "kernel x86_64 0:4.18.0-553.el8_10\n"
                "kernel x86_64 0:4.18.0-553.8.1.el8_10\n"
                "openssh-server x86_64 0:8.0p1-24.el8_10\n"
                "katello-ca-consumer-web02.example.com noarch 0:1.0-1\n"
            ))
            c2[("systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--full")] = (0, (
                "sshd.service enabled\n"
                "auditd.service enabled\n"
                "serial-getty@ttyS1.service enabled\n"
            ))
            c2[("sysctl", "-a")] = (0, (
                "kernel.hostname = web02.example.com\n"
                "kernel.randomize_va_space = 2\n"
                "net.ipv4.conf.all.accept_redirects = 0\n"
                "net.ipv4.conf.eth0.rp_filter = 0\n"
                "net.ipv4.ip_forward = 0\n"
            ))
            c2[("sshd", "-T")] = (0, (
                "permitrootlogin no\n"
                "passwordauthentication no\n"
                "listenaddress 10.0.0.2:22\n"
                "hostkey /etc/ssh/ssh_host_ecdsa_key\n"
                "pubkeyacceptedkeytypes ssh-ed25519,rsa-sha2-512\n"
            ))
            c2[("semanage", "export")] = (0, (
                "boolean -D\n"
                "boolean -m --off httpd_can_network_connect\n"
                "interface -a -t netif_t -p ipv4 eth0\n"
                "node -a -M 255.255.255.255 -p ipv4 -t node_t 10.0.0.2\n"
            ))
            c2[("firewall-cmd", "--list-all-zones")] = (0, (
                "public (active)\n"
                "  target: default\n"
                "  interfaces: eth0\n"
                "  services: ssh cockpit dhcpv6-client\n"
                "  ports: 443/tcp\n"
                "  rich rules:\n"
                "    rule family=\"ipv4\" source address=\"10.0.0.0/24\" accept\n"
            ))
            c2[("findmnt", "-rn", "-o", "TARGET,FSTYPE,OPTIONS")] = (0, (
                "/ xfs rw,relatime,seclabel,attr2,inode64\n"
                "/dev/shm tmpfs rw,nosuid,nodev,noexec,relatime,seclabel\n"
                "/var/log/audit xfs rw,nosuid,nodev,noexec,relatime,seclabel\n"
                "/data/web02 xfs rw,relatime,seclabel\n"
            ))
            c2[("auditctl", "-l")] = (0, (
                "-b 8192\n"
                "-f 1\n"
                "-w /var/lib/app-web02 -p wa -k app\n"
            ))

            f1 = self.m["collect_facts"](self.topics, _fake_runner(c1), r1)
            f2 = self.m["collect_facts"](self.topics, _fake_runner(c2), r2)
            # Inject a host-bound field into crypto as well (real crypto only has policy + fips_enabled).
            f1["crypto"]["items"]["host_crypto_id"] = "web01.example.com"
            f2["crypto"]["items"]["host_crypto_id"] = "web02.example.com"

            diff = self.m["diff_facts"](f1, f2, {
                "here_host": "web01.example.com",
                "peer_host": "web02.example.com",
                "here_ips": ["10.0.0.1"],
                "peer_ips": ["10.0.0.2"],
            })

            for t in self.topics:
                self.assertEqual(diff[t]["differs"], [], "unexpected differ in %s: %r" % (t, diff[t]["differs"]))
                self.assertTrue(len(diff[t]["expected"]) >= 1, "missing expected host-bound value in %s" % t)
                self.assertEqual(diff[t]["status"], "equal", t)

            rendered = self.m["render_compare"](diff, "web02", width=80)
            self.assertIn("expected differences: :compare expected", rendered)


class TestSecurityExclusions(unittest.TestCase):
    def setUp(self):
        self.m = _load_act()

    def test_secrets_never_collected_and_symlinks_outside_root_blocked(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as outside:
            _make_base_root(
                root,
                cmdline=(
                    "ro fips=1 rd.luks.key=TOPSECRETKEY rootpw=Hunter2! "
                    "password=CmdlinePassword token=ghp_012345678901234567890123456789012345"
                ),
                pam_system=(
                    "auth required pam_ldap.so bindpw=LdapSecret99 password=PamPass1 authtok=TokVal1\n"
                    "auth required pam_unix.so try_first_pass\n"
                ),
                chrony=(
                    "pool 2.rhel.pool.ntp.org iburst\n"
                    "include /etc/chrony.keys\n"
                    "password ChronySecretPass\n"
                    "key 1 SHA256 HEX:DEADBEEFCAFE\n"
                ),
                extra_passwd="alice:$6$saltsalt$PASSWDHASH:1000:1000:Alice Secret:/home/alice:/bin/bash\n",
                extra_group="wheel:x:10:alice,bob\n",
            )
            _write(root, "/etc/chrony.keys", "1 SHA256 HEX:SUPERSECRETCHRONYKEY\n", mode=0o600)
            _write(root, "/etc/secret-file.conf", "CONTENTS_MUST_NEVER_BE_COLLECTED=1\n", mode=0o600)
            ext_file = _write(outside, "escaped.conf", "OUTSIDE_ROOT_SECRET=1\n")
            os.symlink(ext_file, os.path.join(root, "etc/security/limits.d/99-escape.conf"))
            os.symlink(ext_file, os.path.join(root, "etc/pam.d/sshd-escape"))

            run = _fake_runner({
                ("findmnt", "-rn", "-o", "TARGET,FSTYPE,OPTIONS"): (0, (
                    "/mnt/cifs cifs rw,username=svc,password=MountSecret99,credentials=/root/.smbcreds\n"
                )),
            })
            facts = self.m["collect_facts"](
                ["boot", "pam", "chrony", "accounts", "mounts", "limits", "files"], run, root
            )
            blob = repr(facts)
            for forbidden in (
                "TOPSECRETKEY", "Hunter2!", "CmdlinePassword",
                "ghp_012345678901234567890123456789012345",
                "LdapSecret99", "PamPass1", "TokVal1",
                "ChronySecretPass", "DEADBEEFCAFE", "SUPERSECRETCHRONYKEY",
                "PASSWDHASH", "supersecrethashvalue", "Alice Secret", "/bin/bash",
                "MountSecret99", "/root/.smbcreds", "OUTSIDE_ROOT_SECRET",
                "CONTENTS_MUST_NEVER_BE_COLLECTED",
            ):
                self.assertNotIn(forbidden, blob, "secret leaked: " + forbidden)

            # accounts keeps ONLY name and numeric ID
            self.assertEqual(facts["accounts"]["items"]["passwd:alice"], "1000")
            self.assertEqual(facts["accounts"]["items"]["group:wheel"], "10")
            # files has metadata only (uid:gid:mode:selinux_type)
            val = facts["files"]["items"]["/etc/secret-file.conf"]
            self.assertRegex(val, r"^\d+:\d+:0600:.+$")
            # symlink escaping root marks limits incomplete and is never read
            self.assertEqual(facts["limits"]["status"], "incomplete")


class TestRenderAndSave(unittest.TestCase):
    def setUp(self):
        self.m = _load_act()

    def test_long_label_matches_in_summary_and_columns(self):
        long_label = "actpeer-1798757610-2755704-26963-server-9.example.org"
        here = {"ssh": dict(status="ok", items={"maxauthtries": "6"})}
        there = {"ssh": dict(status="ok", items={"maxauthtries": "3"})}
        for context in ({}, dict(here_major=8, peer_major=10)):
            diff = self.m["diff_facts"](here, there, context)
            lines = self.m["render_compare"](diff, long_label, 80).splitlines()
            label = next(l for l in lines if l.startswith("setting")).split("as on ")[1]
            self.assertIn(label, lines[0])
            self.assertIn("...", label)
            self.assertLessEqual(max(map(len, lines)), 80)
            self.assertNotIn("example.org", label)

    def test_security_priority_groups_and_model_budget(self):
        packages = {name + ".x86_64": "v1" for name in
                    ("telnet", "telnet-server", "tftp", "rsh", "ypserv", "gssproxy", "vsftpd")}
        large = {"/etc/security/f-%04d" % i: "0600" for i in range(500)}
        here = {t: dict(status="ok", items=items) for t, items in (
            ("packages", packages), ("services", {"file:vsftpd.service": "enabled"}),
            ("files", large), ("limits", {"* soft nofile": "512"}))}
        peer = {t: dict(status="ok", items={}) for t in here}
        diff = self.m["diff_facts"](here, peer)
        screen = self.m["render_compare"](diff, "web02", 80)
        for key in list(packages) + ["file:vsftpd.service"]:
            self.assertLess(screen.index(key), screen.index("/etc/security/"))
        self.assertEqual(1, screen.count("files:"))
        evidence = self.m["_compare_evidence"](diff, "web02", "limits")
        self.assertIn("files differs: 500 differ", evidence)
        self.assertIn("* soft nofile", evidence)
        self.assertIn("a difference is not a finding, the STIG scan decides", evidence)
        self.assertEqual(12, evidence.count("/etc/security/"))
        self.assertNotIn("f-0499", evidence)

    def test_addresses_and_missing_tools(self):
        def facts(ip):
            return dict(chrony=dict(status="ok", items={"server[01]": ip + " iburst"}),
                        firewall=dict(status="unavailable", items={}, notes=["firewall-cmd unavailable"]))
        diff = self.m["diff_facts"](facts("192.0.2.1"), facts("192.0.2.2"),
                                    dict(here_ips=["192.0.2.1"], peer_ips=["192.0.2.2"]))
        self.assertEqual(1, len(diff["chrony"]["expected"]))
        screen = self.m["render_compare"](diff)
        self.assertIn("not on either server", screen)
        self.assertNotIn("firewall-cmd", screen)

    def test_500_differences_render_and_save(self):
        diff = {
            "ssh": {"status": "differs", "differs": [
                {"key": "permitrootlogin", "here": "yes", "peer": "no", "weight": 95},
            ], "expected": []},
            "crypto": {"status": "differs", "differs": [
                {"key": "fips_enabled", "here": "0", "peer": "1", "weight": 95},
            ], "expected": []},
            "packages": {
                "status": "differs",
                "differs": [
                    {"key": "pkg-%03d.x86_64" % i, "here": "0:1.0-%d" % i, "peer": "0:1.1-%d" % i, "weight": 30}
                    for i in range(498)
                ],
                "expected": [
                    {"key": "katello-ca-consumer-web01", "here": "0:1.0-1", "peer": None, "weight": 30}
                ],
            },
        }
        rendered = self.m["render_compare"](diff, "web02", width=80)
        lines = rendered.splitlines()
        for line in lines:
            self.assertLessEqual(len(line), 80, "line too wide (%d): %r" % (len(line), line))
        self.assertIn("setting", rendered)
        self.assertIn("here", rendered)
        self.assertIn("as on web02", rendered)
        self.assertIn("ssh:permitrootlogin", rendered)
        self.assertIn("crypto:fips_enabled", rendered)
        self.assertIn("480 more: :compare show packages", rendered)
        self.assertIn("packages hidden: 480 upgrades", rendered)
        self.assertIn("1 expected differences: :compare expected", rendered)
        self.assertIn("Your STIG scan is the proof.", rendered)
        self.assertNotIn("compliant", rendered.lower())

        # Save all 500 differences + 1 expected as txt and csv with mode 0600
        with tempfile.TemporaryDirectory() as tmp:
            old_umask = os.umask(0o022)
            try:
                txt_path = os.path.join(tmp, "report.txt")
                csv_path = os.path.join(tmp, "report.csv")
                self.m["save_compare"](diff, txt_path, label="web02")
                self.m["save_compare"](diff, csv_path, label="web02")
            finally:
                os.umask(old_umask)
            self.assertEqual(stat.S_IMODE(os.stat(txt_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(csv_path).st_mode), 0o600)
            txt = Path(txt_path).read_text(encoding="utf-8")
            self.assertIn("pkg-497.x86_64", txt)
            self.assertIn("Your STIG scan is the proof.", txt)
            self.assertNotIn("compliant", txt.lower())
            with open(csv_path, encoding="utf-8", newline="") as f:
                rows = list(csv.reader(f))
            # header + 500 differs + 1 expected
            self.assertEqual(len(rows), 502)
            self.assertNotIn("compliant", Path(csv_path).read_text(encoding="utf-8").lower())

    def test_csv_formula_cells_neutralized_and_symlink_refused(self):
        diff = {
            "sysctl": {
                "status": "differs",
                "differs": [
                    {"key": "=1+1", "here": "+CMD|' /C calc'!A0", "peer": "-2+3", "weight": 80},
                    {"key": "@SUM(A1:A2)", "here": "  =EVIL()", "peer": "\t+1", "weight": 75},
                    {"key": "ctrl\x1b[31mkey", "here": "\r=BAD", "peer": "ok", "weight": 70},
                ],
                "expected": [],
            }
        }
        with tempfile.TemporaryDirectory() as tmp:
            csv_path = os.path.join(tmp, "formulas.csv")
            self.m["save_compare"](diff, csv_path, label="web02")
            with open(csv_path, encoding="utf-8", newline="") as f:
                rows = list(csv.reader(f))
            # Skip header
            for row in rows[1:]:
                for cell in row:
                    self.assertFalse(
                        cell[:1] in ("=", "+", "-", "@", "\t", "\r"),
                        "unprotected CSV formula cell: %r" % (cell,),
                    )
            self.assertEqual(rows[1][3], "'=1+1")
            self.assertEqual(rows[1][4], "'+CMD|' /C calc'!A0")
            self.assertEqual(rows[1][5], "'-2+3")
            self.assertEqual(rows[2][3], "'@SUM(A1:A2)")

            # Bad extension rejected
            with self.assertRaises(ValueError):
                self.m["save_compare"](diff, os.path.join(tmp, "bad.json"))

            # Symlink target rejected
            real = os.path.join(tmp, "real.csv")
            Path(real).write_text("keep", encoding="utf-8")
            link = os.path.join(tmp, "link.csv")
            os.symlink(real, link)
            with self.assertRaises(ValueError):
                self.m["save_compare"](diff, link)
            self.assertEqual(Path(real).read_text(encoding="utf-8"), "keep")

    def test_narrow_80_and_wide_window(self):
        long_key = "net.ipv4.conf.default.accept_source_route_very_long_setting_name"
        long_val = "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr,aes256-ctr"
        diff = {
            "ssh": {
                "status": "differs",
                "differs": [
                    {"key": long_key, "here": long_val, "peer": "aes256-ctr\x1b[2J", "weight": 90},
                ],
                "expected": [],
            }
        }
        narrow = self.m["render_compare"](diff, "web02", width=80)
        wide = self.m["render_compare"](diff, "web02", width=160)
        for line in narrow.splitlines():
            self.assertLessEqual(len(line), 80, "narrow line exceeded 80: %r" % line)
        for line in wide.splitlines():
            self.assertLessEqual(len(line), 160, "wide line exceeded 160: %r" % line)
        self.assertIn(long_key + "\n", narrow)
        self.assertIn(long_key, wide)
        self.assertNotIn("\x1b[", narrow)
        self.assertNotIn("\x1b[", wide)
        self.assertIn("aes256-gcm@openssh.com,chacha20-poly1305@openssh.com", wide)
        self.assertLess(len(narrow.splitlines()[-2]), len(wide.splitlines()[-2]))


if __name__ == "__main__":
    unittest.main()
