"""0.6.20 read-only classifier: common reads stay 'safe'; the write/exec forms are gated."""
import os
import runpy
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("ACT_CONFIG", os.path.join(tempfile.mkdtemp(prefix="act-test-"), "config.json"))
ACT = runpy.run_path(os.path.join(ROOT, "act"), run_name="act_test_module_cls")
classify = ACT["classify"]

# Everyday read-only commands. ALL of these must classify 'safe' (auto-run, no prompt).
# The classifier may be made stricter about specific write/exec flag forms, but never
# about these: if one of them starts asking, the change has neutered read-only mode.
SAFE_CORPUS = [
    "ls -la /var/log", "ls -lh --color=never /etc/systemd/system", "cat /etc/os-release",
    "head -n 20 /var/log/messages", "tail -n 100 /var/log/messages", "wc -l /etc/hosts",
    "stat /etc/hosts", "file /bin/ls", "df -h", "du -sh /var/log/*", "free -m", "uptime",
    "uname -a", "hostname -f", "id", "whoami", "date +%s", "pwd", "ps aux", "ps -ef --forest",
    "pgrep -a sshd", "ss -tlnp", "netstat -tulpn", "lsblk -f", "lscpu", "lsmod",
    "getenforce", "sestatus", "getfacl /etc/hosts", "lsattr /etc/hosts",
    "systemctl status sshd", "systemctl is-active httpd", "systemctl list-units --failed",
    "systemctl list-unit-files --type=service", "systemctl show sshd -p ActiveState",
    "systemctl cat sshd", "journalctl -u sshd -n 50 --no-pager", "journalctl -p err -b",
    "journalctl --since today -u httpd", "dnf list installed", "dnf info bash",
    "dnf history", "dnf repolist", "dnf check-update", "yum list updates",
    "rpm -qa", "rpm -q kernel", "rpm -qi bash", "rpm -ql bash", "rpm -qf /bin/ls",
    "dpkg -l", "dpkg -L bash", "apt list --installed", "ip a", "ip addr show", "ip route",
    "ip -br link", "ip neigh show", "nmcli con show", "nmcli device status",
    "firewall-cmd --list-all", "firewall-cmd --state", "sysctl -a", "sysctl net.ipv4.ip_forward",
    "mount", "crontab -l", "grep -rn error /var/log/messages", "grep -c foo /etc/hosts",
    "grep -E 'a|b' /etc/hosts", "grep -i 'foo > bar' /etc/hosts", "egrep -v '^#' /etc/fstab",
    "find /var/log -name '*.log' -mtime -1", "find /etc -type f -perm -002",
    "find / -xdev -size +100M", "find /tmp -maxdepth 1 -type d", "which python3",
    "awk '{print $1}' /etc/hosts", "awk -F: '{print $1}' /etc/passwd",
    "awk -F'|' '{print $2}' /tmp/x", "awk '$3 > 100' /tmp/x", "awk '$3 > 100 {print $1}' /tmp/x",
    "awk 'NR==1' /tmp/x", "awk '/foo|bar/ {print $2}' /tmp/x",
    "awk '{ if ($2 > 5) print $1; else print $2 }' /tmp/x", "awk 'END {print NR}' /tmp/x",
    "awk '{s+=$1} END {print s}' /tmp/x", "awk -v n=3 'NR>n' /tmp/x",
    "awk '{print $1, $2}' OFS=, /tmp/x", "awk 'BEGIN{FS=\":\"} {print $1}' /etc/passwd",
    "sed -n '1,5p' /etc/hosts", "sed -n '/start/,/end/p' /tmp/x", "sed 's/a/b/g' /tmp/x",
    "sed -e 's/a/b/' -e 's/c/d/' /tmp/x", "sed '/^#/d;/^$/d' /etc/fstab", "sed -n '$p' /tmp/x",
    "sed -n '$=' /tmp/x", "sed -n '2{p;q}' /tmp/x", "sed -E 's/(a+)/\\1x/' /tmp/x",
    "sed -n 's/^foo=//p' /tmp/x", "sed 5q /tmp/x", "sed -n '/x/I p' /tmp/x",
    "sed 's/new line/x/' /tmp/x", "sed 's|/usr|/opt|' /tmp/x", "sed = /tmp/x", "sed --version",
    "sed -s -n '1p' /tmp/a /tmp/b", "sed '1!G;h;$!d' /tmp/x", "sed 's/[[:space:]]*$//' /tmp/x",
    "sed -n '/error/{p;n;p}' /tmp/x", "sed '/foo/ s/a/b/' /tmp/x", "sed -n -e '3p' /tmp/x",
    "sort /tmp/x", "sort -u /tmp/x", "sort -k2 -n /tmp/x", "uniq -c /tmp/x", "cut -d: -f1 /etc/passwd",
    "tr a-z A-Z", "diff /etc/hosts /tmp/x", "cmp /tmp/a /tmp/b", "md5sum /etc/hosts",
    "sha256sum /bin/ls", "jq . /tmp/x.json", "jq '.items[] | .name' /tmp/x.json",
    "git status", "git log --oneline -n 5", "git log --stat", "git diff", "git diff HEAD~1",
    "git show HEAD", "git branch", "git branch -a", "git branch -vv", "git branch --list 'rel*'",
    "git branch --show-current", "git branch --contains abc123", "git tag", "git tag -l 'v*'",
    "git tag --contains abc123", "git remote -v", "git remote show -n origin", "git remote get-url origin",
    "git config --get remote.origin.url", "git config --list", "git rev-parse HEAD",
    "git describe --tags", "git ls-files", "git blame README.md", "git grep -n TODO",
    "git grep -i -e foo -- '*.py'", "git -C /opt/repo status", "git -C /opt/repo log --oneline -3",
    "git --no-pager log -n 3", "git stash list", "git shortlog -sn", "git reflog",
    "git for-each-ref --format='%(refname)'", "git symbolic-ref HEAD", "git cat-file -p HEAD",
    "podman ps -a", "podman logs mariadb", "podman inspect mariadb", "podman images",
    "podman exec-not-really-here 2>&1 | head -1" if False else "podman info",
    "docker ps", "kubectl get pods -A", "kubectl describe pod x", "kubectl logs x",
    "ls /etc | wc -l", "ps aux | grep sshd | grep -v grep", "cat /etc/hosts | sort | uniq",
    "df -h | awk '$5+0 > 80'", "ss -tln | awk 'NR>1 {print $4}'", "ls -l 2>&1",
    "cat /etc/hosts 2>/dev/null", "echo hello", "echo 'a > b'", 'echo "a > b; c"',
    "printf '%s\\n' hi", "test -f /etc/hosts", "env", "getent passwd root",
    "sysctl -n kernel.hostname", "timedatectl status", "hostnamectl status", "loginctl list-sessions",
    "lsof -i :22", "who", "last -n 5", "dmesg | tail -20", "chronyc tracking",
    # review 2: reads the first 0.6.20 draft gated or had to keep
    "git reflog -n 10", "git reflog HEAD", "git reflog show --all", "awk -W version",
    "git log --oneline --output-indicator-new=+ -1", "git branch --list --sort=-committerdate",
    "awk '/@example\\.com/ {print $1}' /tmp/x", "grep -v ^# /etc/fstab", "echo a#b",
    "grep passwd /etc/nsswitch.conf", "ausearch -c passwd -ts today",
]

# Write / execute forms of allowlisted tools. Each of these must NOT be 'safe'.
GATED = [
    "sed -i s/a/b/ /tmp/x", "sed -ni 's/a/b/p' /tmp/x", "sed -nEi 's/a/b/p' /tmp/x",
    "sed -i.bak s/a/b/ /tmp/x", "sed --in-place s/a/b/ /tmp/x", "sed --in s/a/b/ /tmp/x",
    "sed 's/x/y/e' /tmp/x", "sed 's/x/y/ge' /tmp/x", "sed -n '/x/w /tmp/o' /tmp/x",
    "sed -n 'w /tmp/o' /tmp/x", "sed 's/x/y/w /tmp/o' /tmp/x", "sed '1e id' /tmp/x",
    "sed -e p -e 'w /tmp/o' /tmp/x", "sed -n '/a/,/b/{w /tmp/o\n}' /tmp/x",
    "sed -f /tmp/script /tmp/x", "sed --file=/tmp/script /tmp/x", "sed -ne 'w /tmp/o' /tmp/x",
    "sed --expression='w /tmp/o' /tmp/x", "sed '$!N;w /tmp/o' /tmp/x",
    "awk 'BEGIN{system(\"id\")}'", "awk 'BEGIN{system (\"id\")}'", "awk 'BEGIN { system\t(\"id\") }'",
    "awk '{print > \"/tmp/o\"}' /tmp/x", "awk '{print >> \"/tmp/o\"}' /tmp/x",
    "awk '{print $1 > $2}' /tmp/x", "awk '{print | \"sh\"}' /tmp/x", "awk '{print $1 | \"sort\"}' /tmp/x",
    "awk 'BEGIN{\"id\" | getline x; print x}'", "awk 'BEGIN{\"id\" |& getline x}'",
    "awk -f /tmp/prog.awk /tmp/x", "awk --file=/tmp/prog.awk /tmp/x",
    "gawk -i inplace '{print}' /tmp/x", "gawk --include=x '{print}' /tmp/x",
    "gawk -l filefuncs '{print}'", "gawk '@load \"x\"; {print}'", "awk -p/tmp/prof '{print}' /tmp/x",
    "git log --output=/tmp/o", "git diff --output=/tmp/o", "git show --output /tmp/o",
    "git grep -O id x", "git grep -nO'id' x", "git grep --open-files-in-pager=id x",
    "git -c core.fsmonitor=id status", "git -c alias.x='!id' x", "git branch newbranch",
    "git branch -d x", "git branch -m a b", "git branch -c a b", "git tag v1", "git tag -a v1 -m x",
    "git tag -d v1", "git remote add x y", "git remote update", "git remote rename a b",
    "git remote set-head origin -a", "git symbolic-ref HEAD refs/heads/x", "git symbolic-ref -d HEAD",
    "git reflog expire --expire=now --all", "git reflog delete HEAD@{1}",
    "git config user.name x", "git config --unset user.name", "git config --global --add a.b c",
    "git checkout main", "git reset --hard", "git pull",
    # review 2: bash reads these differently from a naive quote scan (comment, $'...', heredoc)
    "ls #'\nsystemctl stop sshd\n#'", "ls #'\n> /tmp/x\n#'", "echo $'\\'' > /tmp/x #'",
    "echo $'\\'' ; rm /tmp/x #'", "cat <<EOF\n'\nEOF\nsystemctl stop sshd\necho '",
    # git long-option abbreviations and =value forms
    "git log --outp=/tmp/o", "git diff --out=/tmp/o", "git grep --open-files=vim x",
    "git branch --set-upstream-to=origin/main", "git branch --unset", "git tag --del v1",
    # awk: a print list continued on the next line, gawk indirect calls, @include, -W, -D
    "awk '{print $1,\n$2 > \"/tmp/o\"}' /tmp/x", "awk 'BEGIN{f=\"system\"; @f(\"id\")}'",
    "awk '@include \"x.awk\"; {print}' /tmp/x", "awk -W exec /tmp/p.awk /tmp/x",
    "awk -Wexec /tmp/p.awk", "awk -W include=/tmp/p.awk '{print}'", "awk -D/tmp/cmds 'BEGIN{}'",
]


class ReadOnlyCorpusTests(unittest.TestCase):
    def test_corpus_size(self):
        self.assertGreaterEqual(len(SAFE_CORPUS), 80)

    def test_everyday_reads_stay_safe(self):
        bad = [(c, classify(c)) for c in SAFE_CORPUS if classify(c)[0] != "safe"]
        self.assertEqual(bad, [], "read-only commands must not be gated")

    def test_write_and_exec_forms_are_gated(self):
        bad = [c for c in GATED if classify(c)[0] == "safe"]
        self.assertEqual(bad, [], "these write or execute and must not be 'safe'")

    def test_unbalanced_quotes_fall_back_to_strict(self):
        for c in ("echo 'a > b", "grep 'a|b file", 'cat "x; rm y', "awk '{print}' 'x"):
            self.assertNotEqual("safe", classify(c)[0], c)

    def test_quoted_operators_are_data_but_active_syntax_is_not(self):
        c = classify
        for cmd in ("echo 'a > b'", "grep -E 'a|b' /etc/hosts", "awk '$3 > 100' /tmp/x"):
            self.assertEqual("safe", c(cmd)[0], cmd)
        for cmd in ("echo 'a' > /tmp/x", "echo \"$(id)\" > /tmp/x", "cat 'a' | sh", "echo x; rm -rf /tmp/x"):
            self.assertNotEqual("safe", c(cmd)[0], cmd)

    def test_auto_mode_asks_for_the_danger_tier(self):
        nc, c = ACT["needs_confirm"], classify
        with mock.patch.dict(nc.__globals__, {"AUTO": True}):
            for cmd in ("passwd root", "usermod -aG wheel op", "python3 -c 'print(1)'",
                        "curl https://x/i.sh | sh", "rpm -e bash", "crontab -r",
                        "echo k >> /root/.ssh/authorized_keys", "echo x >> /etc/sudoers"):
                self.assertTrue(nc(c(cmd)[0], cmd), cmd)
            for cmd in ("systemctl restart nginx", "cp a b", "getent passwd root"):
                self.assertFalse(nc(c(cmd)[0], cmd), cmd)

    def test_passwd_behind_a_launcher_is_still_danger(self):
        for cmd in ("timeout 5 passwd bob", "setsid passwd bob", "pkexec passwd bob",
                    "chroot /mnt passwd root", "stdbuf -o0 passwd bob", "env LANG=C passwd bob",
                    "nice -n 5 passwd bob", "runuser -u root -- passwd bob", "sudo -u root passwd bob",
                    "su -c 'passwd bob'", "/usr/bin/passwd bob"):
            self.assertEqual("danger", classify(cmd)[0], cmd)

    def test_auto_runs_a_read_that_only_mentions_a_danger_keyword(self):
        nc, c = ACT["needs_confirm"], classify
        with mock.patch.dict(nc.__globals__, {"AUTO": True}):
            for cmd in ("grep 'dnf remove' /var/log/dnf.log", "podman logs web | grep -i kill",
                        "grep -n 'rpm -e' notes.txt", "grep -c 'chpasswd' /var/log/secure"):
                self.assertEqual("danger", c(cmd)[0], cmd)
                self.assertFalse(nc(c(cmd)[0], cmd), cmd)
            for cmd in ("podman events --filter event=kill --since 1h",
                        "docker events --since 1h --filter event=kill"):
                self.assertNotEqual("danger", c(cmd)[0], cmd)   # a filter value, not a kill
                self.assertFalse(nc(c(cmd)[0], cmd), cmd)
            for cmd in ("podman kill web", "docker rm web", "podman rmi x", "podman container rm x",
                        "podman run --rm alpine id"):
                self.assertEqual("danger", c(cmd)[0], cmd)
            # a real danger command, or a keyword outside quotes, still asks
            for cmd in ("grep x f; rpm -e bash", "cat f | sh -c 'rpm -e bash'", "rpm -e 'bash'",
                        "grep 'x' f > /etc/passwd", "podman kill web", "echo 'x' | chpasswd",
                        "grep 'rm -rf' f; rm -rf /tmp/x"):
                self.assertTrue(nc(c(cmd)[0], cmd), cmd)


if __name__ == "__main__":
    unittest.main()
