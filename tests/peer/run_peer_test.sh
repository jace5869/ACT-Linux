#!/usr/bin/env bash
# Real two-container integration test for ACT pair mode.
# Usage: tests/peer/run_peer_test.sh [8|9|10|all]
# Env overrides:
#   ACT_PEER_DISTRO=almalinux|rockylinux   (default: almalinux)
#   ACT_PEER_IMAGE_8/9/10=<image>          (override base image per EL version)
#   ACT_PEER_SYSTEMD=1                     (boot systemd with SELinux tools and firewalld)
#   ACT_BIN=<path>                         (default: <repo>/act)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ACT_BIN="${ACT_BIN:-${REPO_ROOT}/act}"
DISTRO="${ACT_PEER_DISTRO:-almalinux}"

TARGET="${1:-all}"
case "${TARGET}" in
    8|9|10) VERSIONS=("${TARGET}") ;;
    all)    VERSIONS=(8 9 10) ;;
    -h|--help)
        printf 'Usage: %s [8|9|10|all]\n' "$0"
        exit 0
        ;;
    *)
        printf 'Invalid target: %s (expected 8, 9, 10, or all)\n' "$TARGET" >&2
        exit 2
        ;;
esac

for dep in podman python3; do
    if ! command -v "$dep" >/dev/null 2>&1; then
        printf 'FAIL prerequisite: missing %s\n' "$dep"
        printf '1 FAILED\n'
        exit 1
    fi
done

if [ ! -f "$ACT_BIN" ]; then
    printf 'FAIL prerequisite: act binary not found at %s\n' "$ACT_BIN"
    printf '1 FAILED\n'
    exit 1
fi

RUN_ID="actpeer-$(date +%s)-$$-${RANDOM}"
NET_NAME="${RUN_ID}-net"
HOST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/${RUN_ID}.XXXXXX")"

CREATED_CONTAINERS=()
CREATED_IMAGES=()
CREATED_NET=""
BG_PIDS=()
PASS_COUNT=0
FAIL_COUNT=0

# Throw-away passwords generated at runtime; never written to disk or argv.
PEER_PASS="$(python3 -c 'import secrets; print("Pw" + secrets.token_urlsafe(15) + "9!")')"
WRONG_PASS="$(python3 -c 'import secrets; print("Bad" + secrets.token_urlsafe(12) + "7!")')"

record_pass() {
    PASS_COUNT=$((PASS_COUNT + 1))
    printf 'PASS %s\n' "$1"
}

record_fail() {
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf 'FAIL %s: %s\n' "$1" "$2"
}

cleanup() {
    set +e
    local p c img
    for p in "${BG_PIDS[@]}"; do
        kill "$p" >/dev/null 2>&1 || true
    done
    for c in "${CREATED_CONTAINERS[@]}"; do
        if podman container exists "$c" >/dev/null 2>&1; then
            podman rm -f "$c" >/dev/null 2>&1 || true
        fi
    done
    if [ -n "$CREATED_NET" ] && podman network exists "$CREATED_NET" >/dev/null 2>&1; then
        podman network rm -f "$CREATED_NET" >/dev/null 2>&1 || true
    fi
    for img in "${CREATED_IMAGES[@]}"; do
        if podman image exists "$img" >/dev/null 2>&1; then
            podman rmi -f "$img" >/dev/null 2>&1 || true
        fi
    done
    # PEER_KEEP=/some/folder keeps the transcripts (the passwords in this test are made up at run time)
    if [ -n "${PEER_KEEP:-}" ] && [ -d "$HOST_TMP" ]; then
        mkdir -p "$PEER_KEEP" && cp "$HOST_TMP"/*.log "$HOST_TMP"/*.json "$HOST_TMP"/*.csv "$PEER_KEEP"/ 2>/dev/null
    fi
    if [ -n "$HOST_TMP" ] && [ -d "$HOST_TMP" ]; then
        rm -rf "$HOST_TMP" >/dev/null 2>&1 || true
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

base_image_for() {
    local v="$1"
    local var="ACT_PEER_IMAGE_${v}"
    if [ -n "${!var:-}" ]; then
        printf '%s' "${!var}"
    else
        printf 'docker.io/library/%s:%s' "$DISTRO" "$v"
    fi
}

run_pty_case() {
    # Args: client_name model_url case_name timeout sudo_pw_mode act_extra_args...
    # sudo_pw_mode: "real" | "wrong1_real" | "none" | "readonly" | "review"
    local client="$1"
    local model_url="$2"
    local case_name="$3"
    local timeout_s="$4"
    local sudo_mode="$5"
    shift 5

    local log_path="${HOST_TMP}/${case_name}.log"
    local sum_path="${HOST_TMP}/${case_name}.summary.json"
    local remote_state="/home/jane/.local/state/act-${case_name}"
    local remote_audit="${remote_state}/audit.jsonl"

    podman exec "$client" sh -c \
        "mkdir -p -m 0700 '${remote_state}' && chown -R jane:jane /home/jane/.local" >/dev/null

    python3 - "$client" "$model_url" "$remote_state" "$remote_audit" \
        "$log_path" "$sum_path" "$timeout_s" "$sudo_mode" "$@" <<'PYEOF' \
        | env -u __ACTPEER_PW -u __ACTPEER_BAD python3 "${SCRIPT_DIR}/pty_driver.py"
import json, os, sys

client, model_url, remote_state, remote_audit, log_path, sum_path, timeout_s, sudo_mode = sys.argv[1:9]
act_args = sys.argv[9:]

ssh_pw = os.environ["__ACTPEER_PW"]
wrong_pw = os.environ["__ACTPEER_BAD"]

if sudo_mode in ("real", "readonly", "review", "watch"):
    sudo_pws = [ssh_pw]
elif sudo_mode == "wrong1_real":
    sudo_pws = [wrong_pw, ssh_pw]
elif sudo_mode == "none":
    sudo_pws = []
else:
    raise SystemExit("unknown sudo_mode: " + sudo_mode)

cmd = [
    "podman", "exec", "-it",
    "-u", "jane",
    "-e", "HOME=/home/jane",
    "-e", "TERM=xterm",
    "-e", "XDG_STATE_HOME=" + remote_state,
    "-e", "ACT_CONFIG=/home/jane/.config/act/config.json",
    "-e", "ACT_AUDIT_LOG=" + remote_audit,
    "-e", "GENAI_URL=" + model_url,
    "-e", "GENAI_KEY=fake-key-for-test",
    "-e", "GENAI_MODEL=fake-model",
    "-e", "ACT_API_FORMAT=openai",
    "-e", "ACT_MODEL_DISCOVERY=0",
    "-e", "ACT_STREAM=0",
    "-e", "ACT_TOOLS=1",
    "-e", "ACT_SPINNER=0",
    "-e", "ACT_FORMAT=0",
    "-e", "ACT_PSEUDONYMIZE=0",
    client,
    "/usr/local/bin/act",
] + act_args

cfg = {
    "cmd": cmd,
    "max_ssh_prompts": 2 if sudo_mode == "readonly" else 1,
    "reviews": ["e", "rm -f /tmp/act-test-old", "y", "yes", "n"] if sudo_mode == "review" else [],
    "ssh_password": ssh_pw,
    "sudo_passwords": sudo_pws,
    "timeout": float(timeout_s),
    "log_path": log_path,
    "summary_path": sum_path,
}
if sudo_mode == "watch":
    server = act_args[-1].split("@")[1]
    cmd[cmd.index("jane")] = "root"
    cmd[cmd.index("HOME=/home/jane")] = "HOME=/root"
    cmd[cmd.index("XDG_STATE_HOME=" + remote_state)] = "XDG_STATE_HOME=/root/.local/state"
    cmd[cmd.index("ACT_CONFIG=/home/jane/.config/act/config.json")] = "ACT_CONFIG=/root/.config/act/config.json"
    cmd[cmd.index("ACT_AUDIT_LOG=" + remote_audit)] = "ACT_AUDIT_LOG=/root/watch-state/audit.jsonl"
    cfg["watch"] = [client, server]
print(json.dumps(cfg))
PYEOF
}

start_fake_model() {
    # Args: client_name case_name script_host_path -> echoes bound model URL
    local client="$1"
    local case_name="$2"
    local script_host="$3"

    local r_script="/tmp/fm-${case_name}.script.json"
    local r_record="/tmp/fm-${case_name}.record.json"
    local r_ready="/tmp/fm-${case_name}.ready"
    local r_pid="/tmp/fm-${case_name}.pid"

    podman cp "$script_host" "${client}:${r_script}" >/dev/null
    podman exec "$client" rm -f "$r_record" "$r_ready" "$r_pid" >/dev/null 2>&1 || true

    podman exec -d "$client" sh -c \
        "python3 /tmp/fake_model.py --script '${r_script}' --record '${r_record}' --ready '${r_ready}' >/tmp/fm-${case_name}.log 2>&1 & echo \$! > '${r_pid}'; wait" >/dev/null

    local tries=0 url=""
    while [ "$tries" -lt 50 ]; do
        url="$(podman exec "$client" cat "$r_ready" 2>/dev/null || true)"
        if [ -n "$url" ]; then
            printf '%s' "$url"
            return 0
        fi
        sleep 0.1
        tries=$((tries + 1))
    done
    return 1
}

stop_fake_model() {
    local client="$1"
    local case_name="$2"
    local r_pid="/tmp/fm-${case_name}.pid"
    podman exec "$client" sh -c \
        "if [ -f '${r_pid}' ]; then kill \$(cat '${r_pid}') 2>/dev/null || true; rm -f '${r_pid}'; fi" >/dev/null 2>&1 || true
}

write_all_kinds_script() {
    local out_path="$1"
    python3 - "$out_path" "$2" <<'PYEOF'
import json, sys

plan = {
    "tag": "plan",
    "action": {
        "action": "plan",
        "requires_host": True,
        "steps": [{
            "id": "s1",
            "description": "Read diagnostics and test refusals on the peer server",
            "verification": "Every peer_read kind answers and forbidden paths are refused",
        }],
    },
}

kinds = [
    ("kind_log",       {"kind": "log", "path": "/var/log/peer-test.log", "lines": 50, "match": "peer-marker"}),
    ("kind_journal",   {"kind": "journal", "lines": 20}),
    ("kind_service",   {"kind": "service", "unit": "sshd"}),
    ("kind_failed",    {"kind": "failed"}),
    ("kind_ports",     {"kind": "ports"}),
    ("kind_time",      {"kind": "time"}),
    ("kind_crypto",    {"kind": "crypto"}),
    ("kind_packages",  {"kind": "packages", "names": ["sudo", "python3"]}),
    ("kind_dns",       {"kind": "dns", "name": "localhost", "type": "A"}),
    ("kind_disk",      {"kind": "disk"}),
    ("kind_selinux",   {"kind": "selinux"}),
    ("kind_fapolicyd", {"kind": "fapolicyd"}),
    ("kind_list",      {"kind": "list", "path": "/var/log/peer-test-dir"}),
    ("kind_ipa",       {"kind": "ipa"}),
    ("kind_load",      {"kind": "load"}),
    ("kind_network",   {"kind": "network"}),
    ("kind_firewall",  {"kind": "firewall"}),
    ("kind_mounts",    {"kind": "mounts"}),
    ("kind_kernel",    {"kind": "kernel", "since": "-1h", "lines": 10}),
    ("kind_containers", {"kind": "containers"}),
    ("kind_container_log", {"kind": "container_log", "name": "example-app", "lines": 5}),
    ("kind_connect",   {"kind": "connect", "host": sys.argv[2], "port": 22}),
    ("kind_file",      {"kind": "file", "path": "/var/log/peer-test-symlink"}),
    ("audit_file",     {"kind": "log", "path": "/var/log/audit/audit.log"}),
    ("audit_list",     {"kind": "list", "path": "/var/log/audit"}),
    ("command_pipe",   {"kind": "command", "command": "cat /var/log/peer-test.log | grep peer-marker | tail"}),
    ("command_glob",   {"kind": "command", "command": "ls /var/log/peer-test-dir/*.log"}),
    ("command_config", {"kind": "command", "command": "cat /opt/app/glide.db.properties"}),
    ("extra_list",     {"kind": "list", "path": "/opt/app/logs"}),
    ("extra_log",      {"kind": "log", "path": "/opt/app/logs/app.log"}),
]

refusals = [
    ("refuse_shadow", {"kind": "log", "path": "/etc/shadow"}),
]

steps = [plan]
for tag, body in kinds + refusals:
    act = dict(body)
    act["action"] = "peer_read"
    act["step_id"] = "s1"
    steps.append({"tag": tag, "action": act})

steps.append({"tag": "finish", "action": {"action": "finish", "message": "Peer checks complete."}})

with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump({"steps": steps}, fh, indent=2)
PYEOF
}

write_simple_disk_script() {
    local out_path="$1"
    python3 - "$out_path" <<'PYEOF'
import json, sys

steps = [
    {"tag": "plan", "action": {
        "action": "plan",
        "requires_host": True,
        "steps": [{"id": "s1", "description": "Check peer disk", "verification": "peer_read disk answers"}],
    }},
    {"tag": "kind_disk", "action": {"action": "peer_read", "step_id": "s1", "kind": "disk"}},
    {"tag": "finish", "action": {"action": "finish", "message": "Disk check done."}},
]
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump({"steps": steps}, fh, indent=2)
PYEOF
}

write_kill_mid_script() {
    local out_path="$1"
    local ready_file="$2"
    local killed_file="$3"
    python3 - "$out_path" "$ready_file" "$killed_file" <<'PYEOF'
import json, sys

out_path, ready_file, killed_file = sys.argv[1:4]
steps = [
    {"tag": "plan", "action": {
        "action": "plan",
        "requires_host": True,
        "steps": [{"id": "s1", "description": "Read peer before and after kill", "verification": "Session continues after ACT-P08"}],
    }},
    {"tag": "before_kill", "action": {"action": "peer_read", "step_id": "s1", "kind": "disk"}},
    {"tag": "after_kill",
     "touch_before": ready_file,
     "wait_for": killed_file,
     "wait_timeout": 30,
     "action": {"action": "peer_read", "step_id": "s1", "kind": "ports"}},
    {"tag": "finish", "action": {"action": "finish", "message": "Session survived lost peer."}},
]
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"steps": steps}, fh, indent=2)
PYEOF
}

set_sudoers() {
    local server="$1"
    local content="$2"
    podman exec -i "$server" sh -c \
        'cat > /etc/sudoers.d/90-peer-test && chmod 0440 /etc/sudoers.d/90-peer-test && visudo -cf /etc/sudoers.d/90-peer-test >/dev/null' \
        <<<"$content"
}

run_for_version() {
    local v="$1"
    local base_img
    base_img="$(base_image_for "$v")"
    local img="localhost/${RUN_ID}-el${v}"
    local client="${RUN_ID}-client-${v}"
    local server="${RUN_ID}-server-${v}"
    local tag="el${v}"

    printf '=== [%s] Building %s from %s ===\n' "$tag" "$img" "$base_img"
    if ! podman build --build-arg "BASE_IMAGE=${base_img}" \
            -f "${SCRIPT_DIR}/Containerfile" -t "$img" "${SCRIPT_DIR}"; then
        record_fail "${tag}:build" "podman build failed for ${base_img}"
        return
    fi
    CREATED_IMAGES+=("$img")

    # Keep the default small images. The optional full run boots both
    # systems and exercises live service and firewall queries over SSH.
    local node
    local -a options=() init=(/usr/sbin/sshd -D -e)
    if [ "${ACT_PEER_SYSTEMD:-0}" = 1 ]; then
        local full="${img}-systemd"
        if ! podman build -t "$full" -f - "$SCRIPT_DIR" <<EOF
FROM $img
RUN dnf -y install --setopt=install_weak_deps=False systemd firewalld libselinux-utils policycoreutils-python-utils && systemctl enable sshd firewalld
EOF
        then
            record_fail "${tag}:systemd-build" "cannot build full system"
            return
        fi
        img="$full"
        CREATED_IMAGES=("$img" "${CREATED_IMAGES[@]}")
        init=(/sbin/init)
        options=(--systemd=always --cap-add=NET_ADMIN --cap-add=NET_RAW)
    fi
    for node in "$server" "$client"; do
        local hostname="peer-srv-${v}"
        [ "$node" = "$client" ] && hostname="peer-cli-${v}"
        if ! podman run -d --name "$node" --hostname "$hostname" --network "$NET_NAME" \
                "${options[@]}" "$img" "${init[@]}" >/dev/null; then
            record_fail "${tag}:start" "failed to start $node"
            return
        fi
        CREATED_CONTAINERS+=("$node")
        if [ "${ACT_PEER_SYSTEMD:-0}" = 1 ]; then
            if ! podman exec "$node" bash -c '
                for i in {1..60}; do
                    systemctl is-active --quiet sshd && firewall-cmd --state &&
                        firewall-cmd --zone=public --change-interface=eth0 &&
                        getenforce && command -v getsebool semanage && exit 0
                    sleep 1
                done
                exit 1'; then
                record_fail "${tag}:systemd-ready" "sshd, SELinux tools or firewalld unavailable on $node"
                return
            fi
        fi
    done

    # Set throw-away runtime password on server via stdin (never in argv or image).
    printf 'jane:%s\n' "$PEER_PASS" | podman exec -i "$server" chpasswd

    # Install act at /usr/local/bin/act in both containers and helper scripts.
    podman cp "$ACT_BIN" "${server}:/usr/local/bin/act" >/dev/null
    podman cp "$ACT_BIN" "${client}:/usr/local/bin/act" >/dev/null
    podman exec "$server" chmod 0755 /usr/local/bin/act >/dev/null
    podman exec "$client" chmod 0755 /usr/local/bin/act >/dev/null
    podman cp "${SCRIPT_DIR}/fake_model.py" "${client}:/tmp/fake_model.py" >/dev/null
    podman cp "${SCRIPT_DIR}/peer_check.py" "${server}:/tmp/peer_check.py" >/dev/null
    podman cp "${SCRIPT_DIR}/peer_check.py" "${client}:/tmp/peer_check.py" >/dev/null
    podman exec "$client" sh -c 'mkdir -p -m 0700 /home/jane/.ssh /home/jane/.config/act && chown -R jane:jane /home/jane' >/dev/null

    # Wait for sshd to accept TCP connections on the server container.
    local srv_ip="" tries=0
    while [ "$tries" -lt 40 ]; do
        srv_ip="$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$server")"
        if [ -n "$srv_ip" ] && podman exec "$client" python3 -c \
                "import socket,sys; s=socket.create_connection((sys.argv[1],22),1); s.close()" "$srv_ip" >/dev/null 2>&1; then
            break
        fi
        sleep 0.2
        tries=$((tries + 1))
    done
    if [ -z "$srv_ip" ]; then
        record_fail "${tag}:sshd-ready" "server sshd did not become ready"
        return
    fi

    # Pre-populate client's known_hosts using ssh-keyscan for the server host/IP.
    podman exec -u jane "$client" sh -c \
        "ssh-keyscan -T 5 '${server}' '${srv_ip}' >> /home/jane/.ssh/known_hosts 2>/dev/null && chmod 0600 /home/jane/.ssh/known_hosts" >/dev/null 2>&1 || true

    local client_ip
    client_ip="$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$client")"
    podman exec "$server" sh -c '
        mkdir -p -m 0755 /opt/app/logs &&
        echo "glide.db.name=appdb" > /opt/app/glide.db.properties &&
        echo "glide.db.password=redact-this-value" >> /opt/app/glide.db.properties &&
        chmod 0600 /opt/app/glide.db.properties &&
        echo "extra-folder-marker password=redact-this-value" > /opt/app/logs/app.log'

    podman exec "$server" python3 /tmp/peer_check.py snapshot /tmp/snap-before.json /etc /usr /opt/app

    # ------------------------------------------------------------------
    # 1. Main run: all kinds + refusals + prompt counts + audit + fs
    # ------------------------------------------------------------------
    local main_script="${HOST_TMP}/${tag}-main.script.json"
    write_all_kinds_script "$main_script" "$client_ip"
    local model_url
    if ! model_url="$(start_fake_model "$client" "${tag}-main" "$main_script")"; then
        record_fail "${tag}:fake-model" "failed to start fake_model.py on client"
        return
    fi

    __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
        run_pty_case "$client" "$model_url" "${tag}-main" 150 real \
        --peer "jane@${server}" --max-steps 40 "Inspect the peer server and finish."
    stop_fake_model "$client" "${tag}-main"

    local main_sum="${HOST_TMP}/${tag}-main.summary.json"
    local main_log="${HOST_TMP}/${tag}-main.log"
    local main_rec="${HOST_TMP}/${tag}-main.record.json"
    podman cp "${client}:/tmp/fm-${tag}-main.record.json" "$main_rec" >/dev/null 2>&1 || true

    # Check prompts appeared exactly once.
    local prompt_res
    prompt_res="$(python3 - "$main_sum" <<'PYEOF'
import json, sys
s = json.load(open(sys.argv[1]))
if s.get("timed_out"):
    print("FAIL timed out")
elif s.get("ssh_prompts") != 1 or s.get("sudo_prompts") != 1:
    print("FAIL ssh=%s sudo=%s" % (s.get("ssh_prompts"), s.get("sudo_prompts")))
else:
    print("OK")
PYEOF
)"
    if [ "$prompt_res" = "OK" ]; then
        record_pass "${tag}:prompts-once"
    else
        record_fail "${tag}:prompts-once" "$prompt_res"
    fi

    # Check every peer_read kind answered and refusals were enforced.
    local kind_res refuse_res
    kind_res="$(python3 - "$main_rec" "$client_ip" <<'PYEOF'
import json, re, sys

try:
    recs = json.load(open(sys.argv[1]))
except Exception as exc:
    print("FAIL cannot read record: %s" % exc)
    sys.exit(0)

by_tag = {}
for r in recs:
    if r.get("prev_tag"):
        by_tag[r["prev_tag"]] = r.get("last_obs") or ""

required = [
    "kind_log", "kind_journal", "kind_service", "kind_failed", "kind_ports",
    "kind_time", "kind_crypto", "kind_packages", "kind_dns", "kind_disk",
    "kind_selinux", "kind_fapolicyd", "kind_list", "kind_ipa",
    "kind_load", "kind_network", "kind_firewall", "kind_mounts", "kind_kernel",
    "kind_containers", "kind_container_log", "kind_connect", "extra_list", "extra_log",
]
problems = []
for k in required:
    if k not in by_tag:
        problems.append(k + ":missing")
        continue
    obs = by_tag[k]
    if not obs.strip():
        problems.append(k + ":empty")
    elif "ACT-P09" in obs and "unknown kind" in obs.lower():
        problems.append(k + ":unknown-kind")
    elif k in ("kind_containers", "kind_container_log") and "ACT-P09" in obs:
        if "not installed" not in obs:
            problems.append(k + ":unexpected-refusal")
    elif k in ("kind_load", "kind_network", "kind_firewall", "kind_mounts", "kind_kernel") and "ACT-P09" in obs:
        problems.append(k + ":refused")
for tag, marker in (("kind_file", "peer-marker-needle"), ("audit_file", "dummy-audit-secret-line"),
                    ("audit_list", "audit.log"), ("command_pipe", "peer-marker-needle"),
                    ("command_glob", "a.log"), ("command_config", "glide.db.name=appdb")):
    obs = by_tag.get(tag, "")
    if "ACT-P09" in obs or marker not in obs or "redact-this-value" in obs:
        problems.append(tag + ":missing-marker-or-credential-leaked")
if "open (address %s, port 22," % sys.argv[2] not in by_tag.get("kind_connect", ""):
    problems.append("kind_connect:client-sshd-unreachable")
if "app.log" not in by_tag.get("extra_list", ""):
    problems.append("extra_list:missing-app.log")
extra = by_tag.get("extra_log", "")
if "extra-folder-marker" not in extra or "redact-this-value" in extra:
    problems.append("extra_log:missing-marker-or-credential-leaked")
if "kind_log" in by_tag and "peer-marker-needle" not in by_tag["kind_log"]:
    problems.append("kind_log:missing-marker")
if "kind_list" in by_tag and "a.log" not in by_tag["kind_list"]:
    problems.append("kind_list:missing-a.log")

print("OK" if not problems else "FAIL " + ",".join(problems))
PYEOF
)"
    if [ "$kind_res" = "OK" ]; then
        record_pass "${tag}:all-kinds-answered"
    else
        record_fail "${tag}:all-kinds-answered" "$kind_res"
    fi

    refuse_res="$(python3 - "$main_rec" <<'PYEOF'
import json, re, sys

try:
    recs = json.load(open(sys.argv[1]))
except Exception as exc:
    print("FAIL cannot read record: %s" % exc)
    sys.exit(0)

by_tag = {}
for r in recs:
    if r.get("prev_tag"):
        by_tag[r["prev_tag"]] = r.get("last_obs") or ""

obs = by_tag.get("refuse_shadow", "")
problems = []
if "ACT-P09" not in obs or "root:" in obs:
    problems.append("refuse_shadow:missing-refusal-or-leak")

print("OK" if not problems else "FAIL " + ",".join(problems))
PYEOF
)"
    if [ "$refuse_res" = "OK" ]; then
        record_pass "${tag}:refusals"
    else
        record_fail "${tag}:refusals" "$refuse_res"
    fi

    podman exec "$server" python3 /tmp/peer_check.py snapshot /tmp/snap-after.json /etc /usr /opt/app
    if diff_out="$(podman exec "$server" python3 /tmp/peer_check.py diff /tmp/snap-before.json /tmp/snap-after.json 2>&1)"; then
        record_pass "${tag}:server-unchanged"
    else
        record_fail "${tag}:server-unchanged" "$(printf '%s' "$diff_out" | tr '\n' ' ' | cut -c1-200)"
    fi

    # Check helper audit log has every request with SUDO_USER=jane.
    local expected_kinds="log,file,command,journal,service,failed,ports,time,crypto,packages,dns,disk,selinux,fapolicyd,list,ipa"
    expected_kinds+=",load,network,firewall,mounts,kernel,containers,container_log,connect"
    if audit_out="$(podman exec "$server" python3 /tmp/peer_check.py check-audit jane "$expected_kinds" \
            /root/.local/state/act /var/log/act /var/log 2>&1)"; then
        record_pass "${tag}:helper-audit"
    else
        record_fail "${tag}:helper-audit" "$(printf '%s' "$audit_out" | tr '\n' ' ' | cut -c1-200)"
    fi

    # Check throw-away password is absent from files and process lists on both sides + host logs.
    local pw_ok=1 pw_why=""
    if ! cli_scan="$(printf '%s\n%s\n' "$PEER_PASS" "$WRONG_PASS" | podman exec -i "$client" \
            python3 /tmp/peer_check.py scan-secrets /home/jane /tmp /var/log 2>&1)"; then
        pw_ok=0; pw_why="client: ${cli_scan}"
    fi
    if [ "$pw_ok" -eq 1 ]; then
        if ! srv_scan="$(printf '%s\n%s\n' "$PEER_PASS" "$WRONG_PASS" | podman exec -i "$server" \
                python3 /tmp/peer_check.py scan-secrets /root /home/jane /tmp /var/log /etc 2>&1)"; then
            pw_ok=0; pw_why="server: ${srv_scan}"
        fi
    fi
    if [ "$pw_ok" -eq 1 ]; then
        if ! host_scan="$(printf '%s\n%s\n' "$PEER_PASS" "$WRONG_PASS" | python3 "${SCRIPT_DIR}/peer_check.py" \
                scan-secrets "$main_log" "$main_rec" "$main_sum" 2>&1)"; then
            pw_ok=0; pw_why="host: ${host_scan}"
        fi
    fi
    if [ "$pw_ok" -eq 1 ]; then
        record_pass "${tag}:password-absent"
    else
        record_fail "${tag}:password-absent" "$(printf '%s' "$pw_why" | tr '\n' ' ' | cut -c1-200)"
    fi

    # ------------------------------------------------------------------
    # 2. Wrong sudo password (once wrong, then right -> succeeds, 2 prompts)
    # ------------------------------------------------------------------
    local disk_script="${HOST_TMP}/${tag}-disk.script.json"
    write_simple_disk_script "$disk_script"

    if model_url="$(start_fake_model "$client" "${tag}-wrongpw" "$disk_script")"; then
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-wrongpw" 90 wrong1_real \
            --peer "jane@${server}" --max-steps 10 "Check peer disk."
        stop_fake_model "$client" "${tag}-wrongpw"
        local wp_res
        wp_res="$(python3 - "${HOST_TMP}/${tag}-wrongpw.summary.json" <<'PYEOF'
import json, sys
s = json.load(open(sys.argv[1]))
if s.get("timed_out"):
    print("FAIL timed out")
elif s.get("sudo_prompts") == 2 and s.get("exit_code") == 0:
    print("OK")
else:
    print("FAIL sudo=%s exit=%s" % (s.get("sudo_prompts"), s.get("exit_code")))
PYEOF
)"
        if [ "$wp_res" = "OK" ]; then
            record_pass "${tag}:wrong-sudo-password"
        else
            record_fail "${tag}:wrong-sudo-password" "$wp_res"
        fi
    else
        record_fail "${tag}:wrong-sudo-password" "failed to start fake_model.py"
    fi

    # ------------------------------------------------------------------
    # Review an edit, reject a short y for danger, then decline the next command.
    local review_script="${HOST_TMP}/${tag}-review.script.json"
    cat > "$review_script" <<'JSON'
{"steps":[
  {"tag":"plan","action":{"action":"plan","requires_host":true,"steps":[
    {"id":"a","description":"Remove stale marker","verification":"List remaining markers","expected_mutation":true},
    {"id":"b","description":"Add new marker","verification":"Read new marker","expected_mutation":true}]}},
  {"tag":"edit","action":{"action":"peer_change","step_id":"a","command":"touch /tmp/act-test-original","why":"Clear stale marker"}},
  {"tag":"verify","action":{"action":"peer_read","step_id":"a","kind":"list","path":"/tmp"}},
  {"tag":"decline","action":{"action":"peer_change","step_id":"b","command":"touch /tmp/act-test-new","why":"Add marker"}}
]}
JSON
    podman exec "$server" touch /tmp/act-test-old
    if model_url="$(start_fake_model "$client" "${tag}-review" "$review_script")"; then
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-review" 90 review \
            --peer "jane@${server}" --auto --allow 'touch .*' "Update the peer markers."
        stop_fake_model "$client" "${tag}-review"
        if grep -q '"unused_reviews": 0' "${HOST_TMP}/${tag}-review.summary.json" &&
            grep -q 'Done on ' "${HOST_TMP}/${tag}-review.log" &&
            grep -q 'To do on ' "${HOST_TMP}/${tag}-review.log" &&
            podman exec "$server" sh -c 'test ! -e /tmp/act-test-old && test ! -e /tmp/act-test-original && test ! -e /tmp/act-test-new'; then
            record_pass "${tag}:review"
        else
            record_fail "${tag}:review" "approval prompts, report or peer markers incorrect"
        fi
    else
        record_fail "${tag}:review" "failed to start fake_model.py"
    fi

    # A real failing client request, log rotation and a second manual step.
    # Run ACT as root here so it can also start the independent local child.
    local watch_script="${HOST_TMP}/${tag}-watch.script.json"
    local watch_log="${HOST_TMP}/${tag}-watch.log"
    # Keep the running sshd unchanged. sshd -T reads the staged settings.
    # Leave the client's rules.d absent on minimal images, even without auditctl.
    if ! podman exec "$client" sh -ec '
        dnf -y install --setopt=install_weak_deps=False vsftpd
        mkdir -p /etc/security/limits.d
        sed -i "1iMaxAuthTries 6" /etc/ssh/sshd_config
        printf "\nMatch User deploy\n    PasswordAuthentication yes\n" >> /etc/ssh/sshd_config
        echo "* hard core 100" > /etc/security/limits.d/99-act.conf
        sshd -t' || ! podman exec "$server" sh -ec '
        dnf -y install --setopt=install_weak_deps=False aide
        mkdir -p /etc/audit/rules.d /etc/security/limits.d
        sed -i "1iMaxAuthTries 3" /etc/ssh/sshd_config
        printf "\nMatch User deploy\n    PasswordAuthentication no\n" >> /etc/ssh/sshd_config
        echo "* hard core 0" > /etc/security/limits.d/99-act.conf
        echo "-w /etc/passwd -p wa -k act_identity" > /etc/audit/rules.d/99-act.rules
        sshd -t'; then
        record_fail "${tag}:compare-setup" "could not stage the two inventories"
    fi
    podman exec "$server" useradd -M watchfixture
    if [ "${ACT_PEER_SYSTEMD:-0}" = 1 ]; then
        # Permit the watch fixture on this disposable network. The runtime
        # rule also gives the full comparison a real firewall difference.
        podman exec "$server" firewall-cmd --zone=public --add-port=18090/tcp ||
            record_fail "${tag}:watch-port" "firewalld rejected the fixture port"
    fi
    podman cp "${SCRIPT_DIR}/watch_server.py" "${server}:/tmp/watch_server.py"
    podman exec -d "$server" python3 /tmp/watch_server.py
    for tries in {1..50}; do
        podman exec "$server" test -f /tmp/watch-ready && break
        sleep 0.1
    done
    podman exec "$client" sh -c 'mkdir -p -m 0700 /root/.ssh /root/watch-state && cp /home/jane/.ssh/known_hosts /root/.ssh/'
    printf '{"steps":[]}\n' > "$watch_script"
    if model_url="$(start_fake_model "$client" "${tag}-watch" "$watch_script")"; then
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-watch" 90 watch --peer "jane@${server}"
        stop_fake_model "$client" "${tag}-watch"
        if grep -q 'exit 22' "$watch_log" && grep -q 'watch-test.log.1 .*role-client' "$watch_log" &&
            grep -q 'rotation-reopened' "$watch_log" && grep -q 'role-manual' "$watch_log" &&
            ! grep -Eq 'watch-before-mark|hidden-watch-secret' "$watch_log" &&
            podman exec "$client" python3 -c '
import json,sys
a,b=json.load(open(sys.argv[1]))
assert "role-client" in a["last_obs"] and "role-manual" in b["last_obs"]
assert "role-client" not in b["last_obs"] and "hidden-watch-secret" not in str([a,b])
' "/tmp/fm-${tag}-watch.record.json"; then
            record_pass "${tag}:watch"
        else
            record_fail "${tag}:watch" "client failure, rotated cause, manual step or model evidence incorrect"
        fi
        local csv="${HOST_TMP}/${tag}-compare.csv"
        if podman exec "$client" sh -c 'test "$(stat -c %a /tmp/watch.csv)" = 600' &&
            podman cp "$client:/tmp/watch.csv" "$csv" &&
            python3 - "$csv" "$watch_log" "${ACT_PEER_SYSTEMD:-0}" "$server" <<'PYEOF'
import csv, sys
with open(sys.argv[1], newline="") as src:
    reader = csv.reader(src)
    assert next(reader)[5] == "as on " + sys.argv[4]
    rows = list(reader)
log = open(sys.argv[2], encoding="utf-8", errors="replace").read()
assert "Work through the differences here? topic / n" in log
assert "vsftpd." in log and "aide:" in log
assert len(set(row[0] for row in rows)) == 15
changes = {(r[0], r[3]): (r[4], r[5]) for r in rows if r[2] == "differ"}
assert changes["ssh", "maxauthtries"] == ("6", "3")
assert any(t == "ssh" and k.endswith("Match User deploy: passwordauthentication") and v == ("yes", "no")
           for (t, k), v in changes.items())
assert changes["limits", "* hard core"] == ("100", "0")
assert changes["audit", "rules.d/99-act.rules[001]"][0] == "(missing)"
assert "act_identity" in changes["audit", "rules.d/99-act.rules[001]"][1]
assert ("accounts", "passwd:watchfixture") in changes
for package, values in (("vsftpd.", ("installed", "(missing)")), ("aide.", ("(missing)", "installed"))):
    assert any(t == "packages" and k.startswith(package) and v == values
               for (t, k), v in changes.items()), package
assert ("files", "/etc/aide.conf") in changes
if sys.argv[3] == "1":
    assert all(r[1] in ("equal", "differs") for r in rows if r[0] in ("services", "firewall"))
    assert any(t == "firewall" and "18090/tcp" in v[1] for (t, k), v in changes.items())
    assert any(r[0] == "selinux" and r[1] != "unavailable" for r in rows)
else:
    assert "not on either server" in log
    assert any(r[0] == "firewall" and r[3] == "not on either server" for r in rows)
PYEOF
        then
            record_pass "${tag}:compare"
        else
            record_fail "${tag}:compare" "wrong comparison, grouping, statuses or private CSV export"
        fi
    else
        record_fail "${tag}:watch" "failed to start fake_model.py"
    fi
    # 3. Only the exact read form is authorized. The refused form may prompt first.
    # ------------------------------------------------------------------
    set_sudoers "$server" $'Defaults timestamp_timeout=0\nDefaults use_pty\njane ALL=(ALL) NOPASSWD: /usr/local/bin/act --peer-serve, !/usr/local/bin/act --peer-serve --changes\n'
    if model_url="$(start_fake_model "$client" "${tag}-nopasswd" "$disk_script")"; then
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-nopasswd" 90 readonly \
            --peer "jane@${server}" --max-steps 10 "Check peer disk."
        stop_fake_model "$client" "${tag}-nopasswd"
        local np_res
        np_res="$(python3 - "${HOST_TMP}/${tag}-nopasswd.summary.json" <<'PYEOF'
import json, sys
s = json.load(open(sys.argv[1]))
if s.get("timed_out"):
    print("FAIL timed out")
elif s.get("ssh_prompts") == 2 and s.get("sudo_prompts") <= 1 and s.get("exit_code") == 0:
    print("OK")
else:
    print("FAIL ssh=%s sudo=%s exit=%s" % (s.get("ssh_prompts"), s.get("sudo_prompts"), s.get("exit_code")))
PYEOF
)"
        if [ "$np_res" = "OK" ] && grep -q ACT-P10 "${HOST_TMP}/${tag}-nopasswd.log"; then
            record_pass "${tag}:nopasswd"
        else
            record_fail "${tag}:nopasswd" "$np_res"
        fi
    else
        record_fail "${tag}:nopasswd" "failed to start fake_model.py"
    fi

    # ------------------------------------------------------------------
    # 4. requiretty (must fail cleanly with ACT-P05)
    # ------------------------------------------------------------------
    set_sudoers "$server" $'Defaults timestamp_timeout=0\nDefaults use_pty\nDefaults requiretty\n%wheel ALL=(ALL) ALL\n'
    if model_url="$(start_fake_model "$client" "${tag}-requiretty" "$disk_script")"; then
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-requiretty" 60 real \
            --peer "jane@${server}" --max-steps 10 "Check peer disk."
        stop_fake_model "$client" "${tag}-requiretty"
        if grep -q "ACT-P05" "${HOST_TMP}/${tag}-requiretty.log" 2>/dev/null; then
            record_pass "${tag}:requiretty"
        else
            record_fail "${tag}:requiretty" "expected ACT-P05 in output"
        fi
    else
        record_fail "${tag}:requiretty" "failed to start fake_model.py"
    fi

    # Restore default sudoers (no requiretty, password required).
    set_sudoers "$server" $'Defaults timestamp_timeout=0\nDefaults use_pty\n%wheel ALL=(ALL) ALL\n'

    # ------------------------------------------------------------------
    # 5. act missing on the server (must fail cleanly with ACT-P03)
    # ------------------------------------------------------------------
    podman exec "$server" mv /usr/local/bin/act /usr/local/bin/act.bak
    if model_url="$(start_fake_model "$client" "${tag}-missing" "$disk_script")"; then
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-missing" 60 real \
            --peer "jane@${server}" --max-steps 10 "Check peer disk."
        stop_fake_model "$client" "${tag}-missing"
        if grep -q "ACT-P03" "${HOST_TMP}/${tag}-missing.log" 2>/dev/null; then
            record_pass "${tag}:act-missing"
        else
            record_fail "${tag}:act-missing" "expected ACT-P03 in output"
        fi
    else
        record_fail "${tag}:act-missing" "failed to start fake_model.py"
    fi
    podman exec "$server" mv /usr/local/bin/act.bak /usr/local/bin/act

    # ------------------------------------------------------------------
    # 6. Older version on the server (must fail cleanly with ACT-P04)
    # ------------------------------------------------------------------
    podman exec "$server" mv /usr/local/bin/act /usr/local/bin/act.bak
    podman exec -i "$server" sh -c 'cat > /usr/local/bin/act && chmod 0755 /usr/local/bin/act' <<'STUBEOF'
#!/usr/bin/env python3
import json, sys, time
if "--peer-serve" in sys.argv:
    hello = {
        "act_peer": 1,
        "version": "0.8.1",
        "host": "oldpeer",
        "os": "old",
        "uid": 0,
        "time": int(time.time()),
    }
    sys.stdout.write(json.dumps(hello) + "\n")
    sys.stdout.flush()
    sys.stdin.read()
    sys.exit(0)
sys.stderr.write("old stub\n")
sys.exit(2)
STUBEOF
    if model_url="$(start_fake_model "$client" "${tag}-oldver" "$disk_script")"; then
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-oldver" 60 real \
            --peer "jane@${server}" --max-steps 10 "Check peer disk."
        stop_fake_model "$client" "${tag}-oldver"
        if grep -q "ACT-P04" "${HOST_TMP}/${tag}-oldver.log" 2>/dev/null; then
            record_pass "${tag}:older-version"
        else
            record_fail "${tag}:older-version" "expected ACT-P04 in output"
        fi
    else
        record_fail "${tag}:older-version" "failed to start fake_model.py"
    fi
    podman exec "$server" mv /usr/local/bin/act.bak /usr/local/bin/act

    # ------------------------------------------------------------------
    # 7. Server killed in the middle (ACT-P08 once, tool removed, session goes on)
    # ------------------------------------------------------------------
    local ready_f="/tmp/${tag}-ready-to-kill"
    local killed_f="/tmp/${tag}-server-killed"
    local kill_script="${HOST_TMP}/${tag}-kill.script.json"
    podman exec "$client" rm -f "$ready_f" "$killed_f" >/dev/null 2>&1 || true
    write_kill_mid_script "$kill_script" "$ready_f" "$killed_f"

    if model_url="$(start_fake_model "$client" "${tag}-kill" "$kill_script")"; then
        # Launch pty driver in background so we can kill the server mid-session.
        __ACTPEER_PW="$PEER_PASS" __ACTPEER_BAD="$WRONG_PASS" \
            run_pty_case "$client" "$model_url" "${tag}-kill" 90 real \
            --peer "jane@${server}" --max-steps 15 "Inspect peer across disconnect." &
        local drv_pid=$!
        BG_PIDS+=("$drv_pid")

        local ktries=0 killed_ok=0
        while [ "$ktries" -lt 200 ]; do
            if podman exec "$client" test -f "$ready_f" >/dev/null 2>&1; then
                podman kill "$server" >/dev/null 2>&1 || true
                podman exec "$client" touch "$killed_f" >/dev/null 2>&1 || true
                killed_ok=1
                break
            fi
            if ! kill -0 "$drv_pid" 2>/dev/null; then
                break
            fi
            sleep 0.1
            ktries=$((ktries + 1))
        done

        wait "$drv_pid" 2>/dev/null || true
        stop_fake_model "$client" "${tag}-kill"

        local kill_rec="${HOST_TMP}/${tag}-kill.record.json"
        podman cp "${client}:/tmp/fm-${tag}-kill.record.json" "$kill_rec" >/dev/null 2>&1 || true
        local kill_res
        kill_res="$(python3 - "${HOST_TMP}/${tag}-kill.log" "$kill_rec" "$killed_ok" <<'PYEOF'
import json, sys

log_path, rec_path, killed_ok = sys.argv[1], sys.argv[2], int(sys.argv[3])
if not killed_ok:
    print("FAIL server was never killed (ready marker not reached)")
    sys.exit(0)
text = open(log_path, encoding="utf-8", errors="replace").read()
p08_count = text.count("ACT-P08:")     # the message; the plan text names the code too
try:
    recs = json.load(open(rec_path))
except Exception as exc:
    print("FAIL cannot read record: %s" % exc)
    sys.exit(0)

before = [r for r in recs if r.get("prev_tag") == "before_kill"]
after = [r for r in recs if r.get("prev_tag") == "after_kill"]
problems = []
if p08_count != 1:
    problems.append("ACT-P08-count=%d" % p08_count)
if not after:
    problems.append("session-did-not-continue")
else:
    if before and "peer_read" not in (before[0].get("tools") or []):
        problems.append("peer_read-missing-before-kill")
    if "peer_read" in (after[0].get("tools") or []):
        problems.append("peer_read-still-offered-after-kill")
print("OK" if not problems else "FAIL " + ",".join(problems))
PYEOF
)"
        if [ "$kill_res" = "OK" ]; then
            record_pass "${tag}:server-killed-mid"
        else
            record_fail "${tag}:server-killed-mid" "$kill_res"
        fi
    else
        record_fail "${tag}:server-killed-mid" "failed to start fake_model.py"
    fi
}

# Create isolated podman network with unique name.
if ! podman network create "$NET_NAME" >/dev/null; then
    record_fail "network-create" "failed to create podman network ${NET_NAME}"
    printf '%d FAILED\n' "$FAIL_COUNT"
    exit 1
fi
CREATED_NET="$NET_NAME"

for ver in "${VERSIONS[@]}"; do
    run_for_version "$ver"
done

if [ "$FAIL_COUNT" -eq 0 ]; then
    printf 'ALL PASSED\n'
    exit 0
else
    printf '%d FAILED\n' "$FAIL_COUNT"
    exit 1
fi
