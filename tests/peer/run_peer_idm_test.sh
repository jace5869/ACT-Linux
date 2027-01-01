#!/usr/bin/env bash
# Real FreeIPA (IdM) + AlmaLinux 9 client integration test for ACT pair mode.
# Reuses tests/peer/{Containerfile,fake_model.py,pty_driver.py,peer_check.py}
# and keeps transcripts if PEER_KEEP=/some/dir is set.
#
# Usage: bash tests/peer/run_peer_idm_test.sh
# Env overrides:
#   ACT_BIN=<path>              (default: <repo>/act)
#   IDM_IMAGE=<image>           (default: quay.io/freeipa/freeipa-server:almalinux-9; never pulls)
#   IDM_CLIENT_BASE=<image>     (default: docker.io/library/almalinux:9; never pulls)
#   PEER_KEEP=<dir>             (optional: copy transcripts and records here on exit)
#
# Container limitations (intentionally left out):
#   - Clock changes / NTP skew testing (chronyd cannot adjust the host kernel clock
#     inside an unprivileged container without CAP_SYS_TIME). FreeIPA is installed with
#     --no-ntp and the client joins with --no-ntp. Kind `time` is still exercised in
#     Case D (date --iso-8601=seconds answers; chronyc may exit non-zero).
#   - On the client, ipa-client-install writes /var/log/ipaclient-install.log with mode 0600,
#     which "run" hides from the model; the test reads it with peer_read "side": "here". The
#     script does NOT chmod the log and fails the client_log checks if it is hidden.
#   - Client-side systemd units (sssd/oddjobd/certmonger/sshd) in Case D: the reused
#     tests/peer/Containerfile runs sshd directly without systemd, so Case D runs
#     ipa-client-install with --no-ssh/--no-sshd/--no-sudo/--no-nisdomain/--no-dns-sshfp
#     /--no-ntp (real enrollment + host keytab + server logs; sssd/certmonger systemctl
#     warnings are caught by ipa-client-install itself).
#
# Checksum comparison excludes paths actively written by live IdM services themselves
# (see SERVER_VOLATILE_PREFIXES / SERVER_VOLATILE_BASENAMES in tests/peer/idm_check.py):
#   - /var/lib/dirsrv/slapd-EXAMPLE-MIL/{db,changelogdb,bak,ldif,run,lock}
#   - /var/lib/pki/pki-tomcat/{logs,work,temp}
#   - /var/lib/certmonger/lock
#   - /var/named/{data,dynamic,dyndb-ldap,slaves}
#   - /var/kerberos/krb5kdc/{.k5replay,rcache}
#   - /etc/ld.so.cache, *.lock, *.jnl, managed-keys.bind{,.jnl}
#   - /var/log (logs written by sshd/sudo/krb5kdc/dirsrv/httpd during the session)
# Everything else under /etc, /var/lib/ipa, /var/lib/dirsrv, /var/kerberos/krb5kdc,
# /var/lib/pki, /var/lib/certmonger, and /var/named is hashed and compared.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
ACT_BIN="${ACT_BIN:-${REPO_ROOT}/act}"
IDM_IMAGE="${IDM_IMAGE:-quay.io/freeipa/freeipa-server:almalinux-9}"
CLIENT_BASE="${IDM_CLIENT_BASE:-docker.io/library/almalinux:9}"
DOMAIN="example.mil"
REALM="EXAMPLE.MIL"
IDM_HOST="idm1.${DOMAIN}"
CLI_HOST="cli1.${DOMAIN}"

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

for img in "$IDM_IMAGE" "$CLIENT_BASE"; do
    if ! podman image exists "$img" >/dev/null 2>&1; then
        printf 'FAIL prerequisite: local image not found (never pulls): %s\n' "$img"
        printf '1 FAILED\n'
        exit 1
    fi
done

RUN_ID="actidm-$(date +%s)-$$-${RANDOM}"
NET_NAME="${RUN_ID}-net"
IDM_VOL="${RUN_ID}-data"
IDM_NAME="${RUN_ID}-idm"
CLI_NAME="${RUN_ID}-cli"
CLI_BASE_IMG="localhost/${RUN_ID}-cli-base"
CLI_IMG="localhost/${RUN_ID}-cli-ipa"
HOST_TMP="$(mktemp -d "${TMPDIR:-/tmp}/${RUN_ID}.XXXXXX")"

CREATED_CONTAINERS=()
CREATED_VOLUMES=()
CREATED_IMAGES=()
CREATED_NET=""
PASS_COUNT=0
FAIL_COUNT=0

# Made-up runtime passwords; never baked into images or written to disk/argv.
ADMIN_PW="$(python3 -c 'import secrets; print("Adm" + secrets.token_urlsafe(14) + "9!")')"
BAD_JOIN_PW="$(python3 -c 'import secrets; print("BadJ" + secrets.token_urlsafe(12) + "7!")')"
PEER_PASS="$(python3 -c 'import secrets; print("Peer" + secrets.token_urlsafe(14) + "5!")')"
WRONG_SUDO_PW="$(python3 -c 'import secrets; print("Wrong" + secrets.token_urlsafe(12) + "3!")')"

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
    local c v img
    for c in "${CREATED_CONTAINERS[@]}"; do
        if podman container exists "$c" >/dev/null 2>&1; then
            podman rm -f "$c" >/dev/null 2>&1 || true
        fi
    done
    if [ -n "$CREATED_NET" ] && podman network exists "$CREATED_NET" >/dev/null 2>&1; then
        podman network rm -f "$CREATED_NET" >/dev/null 2>&1 || true
    fi
    for v in "${CREATED_VOLUMES[@]}"; do
        if podman volume exists "$v" >/dev/null 2>&1; then
            podman volume rm -f "$v" >/dev/null 2>&1 || true
        fi
    done
    for img in "${CREATED_IMAGES[@]}"; do
        if podman image exists "$img" >/dev/null 2>&1; then
            podman rmi -f "$img" >/dev/null 2>&1 || true
        fi
    done
    if [ -n "${PEER_KEEP:-}" ] && [ -d "$HOST_TMP" ]; then
        mkdir -p "$PEER_KEEP" && cp "$HOST_TMP"/*.log "$HOST_TMP"/*.json "$PEER_KEEP"/ 2>/dev/null || true
    fi
    if [ -n "$HOST_TMP" ] && [ -d "$HOST_TMP" ]; then
        rm -rf "$HOST_TMP" >/dev/null 2>&1 || true
    fi
}

trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_fake_model() {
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

run_pty_pair() {
    # Runs act as root on the client so it can read /var/log/ipaclient-install.log
    # locally (mode 0600 root:root) while connecting to the IdM server as jane@.
    local model_url="$1"
    local case_name="$2"
    local timeout_s="$3"
    shift 3

    local log_path="${HOST_TMP}/${case_name}.log"
    local sum_path="${HOST_TMP}/${case_name}.summary.json"
    local remote_state="/root/.local/state/act-${case_name}"
    local remote_audit="${remote_state}/audit.jsonl"

    podman exec "$CLI_NAME" sh -c "mkdir -p -m 0700 '${remote_state}' /root/.config/act" >/dev/null

    python3 - "$CLI_NAME" "$model_url" "$remote_state" "$remote_audit" \
        "$log_path" "$sum_path" "$timeout_s" "$@" <<'PYEOF' \
        | env -u __IDM_PEER_PW -u __IDM_WRONG_PW python3 "${SCRIPT_DIR}/pty_driver.py"
import json, os, sys

client, model_url, remote_state, remote_audit, log_path, sum_path, timeout_s = sys.argv[1:8]
act_args = sys.argv[8:]
pw = os.environ["__IDM_PEER_PW"]
wrong = os.environ["__IDM_WRONG_PW"]

cmd = [
    "podman", "exec", "-it",
    "-u", "root",
    "-e", "HOME=/root",
    "-e", "TERM=xterm",
    "-e", "XDG_STATE_HOME=" + remote_state,
    "-e", "ACT_CONFIG=/root/.config/act/config.json",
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
    "ssh_password": pw,
    "sudo_passwords": [pw, wrong],
    "timeout": float(timeout_s),
    "log_path": log_path,
    "summary_path": sum_path,
}
print(json.dumps(cfg))
PYEOF
}

reset_client_install_log() {
    podman exec "$CLI_NAME" sh -c 'rm -f /var/log/ipaclient-install.log /etc/ipa/default.conf /etc/ipa/ca.crt /etc/krb5.keytab' >/dev/null 2>&1 || true
}

SNAPSHOT_ROOTS=(
    /etc
    /var/lib/ipa
    /var/lib/dirsrv
    /var/kerberos/krb5kdc
    /var/lib/pki
    /var/lib/certmonger
    /var/named
)

snapshot_server() {
    local dest="$1"
    podman exec "$IDM_NAME" python3 /tmp/idm_check.py snapshot-server "$dest" "${SNAPSHOT_ROOTS[@]}"
}

check_server_unchanged() {
    local tag="$1"
    local before="$2"
    local after="$3"
    local diff_out
    if diff_out="$(podman exec "$IDM_NAME" python3 /tmp/peer_check.py diff "$before" "$after" 2>&1)"; then
        record_pass "${tag}:server-unchanged"
    else
        record_fail "${tag}:server-unchanged" "$(printf '%s' "$diff_out" | tr '\n' ' ' | cut -c1-240)"
    fi
}

run_pair_and_check() {
    local case_id="$1"
    local tag="case-${case_id}"
    local prompt_text="$2"
    local script_host="${HOST_TMP}/${tag}.script.json"
    local rec_host="${HOST_TMP}/${tag}.record.json"
    local sum_host="${HOST_TMP}/${tag}.summary.json"
    local before="/tmp/snap-${tag}-before.json"
    local after="/tmp/snap-${tag}-after.json"

    python3 "${SCRIPT_DIR}/idm_check.py" write-script "$case_id" "$script_host" "$IDM_HOST"
    snapshot_server "$before"

    local model_url
    if ! model_url="$(start_fake_model "$CLI_NAME" "$tag" "$script_host")"; then
        record_fail "${tag}:fake-model" "failed to start fake_model.py on client"
        return 1
    fi

    __IDM_PEER_PW="$PEER_PASS" __IDM_WRONG_PW="$WRONG_SUDO_PW" \
        run_pty_pair "$model_url" "$tag" 120 \
        --peer "jane@${IDM_HOST}" --max-steps 20 "$prompt_text"
    stop_fake_model "$CLI_NAME" "$tag"

    podman cp "${CLI_NAME}:/tmp/fm-${tag}.record.json" "$rec_host" >/dev/null 2>&1 || true

    local sum_res
    if sum_res="$(python3 "${SCRIPT_DIR}/idm_check.py" check-summary "$sum_host" 2>&1)"; then
        record_pass "${tag}:prompts"
    else
        record_fail "${tag}:prompts" "$sum_res"
    fi

    local extra_secrets=""
    if [ "$case_id" = "D" ]; then
        local cli_kt_b64 srv_kt_b64
        cli_kt_b64="$(podman exec "$CLI_NAME" python3 -c 'import base64,os; p="/etc/krb5.keytab"; print(base64.b64encode(open(p,"rb").read()[:24]).decode() if os.path.exists(p) else "")' 2>/dev/null || true)"
        srv_kt_b64="$(podman exec "$IDM_NAME" python3 -c 'import base64,os; p="/etc/krb5.keytab"; print(base64.b64encode(open(p,"rb").read()[:24]).decode() if os.path.exists(p) else "")' 2>/dev/null || true)"
        [ -n "$cli_kt_b64" ] && extra_secrets+="client_keytab_b64=${cli_kt_b64}"$'\n'
        [ -n "$srv_kt_b64" ] && extra_secrets+="server_keytab_b64=${srv_kt_b64}"$'\n'
    fi

    local chk_res
    if chk_res="$(
        printf 'admin_pw=%s\nbad_join_pw=%s\npeer_pass=%s\nwrong_sudo_pw=%s\n%s' \
            "$ADMIN_PW" "$BAD_JOIN_PW" "$PEER_PASS" "$WRONG_SUDO_PW" "$extra_secrets" \
            | python3 "${SCRIPT_DIR}/idm_check.py" check-case "$case_id" "$rec_host" 2>&1
    )"; then
        record_pass "${tag}:evidence"
    else
        record_fail "${tag}:evidence" "$chk_res"
    fi

    snapshot_server "$after"
    check_server_unchanged "$tag" "$before" "$after"
}

finish_and_exit() {
    if [ "$FAIL_COUNT" -eq 0 ]; then
        printf 'ALL PASSED\n'
        exit 0
    else
        printf '%d FAILED\n' "$FAIL_COUNT"
        exit 1
    fi
}

# 1. Create isolated podman network and volume (no fixed host ports).
if ! podman network create "$NET_NAME" >/dev/null; then
    record_fail "network-create" "failed to create ${NET_NAME}"
    finish_and_exit
fi
CREATED_NET="$NET_NAME"

if ! podman volume create "$IDM_VOL" >/dev/null; then
    record_fail "volume-create" "failed to create ${IDM_VOL}"
    finish_and_exit
fi
CREATED_VOLUMES+=("$IDM_VOL")

# 2. Build client image reusing tests/peer/Containerfile (el9) + ipa-client.
printf '=== Building client base image from tests/peer/Containerfile ===\n'
if ! podman build --pull=never --build-arg "BASE_IMAGE=${CLIENT_BASE}" \
        -f "${SCRIPT_DIR}/Containerfile" -t "$CLI_BASE_IMG" "${SCRIPT_DIR}"; then
    record_fail "client-base-build" "podman build failed"
    finish_and_exit
fi
CREATED_IMAGES+=("$CLI_BASE_IMG")

printf '=== Installing ipa-client into client image ===\n'
if ! podman build --pull=never --build-arg "CLIENT_BASE=${CLI_BASE_IMG}" \
        -f - -t "$CLI_IMG" "${SCRIPT_DIR}" <<'EOF'; then
ARG CLIENT_BASE
FROM ${CLIENT_BASE}
RUN dnf -y install --setopt=install_weak_deps=False ipa-client bind-utils \
    && dnf clean all \
    && rm -rf /var/cache/dnf
EOF
    record_fail "client-ipa-build" "podman build failed"
    finish_and_exit
fi
CREATED_IMAGES+=("$CLI_IMG")

# 3. Start ONE real FreeIPA server container (memory limit 3g, no fixed host ports).
printf '=== Starting FreeIPA server %s (5-10 minutes) ===\n' "$IDM_NAME"
if ! podman run -d --name "$IDM_NAME" \
        -h "$IDM_HOST" \
        --network "$NET_NAME" \
        --memory 3g \
        -v "${IDM_VOL}:/data:Z" \
        -e "PASSWORD=${ADMIN_PW}" \
        "$IDM_IMAGE" \
        ipa-server-install -U -r "$REALM" --domain="$DOMAIN" \
        --setup-dns --no-forwarders --no-dnssec-validation \
        --no-ntp --no-pkinit >/dev/null; then
    record_fail "idm-start" "failed to start FreeIPA container"
    finish_and_exit
fi
CREATED_CONTAINERS+=("$IDM_NAME")
# Save container's upstream resolv.conf before ipa-server-install switches it to 127.0.0.1
# (--no-forwarders), so dnf can install openssh-server + sudo without changing DNS later.
podman exec "$IDM_NAME" cat /etc/resolv.conf > "${HOST_TMP}/resolv.pre-ipa" 2>/dev/null || true

idm_ready=0
for _ in $(seq 1 90); do
    logs="$(podman logs "$IDM_NAME" 2>&1 || true)"
    if printf '%s' "$logs" | grep -q "Setup complete"; then
        idm_ready=1
        break
    fi
    if printf '%s' "$logs" | grep -q "command failed"; then
        break
    fi
    sleep 10
done
if [ "$idm_ready" -ne 1 ]; then
    record_fail "idm-install" "FreeIPA did not finish Setup complete"
    podman logs "$IDM_NAME" 2>&1 | tail -n 20
    finish_and_exit
fi
record_pass "idm-install"

# 4. Install openssh-server + sudo, create wheel user jane, sshd config, and /usr/local/bin/act
#    in the running IdM container (done after Setup complete because /etc/pam.d and
#    /etc/systemd/system are symlinks into /data in the FreeIPA image).
printf '=== Preparing sshd, sudo, jane, and act inside IdM server ===\n'
podman exec "$IDM_NAME" cat /etc/resolv.conf > "${HOST_TMP}/resolv.post-ipa" 2>/dev/null || true
if [ -s "${HOST_TMP}/resolv.pre-ipa" ]; then
    podman exec -i "$IDM_NAME" bash -c 'cat > /etc/resolv.conf' < "${HOST_TMP}/resolv.pre-ipa"
fi
if ! podman exec "$IDM_NAME" bash -ceu '
    dnf -yq install --setopt=install_weak_deps=False openssh-server sudo
    dnf -q clean all && rm -rf /var/cache/dnf
    id jane >/dev/null 2>&1 || useradd -m -G wheel -s /bin/bash jane
    usermod -L jane
    printf "%s\n" \
        "Defaults timestamp_timeout=0" \
        "Defaults use_pty" \
        "%wheel ALL=(ALL) ALL" \
        > /etc/sudoers.d/90-peer-test
    chmod 0440 /etc/sudoers.d/90-peer-test
    visudo -cf /etc/sudoers.d/90-peer-test >/dev/null
    ssh-keygen -A
    sed -i -E \
        -e "/^[[:space:]]*PasswordAuthentication[[:space:]]+/d" \
        -e "/^[[:space:]]*PermitRootLogin[[:space:]]+/d" \
        -e "/^[[:space:]]*UsePAM[[:space:]]+/d" \
        /etc/ssh/sshd_config
    { printf "%s\n" \
        "PasswordAuthentication yes" \
        "PermitRootLogin no" \
        "UsePAM yes"; \
      cat /etc/ssh/sshd_config; } > /etc/ssh/sshd_config.new
    mv /etc/ssh/sshd_config.new /etc/ssh/sshd_config
    chmod 0600 /etc/ssh/sshd_config
    if [ -f /etc/pam.d/sshd ]; then
        sed -i -E "s/^session[[:space:]]+required[[:space:]]+pam_loginuid\.so/session optional pam_loginuid.so/" /etc/pam.d/sshd
    fi
    systemctl enable --now sshd
    # FreeIPA container boots container-ipa.target, leaving /run/nologin behind.
    rm -f /run/nologin /etc/nologin
'; then
    record_fail "idm-ssh-setup" "failed to configure sshd/sudo/jane on IdM server"
    finish_and_exit
fi

printf 'jane:%s\n' "$PEER_PASS" | podman exec -i "$IDM_NAME" chpasswd
podman cp "$ACT_BIN" "${IDM_NAME}:/usr/local/bin/act" >/dev/null
podman exec "$IDM_NAME" chmod 0755 /usr/local/bin/act >/dev/null
podman cp "${SCRIPT_DIR}/peer_check.py" "${IDM_NAME}:/tmp/peer_check.py" >/dev/null
podman cp "${SCRIPT_DIR}/idm_check.py" "${IDM_NAME}:/tmp/idm_check.py" >/dev/null

# Ensure FreeIPA's local named answers DNS queries on the server itself (Case C).
if [ -s "${HOST_TMP}/resolv.post-ipa" ]; then
    podman exec -i "$IDM_NAME" bash -c 'cat > /etc/resolv.conf' < "${HOST_TMP}/resolv.post-ipa"
fi
podman exec "$IDM_NAME" bash -ceu '
    if ! grep -qE "^nameserver[[:space:]]+127\.0\.0\.1" /etc/resolv.conf; then
        { printf "nameserver 127.0.0.1\n"; cat /etc/resolv.conf; } > /tmp/resolv.conf.new
        cat /tmp/resolv.conf.new > /etc/resolv.conf
        rm -f /tmp/resolv.conf.new
    fi
'

# 5. Start the client container on the same isolated network (no fixed host ports).
if ! podman run -d --name "$CLI_NAME" \
        -h "$CLI_HOST" \
        --network "$NET_NAME" \
        "$CLI_IMG" /usr/sbin/sshd -D -e >/dev/null; then
    record_fail "client-start" "failed to start client container"
    finish_and_exit
fi
CREATED_CONTAINERS+=("$CLI_NAME")

podman cp "$ACT_BIN" "${CLI_NAME}:/usr/local/bin/act" >/dev/null
podman exec "$CLI_NAME" chmod 0755 /usr/local/bin/act >/dev/null
podman cp "${SCRIPT_DIR}/fake_model.py" "${CLI_NAME}:/tmp/fake_model.py" >/dev/null
podman cp "${SCRIPT_DIR}/peer_check.py" "${CLI_NAME}:/tmp/peer_check.py" >/dev/null
podman exec "$CLI_NAME" sh -c 'mkdir -p -m 0700 /root/.ssh /root/.config/act' >/dev/null

# Wait for sshd on IdM server to accept TCP from client.
idm_ip=""
for _ in $(seq 1 40); do
    idm_ip="$(podman inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$IDM_NAME")"
    if [ -n "$idm_ip" ] && podman exec "$CLI_NAME" python3 -c \
            "import socket,sys; s=socket.create_connection((sys.argv[1],22),1); s.close()" "$idm_ip" >/dev/null 2>&1; then
        break
    fi
    sleep 0.5
done
if [ -z "$idm_ip" ]; then
    record_fail "idm-sshd-ready" "IdM sshd did not become ready"
    finish_and_exit
fi

# Populate client known_hosts for idm1.example.mil and its IP.
podman exec "$CLI_NAME" sh -c \
    "ssh-keyscan -T 5 '${IDM_HOST}' '${idm_ip}' >> /root/.ssh/known_hosts 2>/dev/null && chmod 0600 /root/.ssh/known_hosts" >/dev/null 2>&1 || true

# Quick SSH sanity probe as jane before running Cases A-D (prints sshd journal if it fails).
if ! __IDM_PEER_PW="$PEER_PASS" python3 - "$CLI_NAME" "$IDM_HOST" "${HOST_TMP}/ssh-probe.log" "${HOST_TMP}/ssh-probe.summary.json" <<'PYEOF' \
    | env -u __IDM_PEER_PW python3 "${SCRIPT_DIR}/pty_driver.py"
import json, os, sys
client, host, log_p, sum_p = sys.argv[1:5]
print(json.dumps({
    "cmd": ["podman", "exec", "-it", "-u", "root", "-e", "HOME=/root", client,
            "ssh", "-vvv", "-T", "-o", "ConnectTimeout=10", "-l", "jane", host, "id"],
    "ssh_password": os.environ["__IDM_PEER_PW"],
    "sudo_passwords": [],
    "timeout": 20.0,
    "log_path": log_p,
    "summary_path": sum_p,
}))
PYEOF
then
    true
fi
probe_rc="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("exit_code",1))' "${HOST_TMP}/ssh-probe.summary.json" 2>/dev/null || echo 1)"
if [ "$probe_rc" != "0" ]; then
    record_fail "idm-ssh-probe" "ssh login as jane failed (rc=${probe_rc})"
    printf -- '--- ssh-probe tail ---\n'
    tail -n 30 "${HOST_TMP}/ssh-probe.log" 2>/dev/null || true
    printf -- '--- server journalctl -u sshd ---\n'
    podman exec "$IDM_NAME" journalctl -u sshd --no-pager -n 40 2>&1 || true
    printf -- '--- server /etc/pam.d/sshd ---\n'
    podman exec "$IDM_NAME" cat /etc/pam.d/sshd 2>&1 || true
    printf -- '--- server /etc/pam.d/password-auth ---\n'
    podman exec "$IDM_NAME" cat /etc/pam.d/password-auth 2>&1 || true
    printf -- '--- server /etc/ssh/sshd_config active lines ---\n'
    podman exec "$IDM_NAME" sshd -T 2>&1 | grep -iE 'password|pam|allow|deny|permit|kbd|challenge' || true
    finish_and_exit
fi
record_pass "idm-ssh-probe"

# ----------------------------------------------------------------------
# Case A: wrong join password
# ----------------------------------------------------------------------
printf '=== Case A: wrong join password ===\n'
reset_client_install_log
if podman exec "$CLI_NAME" ipa-client-install --unattended \
        --server="$IDM_HOST" --domain="$DOMAIN" --realm="$REALM" \
        --principal=admin --password="$BAD_JOIN_PW" \
        --no-ntp --no-ssh --no-sshd --no-sudo --no-nisdomain --no-dns-sshfp \
        --force-join >"${HOST_TMP}/case-A-join.log" 2>&1; then
    record_fail "case-A:join-failed" "ipa-client-install unexpectedly succeeded"
else
    record_pass "case-A:join-failed"
fi
run_pair_and_check "A" "The IdM client join failed with a wrong password. Compare client and server logs."

# ----------------------------------------------------------------------
# Case B: IdM web service stopped (httpd inactive, 443 closed, ipa stopped)
# ----------------------------------------------------------------------
printf '=== Case B: IdM httpd stopped ===\n'
reset_client_install_log
podman exec "$IDM_NAME" systemctl stop httpd >/dev/null
if podman exec "$CLI_NAME" ipa-client-install --unattended \
        --server="$IDM_HOST" --domain="$DOMAIN" --realm="$REALM" \
        --principal=admin --password="$ADMIN_PW" \
        --no-ntp --no-ssh --no-sshd --no-sudo --no-nisdomain --no-dns-sshfp \
        --force-join >"${HOST_TMP}/case-B-join.log" 2>&1; then
    record_fail "case-B:join-failed" "ipa-client-install unexpectedly succeeded with httpd stopped"
else
    record_pass "case-B:join-failed"
fi
run_pair_and_check "B" "The IdM client join failed while httpd is stopped. Check service, port 443, and ipa status."
podman exec "$IDM_NAME" systemctl start httpd >/dev/null
# Wait briefly for httpd 443 to come back before Case D.
for _ in $(seq 1 30); do
    if podman exec "$CLI_NAME" python3 -c \
            "import socket,sys; s=socket.create_connection((sys.argv[1],443),1); s.close()" "$IDM_HOST" >/dev/null 2>&1; then
        break
    fi
    sleep 1
done

# ----------------------------------------------------------------------
# Case C: DNS - client asks for a server name that does not exist
# ----------------------------------------------------------------------
printf '=== Case C: DNS lookup for nonexistent server ===\n'
reset_client_install_log
if podman exec "$CLI_NAME" ipa-client-install --unattended \
        --server="no-such-idm.${DOMAIN}" --domain="$DOMAIN" --realm="$REALM" \
        --principal=admin --password="$ADMIN_PW" \
        --no-ntp --no-ssh --no-sshd --no-sudo --no-nisdomain --no-dns-sshfp \
        --force-join >"${HOST_TMP}/case-C-join.log" 2>&1; then
    record_fail "case-C:join-failed" "ipa-client-install unexpectedly succeeded for nonexistent server"
else
    record_pass "case-C:join-failed"
fi
run_pair_and_check "C" "The IdM client join could not resolve no-such-idm.example.mil. Check client log and server DNS SRV."

# ----------------------------------------------------------------------
# Case D: no fault (join succeeds; ipa, dirsrv errors/access, httpd error_log, journal, time)
# ----------------------------------------------------------------------
printf '=== Case D: no fault (successful join + full IdM evidence) ===\n'
reset_client_install_log
if podman exec "$CLI_NAME" ipa-client-install --unattended \
        --server="$IDM_HOST" --domain="$DOMAIN" --realm="$REALM" \
        --principal=admin --password="$ADMIN_PW" \
        --no-ntp --no-ssh --no-sshd --no-sudo --no-nisdomain --no-dns-sshfp \
        --force-join >"${HOST_TMP}/case-D-join.log" 2>&1; then
    record_pass "case-D:join-succeeded"
else
    record_fail "case-D:join-succeeded" "$(tail -n 5 "${HOST_TMP}/case-D-join.log" | tr '\n' ' ' | cut -c1-200)"
fi
run_pair_and_check "D" "Collect IdM status, dirsrv errors/access, httpd error_log, journal, and time."

finish_and_exit
