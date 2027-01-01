#!/usr/bin/env bash
# act-healthcheck.sh - scheduled health check for one Linux host, no Ansible needed.
#
# Cheap checks first (failed systemd units, full filesystems). Only if one trips does it run
# ACT --non-interactive to diagnose - and, if you set ALLOW, apply the fixes you pre-approved.
# Every run leaves a JSON result (schema act.result/1) and a console log in $OUT_DIR.
#
# Settings (environment, e.g. from /etc/act/act-health.env via the systemd unit):
#   GENAI_KEY / ASKSAGE_API_KEY  model key (ACT_PROVIDER=asksage for AskSage)   [required]
#   ACT        path to the act script                  (default /usr/local/bin/act)
#   OUT_DIR    where results/logs go                   (default /var/log/act-health)
#   DISK_MAX   % used that counts as a finding         (default 90)
#   ALLOW      pre-approved fix regexes, ONE PER LINE  (default empty = diagnose only)
#   MAIL_TO    mail the summary here when not healthy  (needs `mail`; optional)
#   KEEP_DAYS  delete results older than this          (default 30)
set -uo pipefail

ACT=${ACT:-/usr/local/bin/act}
OUT_DIR=${OUT_DIR:-/var/log/act-health}
DISK_MAX=${DISK_MAX:-90}
ALLOW=${ALLOW:-}
MAIL_TO=${MAIL_TO:-}
KEEP_DAYS=${KEEP_DAYS:-30}

mkdir -p "$OUT_DIR" && chmod 750 "$OUT_DIR"
find "$OUT_DIR" -type f -mtime +"$KEEP_DAYS" -delete 2>/dev/null

# ---- 1. cheap checks ---------------------------------------------------------------------
findings=()
while read -r unit _; do
    [ -n "$unit" ] && findings+=("systemd unit failed: $unit")
done < <(systemctl --failed --plain --no-legend --no-pager 2>/dev/null)
while read -r pct mnt; do
    pct=${pct%\%}
    [[ "$pct" =~ ^[0-9]+$ ]] && [ "$pct" -ge "$DISK_MAX" ] && findings+=("filesystem $mnt is ${pct}% full")
done < <(df -P -x tmpfs -x devtmpfs -x squashfs -x overlay 2>/dev/null | awk 'NR > 1 {print $5, $6}')

if [ ${#findings[@]} -eq 0 ]; then
    echo "$(date -Is) $(hostname): healthy"
    exit 0
fi

# ---- 2. ACT diagnoses (and applies pre-approved fixes) -----------------------------------
stamp=$(date -u +%Y%m%dT%H%M%SZ)
result="$OUT_DIR/result-$stamp.json"
task="Health triage on host $(hostname). These checks failed:
$(printf -- '- %s\n' "${findings[@]}")
Find the root cause of each with read-only commands (unit status, recent journal entries,
configuration, disk). Express each fix as ONE plain command where you can (no pipes, quotes
or chaining). Finish with, for each finding: ROOT CAUSE, EVIDENCE, FIX (the exact command,
and whether you applied it), CONFIDENCE (high/medium/low)."

ACT_ALLOW="$ALLOW" ACT_NO_BANNER=1 "$ACT" --non-interactive --max-steps 30 \
    --result-file "$result" --audit-log "$OUT_DIR/audit-$stamp.jsonl" \
    "$task" </dev/null >"$OUT_DIR/console-$stamp.log" 2>&1
rc=$?

# ---- 3. report -----------------------------------------------------------------------------
report=$(python3 - "$result" "$rc" <<'PY'
import json, sys
path, rc = sys.argv[1], sys.argv[2]
try:
    r = json.load(open(path))
except (OSError, ValueError):
    print("status: error (ACT exit %s wrote no result; see the console log)" % rc)
    sys.exit()
print("status:  %s (exit %s)" % (r["status"], r["exit_code"]))
print("changed: %s" % r["changed"])
if r["stop_reason"]:
    print("stopped: %s" % r["stop_reason"])
print("\n" + (r["summary"] or "(no summary)"))
if r["denied"]:
    print("\nProposed fixes needing approval:")
    for d in r["denied"]:
        print("  - %s%s" % (d["command"], "" if d["pre_approvable"] else "   [apply by hand]"))
ran = [c for c in r["commands"] if not c["read_only"]]
if ran:
    print("\nChanges ACT made:")
    for c in ran:
        print("  - %s  (%s, exit %s)" % (c["command"], c["approval"], c["exit_code"]))
PY
)
{
    echo "$(date -Is) $(hostname): findings:"
    printf '  - %s\n' "${findings[@]}"
    echo "$report" | sed 's/^/  /'
} | tee "$OUT_DIR/report-$stamp.txt"

if [ -n "$MAIL_TO" ] && command -v mail >/dev/null 2>&1; then
    status=$(echo "$report" | awk 'NR == 1 {print $2}')
    mail -s "ACT health: $(hostname) $status" "$MAIL_TO" <"$OUT_DIR/report-$stamp.txt"
fi
exit 0
