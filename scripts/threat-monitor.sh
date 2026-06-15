#!/bin/bash
# raspi-guard — threat-monitor.sh
# Logs SSH failure counts and fail2ban ban counts every 5 minutes.

CONFIG="/etc/raspi-guard.conf"
[ -f "$CONFIG" ] && source "$CONFIG"

LOG="${LOG_FILE:-/var/log/raspi-guard.log}"
LOG_MAX="${LOG_MAX_LINES:-1000}"
F2B_JAIL="${F2B_JAIL:-sshd}"
ALERT_THRESH="${SSH_ALERT_FAILURES:-20}"
WARN_THRESH="${SSH_WARN_FAILURES:-5}"

ts() { date '+%Y-%m-%d %H:%M:%S'; }

# ── SSH failure count (last 5 minutes) ───────────────────────────────────────
# Note: grep -c always outputs a number; do NOT use "|| echo 0" as that doubles
# the output when grep finds nothing (exit 1 + subshell sees two values).
FAILED=$(journalctl -u ssh --since "5 minutes ago" --no-pager 2>/dev/null \
    | grep -c "Failed password\|authentication failure\|Invalid user" || true)
FAILED=${FAILED:-0}

# ── fail2ban banned IP count ──────────────────────────────────────────────────
BANS=$(fail2ban-client status "$F2B_JAIL" 2>/dev/null \
    | awk '/Currently banned:/{print $NF}')
BANS=${BANS:-0}

# ── Log entry ─────────────────────────────────────────────────────────────────
echo "[$(ts)] SSH failures(5min): $FAILED | f2b banned: $BANS" >> "$LOG"

if [ "$FAILED" -gt "$ALERT_THRESH" ] 2>/dev/null; then
    echo "[$(ts)] ALERT: $FAILED SSH failures in 5 minutes!" >> "$LOG"
elif [ "$FAILED" -gt "$WARN_THRESH" ] 2>/dev/null; then
    echo "[$(ts)] WARNING: $FAILED SSH failures in 5 minutes" >> "$LOG"
fi

# ── Rotate log ────────────────────────────────────────────────────────────────
tail -"$LOG_MAX" "$LOG" > "${LOG}.tmp" && mv "${LOG}.tmp" "$LOG"
