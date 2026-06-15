#!/bin/bash
# raspi-guard — daily-summary.sh
# Runs at 06:00 daily. Writes a summary of the past 24h to the daily log
# and optionally emails it. Output is appended by cron to raspi-guard-daily.log.

CONFIG="/etc/raspi-guard.conf"
[ -f "$CONFIG" ] && source "$CONFIG"

LOG="${LOG_FILE:-/var/log/raspi-guard.log}"
F2B_JAIL="${F2B_JAIL:-sshd}"
WATCH_SVCS="${WATCH_SERVICES:-ssh fail2ban ufw}"
HOSTNAME_LABEL=$(hostname -s)
DATE=$(date '+%Y-%m-%d')
TS=$(date '+%Y-%m-%d %H:%M:%S')

divider() { printf '─%.0s' {1..60}; echo; }

echo
echo "╔══════════════════════════════════════════════════════════╗"
printf  "║  raspi-guard Daily Summary — %-28s  ║\n" "$HOSTNAME_LABEL"
printf  "║  %s                                         ║\n" "$DATE"
echo "╚══════════════════════════════════════════════════════════╝"
echo

# ── SSH attack summary ────────────────────────────────────────────────────────
echo "SSH ATTACKS (last 24h)"
divider
TOTAL_FAIL=$(journalctl -u ssh --since "24 hours ago" --no-pager 2>/dev/null \
    | grep -c "Failed password\|Invalid user\|authentication failure" || true)
TOTAL_FAIL=${TOTAL_FAIL:-0}

ACCEPT=$(journalctl -u ssh --since "24 hours ago" --no-pager 2>/dev/null \
    | grep -c "Accepted" || true)
ACCEPT=${ACCEPT:-0}

echo "  Failed login attempts : $TOTAL_FAIL"
echo "  Accepted logins       : $ACCEPT"
echo

# Top attacking IPs
echo "  Top attacking IPs:"
journalctl -u ssh --since "24 hours ago" --no-pager 2>/dev/null \
    | grep -oP 'from \K[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' \
    | sort | uniq -c | sort -rn | head -10 \
    | awk '{printf "    %-6s  %s\n", $1" hits", $2}'
echo

# ── fail2ban summary ──────────────────────────────────────────────────────────
echo "FAIL2BAN"
divider
fail2ban-client status "$F2B_JAIL" 2>/dev/null \
    | grep -E "Currently banned|Total banned|Banned IP" \
    | sed 's/^/  /'
echo

# ── Malware events ────────────────────────────────────────────────────────────
echo "MALWARE EVENTS (from log)"
divider
MALWARE_HITS=$(grep "MALWARE BLOCKED\|Killed PID\|Root PM2" "$LOG" 2>/dev/null \
    | grep "$(date '+%Y-%m-%d')" | wc -l)
if [ "$MALWARE_HITS" -gt 0 ]; then
    echo "  ⚠  $MALWARE_HITS malware event(s) today:"
    grep "MALWARE BLOCKED\|Killed PID\|Root PM2" "$LOG" 2>/dev/null \
        | grep "$(date '+%Y-%m-%d')" | sed 's/^/    /'
else
    echo "  ✓  No malware events today"
fi
echo

# ── Service health ────────────────────────────────────────────────────────────
echo "SERVICE STATUS"
divider
for svc in $WATCH_SVCS; do
    STATE=$(systemctl is-active "$svc" 2>/dev/null)
    ICON="✓"
    [ "$STATE" != "active" ] && ICON="✗"
    printf "  %s  %-20s %s\n" "$ICON" "$svc" "$STATE"
done
echo

# ── System health ─────────────────────────────────────────────────────────────
echo "SYSTEM"
divider
DISK=$(df -h / | awk 'NR==2{printf "%s used of %s (%s)", $3, $2, $5}')
MEM=$(free -m | awk 'NR==2{printf "%dMB used of %dMB (%.0f%%)", $3, $2, $3/$2*100}')
LOAD=$(cat /proc/loadavg | awk '{print $1, $2, $3}')
UPTIME=$(uptime -p 2>/dev/null || uptime)
TEMP=""
if [ -f /sys/class/thermal/thermal_zone0/temp ]; then
    TEMP=$(awk '{printf "%.1f°C", $1/1000}' /sys/class/thermal/thermal_zone0/temp)
elif command -v vcgencmd &>/dev/null; then
    TEMP=$(vcgencmd measure_temp 2>/dev/null | grep -oP '[\d.]+°C')
fi

echo "  Disk   : $DISK"
echo "  Memory : $MEM"
echo "  Load   : $LOAD"
echo "  Uptime : $UPTIME"
[ -n "$TEMP" ] && echo "  Temp   : $TEMP"
echo

echo "Generated: $TS"
echo

# ── Optional email ────────────────────────────────────────────────────────────
if [ -n "$ALERT_EMAIL" ] && command -v mail &>/dev/null; then
    {
        echo "raspi-guard daily summary for $HOSTNAME_LABEL — $DATE"
        echo "SSH failures: $TOTAL_FAIL | Malware events: $MALWARE_HITS"
    } | mail -s "raspi-guard [$HOSTNAME_LABEL] $DATE" "$ALERT_EMAIL"
fi
