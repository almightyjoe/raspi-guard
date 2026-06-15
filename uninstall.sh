#!/bin/bash
# raspi-guard — uninstall.sh
# Removes all raspi-guard components. Logs are preserved by default.
# Run as root: sudo ./uninstall.sh

set -euo pipefail

INSTALL_DIR="/opt/raspi-guard"
CONFIG_DEST="/etc/raspi-guard.conf"
CRON_DEST="/etc/cron.d/raspi-guard"
SUDOERS_DEST="/etc/sudoers.d/raspi-guard"
LOGROTATE_DEST="/etc/logrotate.d/raspi-guard"
WIDGET_USER="${1:-$(logname 2>/dev/null || echo joe)}"
WIDGET_HOME=$(eval echo "~$WIDGET_USER")
KEEP_LOGS=true

for arg in "$@"; do
    [[ "$arg" == "--delete-logs" ]] && KEEP_LOGS=false
done

if [ "$EUID" -ne 0 ]; then
    echo "✗ Must run as root: sudo ./uninstall.sh"
    exit 1
fi

echo
echo "raspi-guard uninstall"
echo "Widget user: $WIDGET_USER"
echo "Keep logs  : $KEEP_LOGS"
echo
read -rp "Continue? [y/N] " ans
[[ "$ans" =~ ^[Yy] ]] || exit 0

rm -rf  "$INSTALL_DIR"                                           && echo "✓ Removed $INSTALL_DIR"
rm -f   "$CONFIG_DEST"                                           && echo "✓ Removed $CONFIG_DEST"
rm -f   "$CRON_DEST"                                             && echo "✓ Removed $CRON_DEST"
rm -f   "$SUDOERS_DEST"                                          && echo "✓ Removed $SUDOERS_DEST"
rm -f   "$LOGROTATE_DEST"                                        && echo "✓ Removed $LOGROTATE_DEST"
rm -rf  "$WIDGET_HOME/.local/share/raspi-guard-widget"           && echo "✓ Removed widget"
rm -f   "$WIDGET_HOME/.config/autostart/raspi-guard-widget.desktop" && echo "✓ Removed autostart entry"
rm -rf  "$WIDGET_HOME/.config/raspi-guard-widget"                && echo "✓ Removed widget config"

if ! $KEEP_LOGS; then
    rm -f /var/log/raspi-guard.log /var/log/raspi-guard-daily.log
    echo "✓ Removed logs"
else
    echo "  Logs preserved at /var/log/raspi-guard*.log  (pass --delete-logs to remove)"
fi

echo
echo "✓ raspi-guard uninstalled."
