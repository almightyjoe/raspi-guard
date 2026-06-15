#!/bin/bash
# joes-guard — uninstall.sh
# Removes all joes-guard components. Logs are preserved by default.
# Run as root: sudo ./uninstall.sh

set -euo pipefail

INSTALL_DIR="/opt/joes-guard"
CONFIG_DEST="/etc/joes-guard.conf"
CRON_DEST="/etc/cron.d/joes-guard"
SUDOERS_DEST="/etc/sudoers.d/joes-guard"
LOGROTATE_DEST="/etc/logrotate.d/joes-guard"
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
echo "Joe's Guard uninstall"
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
rm -rf  "$WIDGET_HOME/.local/share/joes-guard-widget"           && echo "✓ Removed widget"
rm -f   "$WIDGET_HOME/.config/autostart/joes-guard-widget.desktop" && echo "✓ Removed autostart entry"
rm -rf  "$WIDGET_HOME/.config/joes-guard-widget"                && echo "✓ Removed widget config"

if ! $KEEP_LOGS; then
    rm -f /var/log/joes-guard.log /var/log/joes-guard-daily.log
    echo "✓ Removed logs"
else
    echo "  Logs preserved at /var/log/joes-guard*.log  (pass --delete-logs to remove)"
fi

echo
echo "✓ Joe's Guard uninstalled."
