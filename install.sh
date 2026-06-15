#!/bin/bash
# raspi-guard — install.sh
# Installs all components of raspi-guard on a Debian/Ubuntu/Raspberry Pi OS system.
# Run as root: sudo ./install.sh
# Or with a specific user for the widget: sudo ./install.sh --widget-user joe

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="/opt/raspi-guard"
CONFIG_DEST="/etc/raspi-guard.conf"
CRON_DEST="/etc/cron.d/raspi-guard"
SUDOERS_DEST="/etc/sudoers.d/raspi-guard"
LOGROTATE_DEST="/etc/logrotate.d/raspi-guard"
LOG_FILE="/var/log/raspi-guard.log"
LOG_DAILY="/var/log/raspi-guard-daily.log"
WIDGET_USER="${WIDGET_USER:-$(logname 2>/dev/null || echo joe)}"
SKIP_WIDGET=false

# ── Argument parsing ──────────────────────────────────────────────────────────
for arg in "$@"; do
    case "$arg" in
        --widget-user=*) WIDGET_USER="${arg#*=}" ;;
        --widget-user)   shift; WIDGET_USER="$1" ;;
        --no-widget)     SKIP_WIDGET=true ;;
        --help|-h)
            echo "Usage: sudo ./install.sh [--widget-user USERNAME] [--no-widget]"
            exit 0 ;;
    esac
done

# ── Root check ────────────────────────────────────────────────────────────────
if [ "$EUID" -ne 0 ]; then
    echo "✗ Must run as root: sudo ./install.sh"
    exit 1
fi

WIDGET_HOME=$(eval echo "~$WIDGET_USER")

echo
echo "╔══════════════════════════════════════════════════════════╗"
echo "║          raspi-guard installer                          ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo
echo "  Install dir  : $INSTALL_DIR"
echo "  Config       : $CONFIG_DEST"
echo "  Widget user  : $WIDGET_USER"
echo "  Skip widget  : $SKIP_WIDGET"
echo

# ── Dependency check ──────────────────────────────────────────────────────────
echo "── Checking dependencies ────────────────────────────────────"
MISSING=()
for cmd in fail2ban-client ufw journalctl; do
    if command -v "$cmd" &>/dev/null; then
        echo "  ✓ $cmd"
    else
        echo "  ✗ $cmd  (missing)"
        MISSING+=("$cmd")
    fi
done

if [ ${#MISSING[@]} -gt 0 ]; then
    echo
    echo "  Install missing packages and re-run. Suggested:"
    for cmd in "${MISSING[@]}"; do
        case "$cmd" in
            fail2ban-client) echo "    sudo apt install fail2ban" ;;
            ufw)             echo "    sudo apt install ufw" ;;
            journalctl)      echo "    sudo apt install systemd" ;;
        esac
    done
    echo
    read -rp "  Continue anyway? [y/N] " ans
    [[ "$ans" =~ ^[Yy] ]] || exit 1
fi

if ! $SKIP_WIDGET; then
    if python3 -c "import customtkinter" &>/dev/null 2>&1; then
        echo "  ✓ customtkinter"
    else
        echo "  ✗ customtkinter  (missing — install with: pip3 install customtkinter)"
        echo "    Widget will be installed but won't launch until this is installed."
    fi
fi

echo

# ── Install scripts ───────────────────────────────────────────────────────────
echo "── Installing scripts → $INSTALL_DIR ───────────────────────"
mkdir -p "$INSTALL_DIR"
for script in malware-watch.sh threat-monitor.sh daily-summary.sh; do
    cp "$SCRIPT_DIR/scripts/$script" "$INSTALL_DIR/$script"
    chmod 750 "$INSTALL_DIR/$script"
    chown root:root "$INSTALL_DIR/$script"
    echo "  ✓ $script"
done

# ── Config ────────────────────────────────────────────────────────────────────
echo
echo "── Config → $CONFIG_DEST ────────────────────────────────────"
if [ -f "$CONFIG_DEST" ]; then
    echo "  ⚠  Config already exists — skipping (keeping existing settings)"
    echo "     To reset: cp $SCRIPT_DIR/config.conf $CONFIG_DEST"
else
    cp "$SCRIPT_DIR/config.conf" "$CONFIG_DEST"
    chmod 640 "$CONFIG_DEST"
    echo "  ✓ Installed default config"
fi

# ── Log files ─────────────────────────────────────────────────────────────────
echo
echo "── Log files ────────────────────────────────────────────────"
for logf in "$LOG_FILE" "$LOG_DAILY"; do
    if [ ! -f "$logf" ]; then
        touch "$logf"
        chmod 640 "$logf"
        echo "  ✓ Created $logf"
    else
        echo "  ✓ $logf already exists"
    fi
done

# ── Cron ──────────────────────────────────────────────────────────────────────
echo
echo "── Cron → $CRON_DEST ───────────────────────────────────────"
cp "$SCRIPT_DIR/cron/raspi-guard" "$CRON_DEST"
chmod 644 "$CRON_DEST"
echo "  ✓ Installed cron jobs"

# ── Logrotate ─────────────────────────────────────────────────────────────────
echo
echo "── Logrotate → $LOGROTATE_DEST ─────────────────────────────"
cp "$SCRIPT_DIR/logrotate/raspi-guard" "$LOGROTATE_DEST"
chmod 644 "$LOGROTATE_DEST"
echo "  ✓ Installed logrotate config"

# ── Sudoers ───────────────────────────────────────────────────────────────────
echo
echo "── Sudoers → $SUDOERS_DEST ──────────────────────────────────"
# Substitute the actual widget username
sed "s/^joe /${WIDGET_USER} /" "$SCRIPT_DIR/sudoers/raspi-guard" > "$SUDOERS_DEST"
chmod 440 "$SUDOERS_DEST"
chown root:root "$SUDOERS_DEST"
# Validate before leaving it in place
if visudo -c -f "$SUDOERS_DEST" &>/dev/null; then
    echo "  ✓ Sudoers file valid and installed"
else
    echo "  ✗ Sudoers validation failed — removing to be safe"
    rm -f "$SUDOERS_DEST"
fi

# ── Widget ────────────────────────────────────────────────────────────────────
if ! $SKIP_WIDGET; then
    echo
    echo "── Widget ───────────────────────────────────────────────────"
    WIDGET_DEST="$WIDGET_HOME/.local/share/raspi-guard-widget"
    mkdir -p "$WIDGET_DEST"
    cp "$SCRIPT_DIR/widget/widget.py" "$WIDGET_DEST/widget.py"
    cp "$SCRIPT_DIR/widget/launch.sh" "$WIDGET_DEST/launch.sh"
    chmod 755 "$WIDGET_DEST/launch.sh"
    chown -R "$WIDGET_USER:$WIDGET_USER" "$WIDGET_DEST"

    # Autostart desktop entry
    AUTOSTART_DIR="$WIDGET_HOME/.config/autostart"
    mkdir -p "$AUTOSTART_DIR"
    sed "s|INSTALL_DIR|$WIDGET_DEST|g" "$SCRIPT_DIR/widget/raspi-guard-widget.desktop" \
        > "$AUTOSTART_DIR/raspi-guard-widget.desktop"
    chown "$WIDGET_USER:$WIDGET_USER" "$AUTOSTART_DIR/raspi-guard-widget.desktop"

    # Widget config dir
    WCONF_DIR="$WIDGET_HOME/.config/raspi-guard-widget"
    mkdir -p "$WCONF_DIR"
    chown -R "$WIDGET_USER:$WIDGET_USER" "$WCONF_DIR"

    # Widget log
    touch "$WIDGET_DEST/widget.log"
    chown "$WIDGET_USER:$WIDGET_USER" "$WIDGET_DEST/widget.log"

    echo "  ✓ Widget installed → $WIDGET_DEST"
    echo "  ✓ Autostart entry  → $AUTOSTART_DIR/raspi-guard-widget.desktop"
fi

# ── Done ──────────────────────────────────────────────────────────────────────
echo
echo "╔══════════════════════════════════════════════════════════╗"
echo "║  ✓  raspi-guard installed successfully                  ║"
echo "╚══════════════════════════════════════════════════════════╝"
echo
echo "  Scripts   : $INSTALL_DIR/"
echo "  Config    : $CONFIG_DEST  (edit to customise thresholds)"
echo "  Cron      : $CRON_DEST"
echo "  Main log  : $LOG_FILE"
echo "  Daily log : $LOG_DAILY"
[ ! "$SKIP_WIDGET" = true ] && echo "  Widget    : $WIDGET_DEST/"
echo
echo "  First threat-monitor run in up to 5 minutes."
echo "  First malware scan in up to 30 seconds."
echo
