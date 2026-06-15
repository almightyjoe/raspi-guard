#!/usr/bin/env python3
"""
raspi-guard Security Dashboard Widget
joePi5 — bottom-left desktop widget
Shows live threat data, SSH attacks, malware events, system health.
"""

import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import customtkinter as ctk

# ── Paths ───────────────────────────────────────────────────────────────────────
WIDGET_DIR    = Path(__file__).parent
CONFIG_FILE   = Path.home() / ".config" / "raspi-guard-widget" / "config.json"
LOG_FILE      = WIDGET_DIR / "widget.log"
GUARD_LOG     = Path("/var/log/raspi-guard.log")
XSESSION_LOG  = Path.home() / ".xsession-errors"
XSESS_WARN_MB = 10    # amber at this size
XSESS_CRIT_MB = 50    # red at this size

CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)

# ── Logging ─────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-7s %(message)s",
    handlers=[logging.FileHandler(LOG_FILE), logging.StreamHandler()],
)
log = logging.getLogger("rg-widget")

# ── Default config ───────────────────────────────────────────────────────────────
DEFAULT_CONFIG = {
    "refresh_interval":    30,      # seconds between auto-refresh
    "log_lines":           120,     # lines to read from raspi-guard.log
    "log_tail_display":    18,      # lines shown in log tab
    "ssh_lookback_hours":  1,       # SSH attack lookback window
    "alert_threshold":     10,      # SSH failures in window to trigger ALERT
    "warn_threshold":      3,       # SSH failures for WARNING
    "width":               420,
    "height":              760,
    "opacity":             0.95,
    "show_system_tab":     True,
    "show_log_tab":        True,
    "theme":               "dark",  # dark | light
    "position":            "bottom-left",  # bottom-left | bottom-right | custom
    "custom_x":            0,
    "custom_y":            0,
    "topmost":             False,
}


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            cfg.update(json.loads(CONFIG_FILE.read_text()))
        except Exception as e:
            log.warning("Config load error: %s", e)
    return cfg


def save_config(cfg: dict):
    try:
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2))
    except Exception as e:
        log.warning("Config save error: %s", e)


# ── Theme ────────────────────────────────────────────────────────────────────────
C_BG     = "#0b0f1a"
C_NAV    = "#060a12"
C_CARD   = "#111827"
C_SURF   = "#1e2433"
C_BORDER = "#2d3748"

C_GREEN  = "#4ade80"
C_BLUE   = "#60a5fa"
C_AMBER  = "#fbbf24"
C_RED    = "#f87171"
C_ORANGE = "#fb923c"
C_GRAY   = "#6b7280"
C_WHITE  = "#f1f5f9"
C_PURPLE = "#a78bfa"
C_CYAN   = "#22d3ee"

LEVEL_COLORS = {
    "CLEAN":   C_GREEN,
    "WATCH":   C_BLUE,
    "WARNING": C_AMBER,
    "ALERT":   C_ORANGE,
    "CRITICAL":C_RED,
}

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")


# ── Data collection ──────────────────────────────────────────────────────────────

def run(cmd: list, timeout: int = 6) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip()
    except Exception:
        return ""


def collect_ssh_stats(hours: int) -> dict:
    since = f"{hours} hours ago"
    raw = run(["journalctl", "-u", "ssh", f"--since={since}", "--no-pager"], timeout=10)
    failed   = len(re.findall(r"Failed password|authentication failure|Invalid user", raw))
    accepted = len(re.findall(r"Accepted ", raw))

    # Top attacking IPs
    ips = re.findall(r"(?:from|rhost=)\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", raw)
    ip_counts: dict = {}
    for ip in ips:
        ip_counts[ip] = ip_counts.get(ip, 0) + 1
    top_ips = sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:8]

    return {
        "failed":   failed,
        "accepted": accepted,
        "top_ips":  top_ips,
        "window_h": hours,
    }


def collect_fail2ban() -> dict:
    raw = run(["sudo", "fail2ban-client", "status", "sshd"])
    banned_now = 0
    total_ban  = 0
    banned_ips = []

    m = re.search(r"Currently banned:\s*(\d+)", raw)
    if m:
        banned_now = int(m.group(1))
    m = re.search(r"Total banned:\s*(\d+)", raw)
    if m:
        total_ban = int(m.group(1))
    m = re.search(r"Banned IP list:\s*(.+)", raw)
    if m and m.group(1).strip():
        banned_ips = m.group(1).strip().split()

    return {"banned_now": banned_now, "total_ban": total_ban, "banned_ips": banned_ips}


def collect_ufw() -> dict:
    raw = run(["sudo", "ufw", "status"])
    active = "active" in raw.lower()
    rules  = [l.strip() for l in raw.splitlines()
              if l.strip() and not l.startswith("Status") and not l.startswith("To")
              and not l.startswith("--") and not l.startswith("Default")
              and not l.startswith("New") and not l.startswith("Logging")]
    return {"active": active, "rules": rules[:20]}


def collect_system() -> dict:
    # CPU via /proc/stat
    try:
        s1 = Path("/proc/stat").read_text().split("\n")[0].split()[1:]
        time.sleep(0.3)
        s2 = Path("/proc/stat").read_text().split("\n")[0].split()[1:]
        d  = [int(b) - int(a) for a, b in zip(s1, s2)]
        cpu = round(100 * (1 - d[3] / sum(d)), 1) if sum(d) > 0 else 0.0
    except Exception:
        cpu = 0.0

    # Memory
    mem_total = mem_avail = 0
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_total = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                mem_avail = int(line.split()[1])
    except Exception:
        pass
    mem_used_pct = round(100 * (1 - mem_avail / mem_total), 1) if mem_total else 0

    # Disk
    disk_out = run(["df", "-h", "/"])
    disk_line = disk_out.splitlines()[-1].split() if disk_out else []
    disk_used = disk_line[2] if len(disk_line) > 4 else "?"
    disk_total = disk_line[1] if len(disk_line) > 4 else "?"
    disk_pct  = disk_line[4].replace("%", "") if len(disk_line) > 4 else "0"

    # Load
    load_raw = Path("/proc/loadavg").read_text().split()[:3] if Path("/proc/loadavg").exists() else ["?","?","?"]

    # Uptime
    uptime_raw = run(["uptime", "-p"])

    # Temp
    try:
        temp_raw = Path("/sys/class/thermal/thermal_zone0/temp").read_text().strip()
        temp = round(int(temp_raw) / 1000, 1)
    except Exception:
        temp = None

    return {
        "cpu":       cpu,
        "mem_pct":   mem_used_pct,
        "mem_total": round(mem_total / 1024),
        "mem_avail": round(mem_avail / 1024),
        "disk_used": disk_used,
        "disk_total":disk_total,
        "disk_pct":  int(disk_pct) if disk_pct.isdigit() else 0,
        "load":      load_raw,
        "uptime":    uptime_raw,
        "temp":      temp,
    }


def collect_malware_events(guard_log: Path, n: int) -> list:
    """Return last n MALWARE-related lines from raspi-guard.log."""
    if not guard_log.exists():
        return []
    try:
        lines = guard_log.read_text(errors="replace").splitlines()
        events = [l for l in lines if "MALWARE" in l or "ALERT" in l or "KILLED" in l or "WARNING" in l]
        return events[-n:]
    except Exception:
        return []


def collect_guard_log_tail(guard_log: Path, n: int) -> list:
    if not guard_log.exists():
        return ["(no raspi-guard.log yet — monitoring starts at next cron tick)"]
    try:
        lines = guard_log.read_text(errors="replace").splitlines()
        return lines[-n:] if lines else ["(log is empty)"]
    except Exception as e:
        return [f"(error reading log: {e})"]


def collect_xsession(n: int = 80) -> dict:
    """Return size and last n lines of ~/.xsession-errors without loading the whole file."""
    path = XSESSION_LOG
    if not path.exists():
        return {"size_bytes": 0, "lines": ["(~/.xsession-errors not found)"]}
    try:
        size = path.stat().st_size
    except Exception:
        size = 0
    try:
        result = subprocess.run(
            ["tail", "-n", str(n), str(path)],
            capture_output=True, text=True, timeout=5, errors="replace",
        )
        lines = result.stdout.splitlines()
    except Exception as e:
        lines = [f"(error reading file: {e})"]
    return {"size_bytes": size, "lines": lines}


def collect_all(cfg: dict) -> dict:
    """Run all collectors — called in a background thread."""
    log.debug("Collecting data…")
    t0 = time.time()
    ssh    = collect_ssh_stats(cfg["ssh_lookback_hours"])
    f2b    = collect_fail2ban()
    ufw    = collect_ufw()
    sys_s  = collect_system()
    events = collect_malware_events(GUARD_LOG, 50)
    tail   = collect_guard_log_tail(GUARD_LOG, cfg["log_lines"])
    xsess  = collect_xsession(80)
    log.debug("Collection done in %.1fs", time.time() - t0)

    # Compute threat level
    failed = ssh["failed"]
    if f2b["banned_now"] > 0 or events:
        level = "ALERT"
    elif failed >= cfg["alert_threshold"]:
        level = "CRITICAL"
    elif failed >= cfg["warn_threshold"]:
        level = "WARNING"
    elif failed > 0:
        level = "WATCH"
    else:
        level = "CLEAN"

    return {
        "ssh":    ssh,
        "f2b":    f2b,
        "ufw":    ufw,
        "sys":    sys_s,
        "events": events,
        "tail":   tail,
        "xsess":  xsess,
        "level":  level,
        "ts":     datetime.now().strftime("%H:%M:%S"),
    }


# ── Helper widgets ───────────────────────────────────────────────────────────────

def section_label(parent, text: str, color: str = C_GRAY):
    ctk.CTkLabel(
        parent, text=f"  {text}",
        font=ctk.CTkFont(size=9, weight="bold"),
        text_color=color, anchor="w",
    ).pack(fill="x", padx=4, pady=(10, 2))


def metric_card(parent, label: str, value: str, color: str, sub: str = ""):
    card = ctk.CTkFrame(parent, fg_color=C_CARD, corner_radius=8)
    card.pack(fill="x", pady=2, padx=2)
    inner = ctk.CTkFrame(card, fg_color="transparent")
    inner.pack(fill="x", padx=12, pady=8)
    ctk.CTkLabel(inner, text=label, font=ctk.CTkFont(size=10),
                 text_color=C_GRAY, anchor="w").pack(side="left")
    ctk.CTkLabel(inner, text=value, font=ctk.CTkFont(size=13, weight="bold"),
                 text_color=color, anchor="e").pack(side="right")
    if sub:
        ctk.CTkLabel(card, text=sub, font=ctk.CTkFont(size=9),
                     text_color=C_GRAY).pack(pady=(0, 6))
    return card


def bar_widget(parent, label: str, pct: int, color: str):
    f = ctk.CTkFrame(parent, fg_color=C_CARD, corner_radius=8)
    f.pack(fill="x", pady=2, padx=2)
    top = ctk.CTkFrame(f, fg_color="transparent")
    top.pack(fill="x", padx=12, pady=(8, 4))
    ctk.CTkLabel(top, text=label, font=ctk.CTkFont(size=10),
                 text_color=C_GRAY, anchor="w").pack(side="left")
    ctk.CTkLabel(top, text=f"{pct}%", font=ctk.CTkFont(size=11, weight="bold"),
                 text_color=color, anchor="e").pack(side="right")
    bar = ctk.CTkProgressBar(f, fg_color=C_SURF, progress_color=color,
                              height=6, corner_radius=3)
    bar.pack(fill="x", padx=12, pady=(0, 8))
    bar.set(min(pct / 100.0, 1.0))
    return f


# ── Main Widget Window ──────────────────────────────────────────────────────────

class RaspiGuardWidget(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.cfg = load_config()
        self._data: dict = {}
        self._countdown = 0
        self._refreshing = False

        self._configure_window()
        self._build_ui()
        self._schedule_refresh(immediate=True)

    # ── Window setup ──────────────────────────────────────────────────────────

    def _configure_window(self):
        self.title("raspi-guard")
        self.configure(fg_color=C_BG)
        self.resizable(True, True)
        self.attributes("-alpha", self.cfg["opacity"])
        if self.cfg.get("topmost"):
            self.attributes("-topmost", True)
        self.protocol("WM_DELETE_WINDOW", self.destroy)

        w = self.cfg["width"]
        h = self.cfg["height"]
        self.geometry(f"{w}x{h}")
        self.update_idletasks()

        pos = self.cfg.get("position", "bottom-left")
        sw = self.winfo_screenwidth()
        sh = self.winfo_screenheight()

        if pos == "bottom-left":
            x, y = 0, sh - h - 40
        elif pos == "bottom-right":
            x, y = sw - w - 10, sh - h - 40
        else:
            x = self.cfg.get("custom_x", 0)
            y = self.cfg.get("custom_y", 0)

        self.geometry(f"{w}x{h}+{x}+{y}")

    # ── UI construction ───────────────────────────────────────────────────────

    def _build_ui(self):
        # ── Header bar ──
        hdr = ctk.CTkFrame(self, fg_color=C_NAV, corner_radius=0, height=48)
        hdr.pack(fill="x")
        hdr.pack_propagate(False)

        ctk.CTkLabel(
            hdr, text="  🛡  raspi-guard",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color=C_BLUE,
        ).pack(side="left", padx=8)

        self._level_badge = ctk.CTkLabel(
            hdr, text="● …",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=C_GRAY,
        )
        self._level_badge.pack(side="left", padx=6)

        self._ts_label = ctk.CTkLabel(
            hdr, text="", font=ctk.CTkFont(size=9), text_color=C_GRAY)
        self._ts_label.pack(side="right", padx=8)

        self._cd_label = ctk.CTkLabel(
            hdr, text="", font=ctk.CTkFont(size=9), text_color=C_GRAY)
        self._cd_label.pack(side="right")

        # ── Tabs ──
        self._tabs = ctk.CTkTabview(
            self, fg_color=C_BG,
            segmented_button_fg_color=C_SURF,
            segmented_button_selected_color=C_BLUE,
            segmented_button_selected_hover_color="#3b82f6",
            segmented_button_unselected_color=C_SURF,
            segmented_button_unselected_hover_color=C_BORDER,
            text_color=C_WHITE,
            text_color_disabled=C_GRAY,
        )
        self._tabs.pack(fill="both", expand=True, padx=0, pady=0)

        self._tabs.add("OVERVIEW")
        self._tabs.add("ATTACKS")
        if self.cfg.get("show_system_tab", True):
            self._tabs.add("SYSTEM")
        if self.cfg.get("show_log_tab", True):
            self._tabs.add("LOG")
        self._tabs.add("XSESS")
        self._tabs.add("SETTINGS")

        self._build_overview_tab()
        self._build_attacks_tab()
        if self.cfg.get("show_system_tab", True):
            self._build_system_tab()
        if self.cfg.get("show_log_tab", True):
            self._build_log_tab()
        self._build_xsession_tab()
        self._build_settings_tab()

        # ── Footer ──
        foot = ctk.CTkFrame(self, fg_color=C_NAV, corner_radius=0, height=38)
        foot.pack(fill="x", side="bottom")
        foot.pack_propagate(False)

        ctk.CTkButton(
            foot, text="↻", width=32, height=26,
            fg_color=C_SURF, hover_color=C_BORDER, text_color=C_BLUE,
            font=ctk.CTkFont(size=13),
            command=self._do_refresh,
        ).pack(side="left", padx=(8, 4), pady=6)

        self._status_label = ctk.CTkLabel(
            foot, text="Initializing…", font=ctk.CTkFont(size=10), text_color=C_GRAY)
        self._status_label.pack(side="left", padx=4)

        ctk.CTkButton(
            foot, text="⟳ Restart", width=72, height=26,
            fg_color=C_SURF, hover_color=C_BORDER, text_color=C_AMBER,
            font=ctk.CTkFont(size=10),
            command=self._restart_self,
        ).pack(side="right", padx=8, pady=6)

    # ── OVERVIEW tab ─────────────────────────────────────────────────────────

    def _build_overview_tab(self):
        tab = self._tabs.tab("OVERVIEW")
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True)
        self._ov = scroll

        # Threat level card
        self._threat_card = ctk.CTkFrame(scroll, fg_color=C_CARD, corner_radius=10)
        self._threat_card.pack(fill="x", padx=4, pady=(8, 4))
        inner = ctk.CTkFrame(self._threat_card, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=12)
        ctk.CTkLabel(inner, text="THREAT LEVEL",
                     font=ctk.CTkFont(size=9), text_color=C_GRAY,
                     anchor="w").pack(fill="x")
        self._threat_level_lbl = ctk.CTkLabel(
            inner, text="—",
            font=ctk.CTkFont(size=28, weight="bold"),
            text_color=C_GRAY, anchor="w")
        self._threat_level_lbl.pack(fill="x")
        self._threat_sub_lbl = ctk.CTkLabel(
            inner, text="Loading…",
            font=ctk.CTkFont(size=10), text_color=C_GRAY, anchor="w")
        self._threat_sub_lbl.pack(fill="x")

        # Quick stats row
        section_label(scroll, "QUICK STATS")
        stats_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        stats_frame.pack(fill="x", padx=2)
        stats_frame.columnconfigure((0, 1, 2), weight=1)

        def mini_stat(parent, col, label, attr_name, color):
            f = ctk.CTkFrame(parent, fg_color=C_CARD, corner_radius=8)
            f.grid(row=0, column=col, padx=2, pady=2, sticky="nsew")
            ctk.CTkLabel(f, text=label, font=ctk.CTkFont(size=8),
                         text_color=C_GRAY).pack(pady=(8, 0))
            lbl = ctk.CTkLabel(f, text="—", font=ctk.CTkFont(size=20, weight="bold"),
                               text_color=color)
            lbl.pack(pady=(0, 8))
            setattr(self, attr_name, lbl)

        mini_stat(stats_frame, 0, "SSH FAILS\n1hr",    "_ov_ssh_fails",  C_RED)
        mini_stat(stats_frame, 1, "BANNED\nNOW",       "_ov_banned",     C_AMBER)
        mini_stat(stats_frame, 2, "TOTAL\nBANS",       "_ov_total_bans", C_ORANGE)

        # Malware events
        section_label(scroll, "RECENT MALWARE EVENTS")
        self._events_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._events_frame.pack(fill="x", padx=2)

        # Firewall status
        section_label(scroll, "FIREWALL")
        self._ufw_card = ctk.CTkFrame(scroll, fg_color=C_CARD, corner_radius=8)
        self._ufw_card.pack(fill="x", padx=2, pady=2)
        self._ufw_status_lbl = ctk.CTkLabel(
            self._ufw_card, text="Checking…",
            font=ctk.CTkFont(size=11, weight="bold"), text_color=C_GRAY)
        self._ufw_status_lbl.pack(padx=12, pady=10, anchor="w")

        # fail2ban status
        section_label(scroll, "FAIL2BAN")
        self._f2b_card = ctk.CTkFrame(scroll, fg_color=C_CARD, corner_radius=8)
        self._f2b_card.pack(fill="x", padx=2, pady=(2, 12))
        self._f2b_lbl = ctk.CTkLabel(
            self._f2b_card, text="Checking…",
            font=ctk.CTkFont(size=10), text_color=C_GRAY, justify="left", anchor="w")
        self._f2b_lbl.pack(padx=12, pady=10, fill="x")

    # ── ATTACKS tab ──────────────────────────────────────────────────────────

    def _build_attacks_tab(self):
        tab = self._tabs.tab("ATTACKS")
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True)
        self._atk = scroll

        section_label(scroll, "SSH ATTACK STATS")
        self._atk_stats_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._atk_stats_frame.pack(fill="x", padx=2)

        section_label(scroll, "TOP ATTACKING IPs")
        self._top_ips_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._top_ips_frame.pack(fill="x", padx=2)

        section_label(scroll, "CURRENTLY BANNED IPs")
        self._banned_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._banned_frame.pack(fill="x", padx=2, pady=(0, 12))

    # ── SYSTEM tab ───────────────────────────────────────────────────────────

    def _build_system_tab(self):
        tab = self._tabs.tab("SYSTEM")
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True)
        self._sys_scroll = scroll

        section_label(scroll, "RESOURCES")
        self._cpu_bar  = None  # built dynamically
        self._mem_bar  = None
        self._disk_bar = None
        self._sys_cards_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._sys_cards_frame.pack(fill="x", padx=2)

        section_label(scroll, "SERVICES")
        self._svc_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        self._svc_frame.pack(fill="x", padx=2, pady=(0, 12))

    # ── LOG tab ──────────────────────────────────────────────────────────────

    def _build_log_tab(self):
        tab = self._tabs.tab("LOG")

        # Filter bar
        fbar = ctk.CTkFrame(tab, fg_color=C_SURF, corner_radius=0, height=38)
        fbar.pack(fill="x")
        fbar.pack_propagate(False)

        ctk.CTkLabel(fbar, text="Filter:", font=ctk.CTkFont(size=10),
                     text_color=C_GRAY).pack(side="left", padx=(10, 4), pady=6)
        self._log_filter = ctk.CTkEntry(
            fbar, height=26, placeholder_text="type to filter…",
            fg_color=C_CARD, border_color=C_BORDER, text_color=C_WHITE,
            font=ctk.CTkFont(size=10))
        self._log_filter.pack(side="left", fill="x", expand=True, padx=4, pady=6)
        self._log_filter.bind("<KeyRelease>", lambda _: self._refresh_log_display())

        ctk.CTkButton(
            fbar, text="Clear", width=48, height=26,
            fg_color=C_CARD, hover_color=C_BORDER, text_color=C_GRAY,
            font=ctk.CTkFont(size=9),
            command=lambda: [self._log_filter.delete(0, "end"),
                             self._refresh_log_display()],
        ).pack(side="left", padx=4, pady=6)

        # Scrollable log textbox
        self._log_box = ctk.CTkTextbox(
            tab, fg_color=C_CARD, text_color="#a0aec0",
            font=ctk.CTkFont(family="Courier New", size=10),
            wrap="none", activate_scrollbars=True,
            corner_radius=0,
        )
        self._log_box.pack(fill="both", expand=True)
        self._log_box.configure(state="disabled")

    # ── XSESS tab ────────────────────────────────────────────────────────────

    def _build_xsession_tab(self):
        tab = self._tabs.tab("XSESS")

        # Header bar: size + truncate button
        hbar = ctk.CTkFrame(tab, fg_color=C_SURF, corner_radius=0, height=44)
        hbar.pack(fill="x")
        hbar.pack_propagate(False)

        ctk.CTkLabel(
            hbar, text="~/.xsession-errors",
            font=ctk.CTkFont(size=10, weight="bold"), text_color=C_GRAY,
        ).pack(side="left", padx=10, pady=8)

        self._xsess_size_lbl = ctk.CTkLabel(
            hbar, text="…", font=ctk.CTkFont(size=10, weight="bold"),
            text_color=C_GRAY,
        )
        self._xsess_size_lbl.pack(side="left", padx=6)

        ctk.CTkButton(
            hbar, text="🗑 Truncate", width=84, height=28,
            fg_color="#7f1d1d", hover_color="#991b1b", text_color=C_WHITE,
            font=ctk.CTkFont(size=10, weight="bold"),
            command=self._truncate_xsession,
        ).pack(side="right", padx=8, pady=6)

        # Filter bar
        fbar = ctk.CTkFrame(tab, fg_color=C_BG, corner_radius=0, height=34)
        fbar.pack(fill="x")
        fbar.pack_propagate(False)
        ctk.CTkLabel(fbar, text="Filter:", font=ctk.CTkFont(size=10),
                     text_color=C_GRAY).pack(side="left", padx=(10, 4))
        self._xsess_filter = ctk.CTkEntry(
            fbar, height=24, placeholder_text="type to filter…",
            fg_color=C_CARD, border_color=C_BORDER, text_color=C_WHITE,
            font=ctk.CTkFont(size=10))
        self._xsess_filter.pack(side="left", fill="x", expand=True, padx=4, pady=5)
        self._xsess_filter.bind("<KeyRelease>", lambda _: self._refresh_xsession_display())
        ctk.CTkButton(
            fbar, text="✕", width=28, height=24,
            fg_color=C_CARD, hover_color=C_BORDER, text_color=C_GRAY,
            font=ctk.CTkFont(size=10),
            command=lambda: [self._xsess_filter.delete(0, "end"),
                             self._refresh_xsession_display()],
        ).pack(side="left", padx=(0, 6))

        # Log textbox
        self._xsess_box = ctk.CTkTextbox(
            tab, fg_color=C_CARD, text_color="#a0aec0",
            font=ctk.CTkFont(family="Courier New", size=10),
            wrap="none", activate_scrollbars=True, corner_radius=0,
        )
        self._xsess_box.pack(fill="both", expand=True)
        self._xsess_box.configure(state="disabled")

    def _refresh_xsession_display(self):
        if not hasattr(self, "_xsess_box"):
            return
        xsess = self._data.get("xsess", {})
        lines = xsess.get("lines", [])
        filt  = self._xsess_filter.get().lower() if hasattr(self, "_xsess_filter") else ""
        if filt:
            lines = [l for l in lines if filt in l.lower()]

        self._xsess_box.configure(state="normal")
        self._xsess_box.delete("1.0", "end")
        for line in lines:
            if "error" in line.lower() or "Error" in line:
                tag = "err"
            elif "warning" in line.lower() or "warn" in line.lower():
                tag = "warn"
            elif "unknown option" in line.lower() or "unknown" in line.lower():
                tag = "err"
            else:
                tag = "normal"
            self._xsess_box.insert("end", line + "\n", tag)

        self._xsess_box.tag_config("err",    foreground=C_RED)
        self._xsess_box.tag_config("warn",   foreground=C_AMBER)
        self._xsess_box.tag_config("normal", foreground="#a0aec0")
        self._xsess_box.see("end")
        self._xsess_box.configure(state="disabled")

    def _update_xsession(self, d: dict):
        xsess = d.get("xsess", {})
        size  = xsess.get("size_bytes", 0)
        mb    = size / (1024 * 1024)

        if mb >= XSESS_CRIT_MB:
            color, label = C_RED,   f"{mb:.1f} MB  ⚠ CRITICAL"
        elif mb >= XSESS_WARN_MB:
            color, label = C_AMBER, f"{mb:.1f} MB  ⚠ large"
        elif size == 0:
            color, label = C_GREEN, "0 B  ✓ clear"
        else:
            kb = size / 1024
            color, label = C_GREEN, f"{kb:.1f} KB  ✓ ok"

        self._xsess_size_lbl.configure(text=label, text_color=color)
        self._refresh_xsession_display()

    def _truncate_xsession(self):
        try:
            XSESSION_LOG.write_bytes(b"")
            self._status_label.configure(text="~/.xsession-errors cleared", text_color=C_GREEN)
            log.info("Truncated ~/.xsession-errors")
            # Refresh display immediately
            self._data.setdefault("xsess", {})
            self._data["xsess"] = {"size_bytes": 0, "lines": ["(cleared)"]}
            self._update_xsession(self._data)
        except Exception as e:
            self._status_label.configure(text=f"Clear failed: {e}", text_color=C_RED)
            log.error("Failed to truncate ~/.xsession-errors: %s", e)

    # ── SETTINGS tab ─────────────────────────────────────────────────────────

    def _build_settings_tab(self):
        tab = self._tabs.tab("SETTINGS")
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True)

        def heading(text):
            ctk.CTkLabel(scroll, text=text,
                         font=ctk.CTkFont(size=10, weight="bold"),
                         text_color=C_CYAN, anchor="w"
                         ).pack(fill="x", padx=10, pady=(14, 4))

        def row(label, widget_fn):
            f = ctk.CTkFrame(scroll, fg_color=C_CARD, corner_radius=8)
            f.pack(fill="x", padx=4, pady=2)
            ctk.CTkLabel(f, text=label, font=ctk.CTkFont(size=11),
                         text_color=C_WHITE, anchor="w",
                         ).pack(side="left", padx=12, pady=10)
            widget_fn(f)

        heading("POLLING & DISPLAY")

        # Refresh interval slider
        self._s_refresh = ctk.CTkSlider(None, from_=10, to=120, number_of_steps=22)
        def mk_refresh(parent):
            f2 = ctk.CTkFrame(parent, fg_color="transparent")
            f2.pack(side="right", padx=12)
            self._s_refresh = ctk.CTkSlider(f2, from_=10, to=120, number_of_steps=22,
                                            width=120,
                                            command=lambda v: self._lbl_refresh.configure(
                                                text=f"{int(v)}s"))
            self._s_refresh.set(self.cfg["refresh_interval"])
            self._s_refresh.pack(side="left")
            self._lbl_refresh = ctk.CTkLabel(f2, text=f"{self.cfg['refresh_interval']}s",
                                              font=ctk.CTkFont(size=10), text_color=C_AMBER,
                                              width=30)
            self._lbl_refresh.pack(side="left", padx=4)
        row("Refresh interval", mk_refresh)

        # SSH lookback
        self._s_lookback = None
        def mk_lookback(parent):
            f2 = ctk.CTkFrame(parent, fg_color="transparent")
            f2.pack(side="right", padx=12)
            self._s_lookback = ctk.CTkSlider(f2, from_=1, to=24, number_of_steps=23,
                                              width=120,
                                              command=lambda v: self._lbl_lookback.configure(
                                                  text=f"{int(v)}h"))
            self._s_lookback.set(self.cfg["ssh_lookback_hours"])
            self._s_lookback.pack(side="left")
            self._lbl_lookback = ctk.CTkLabel(f2, text=f"{self.cfg['ssh_lookback_hours']}h",
                                               font=ctk.CTkFont(size=10), text_color=C_AMBER,
                                               width=30)
            self._lbl_lookback.pack(side="left", padx=4)
        row("SSH lookback window", mk_lookback)

        # Log lines
        self._s_loglines = None
        def mk_loglines(parent):
            f2 = ctk.CTkFrame(parent, fg_color="transparent")
            f2.pack(side="right", padx=12)
            self._s_loglines = ctk.CTkSlider(f2, from_=20, to=500, number_of_steps=48,
                                              width=120,
                                              command=lambda v: self._lbl_loglines.configure(
                                                  text=f"{int(v)}"))
            self._s_loglines.set(self.cfg["log_lines"])
            self._s_loglines.pack(side="left")
            self._lbl_loglines = ctk.CTkLabel(f2, text=str(self.cfg["log_lines"]),
                                               font=ctk.CTkFont(size=10), text_color=C_AMBER,
                                               width=36)
            self._lbl_loglines.pack(side="left", padx=4)
        row("Log lines to load", mk_loglines)

        heading("ALERT THRESHOLDS")

        self._s_warn = None
        def mk_warn(parent):
            f2 = ctk.CTkFrame(parent, fg_color="transparent")
            f2.pack(side="right", padx=12)
            self._s_warn = ctk.CTkSlider(f2, from_=1, to=50, number_of_steps=49,
                                          width=120,
                                          command=lambda v: self._lbl_warn.configure(
                                              text=f"{int(v)}"))
            self._s_warn.set(self.cfg["warn_threshold"])
            self._s_warn.pack(side="left")
            self._lbl_warn = ctk.CTkLabel(f2, text=str(self.cfg["warn_threshold"]),
                                           font=ctk.CTkFont(size=10), text_color=C_AMBER,
                                           width=30)
            self._lbl_warn.pack(side="left", padx=4)
        row("WARNING threshold (fails)", mk_warn)

        self._s_alert = None
        def mk_alert(parent):
            f2 = ctk.CTkFrame(parent, fg_color="transparent")
            f2.pack(side="right", padx=12)
            self._s_alert = ctk.CTkSlider(f2, from_=5, to=200, number_of_steps=39,
                                           width=120,
                                           command=lambda v: self._lbl_alert.configure(
                                               text=f"{int(v)}"))
            self._s_alert.set(self.cfg["alert_threshold"])
            self._s_alert.pack(side="left")
            self._lbl_alert = ctk.CTkLabel(f2, text=str(self.cfg["alert_threshold"]),
                                            font=ctk.CTkFont(size=10), text_color=C_AMBER,
                                            width=30)
            self._lbl_alert.pack(side="left", padx=4)
        row("ALERT threshold (fails)", mk_alert)

        heading("APPEARANCE")

        self._s_opacity = None
        def mk_opacity(parent):
            f2 = ctk.CTkFrame(parent, fg_color="transparent")
            f2.pack(side="right", padx=12)
            self._s_opacity = ctk.CTkSlider(f2, from_=0.4, to=1.0, number_of_steps=12,
                                             width=120,
                                             command=lambda v: [
                                                 self._lbl_opacity.configure(text=f"{int(v*100)}%"),
                                                 self.attributes("-alpha", v),
                                             ])
            self._s_opacity.set(self.cfg["opacity"])
            self._s_opacity.pack(side="left")
            self._lbl_opacity = ctk.CTkLabel(f2, text=f"{int(self.cfg['opacity']*100)}%",
                                              font=ctk.CTkFont(size=10), text_color=C_AMBER,
                                              width=36)
            self._lbl_opacity.pack(side="left", padx=4)
        row("Opacity", mk_opacity)

        # Position
        self._pos_var = ctk.StringVar(value=self.cfg.get("position", "bottom-left"))
        def mk_pos(parent):
            ctk.CTkSegmentedButton(
                parent,
                values=["bottom-left", "bottom-right", "custom"],
                variable=self._pos_var,
                fg_color=C_SURF, selected_color=C_BLUE,
                font=ctk.CTkFont(size=10),
                height=28,
            ).pack(side="right", padx=12, pady=8)
        row("Position", mk_pos)

        # Topmost toggle
        self._topmost_var = ctk.BooleanVar(value=self.cfg.get("topmost", False))
        def mk_topmost(parent):
            ctk.CTkSwitch(
                parent, text="", variable=self._topmost_var,
                button_color=C_BLUE, progress_color=C_BLUE,
                command=lambda: self.attributes("-topmost", self._topmost_var.get()),
            ).pack(side="right", padx=12, pady=8)
        row("Always on top", mk_topmost)

        heading("TABS")

        self._show_sys_var  = ctk.BooleanVar(value=self.cfg.get("show_system_tab", True))
        self._show_log_var  = ctk.BooleanVar(value=self.cfg.get("show_log_tab", True))

        def mk_sys_tab(parent):
            ctk.CTkSwitch(parent, text="", variable=self._show_sys_var,
                          button_color=C_BLUE, progress_color=C_BLUE,
                          ).pack(side="right", padx=12, pady=8)
        row("Show SYSTEM tab", mk_sys_tab)

        def mk_log_tab(parent):
            ctk.CTkSwitch(parent, text="", variable=self._show_log_var,
                          button_color=C_BLUE, progress_color=C_BLUE,
                          ).pack(side="right", padx=12, pady=8)
        row("Show LOG tab", mk_log_tab)

        # Save button
        ctk.CTkButton(
            scroll, text="💾  Save & Apply",
            fg_color=C_GREEN, hover_color="#22c55e", text_color="#000",
            font=ctk.CTkFont(size=12, weight="bold"), height=38,
            command=self._save_settings,
        ).pack(fill="x", padx=4, pady=(16, 4))

        ctk.CTkLabel(
            scroll,
            text=f"Config: {CONFIG_FILE}",
            font=ctk.CTkFont(size=9), text_color=C_GRAY,
        ).pack(pady=(4, 12))

    # ── Data refresh ─────────────────────────────────────────────────────────

    def _schedule_refresh(self, immediate: bool = False):
        if immediate:
            self._countdown = 0
        self._tick()

    def _tick(self):
        if self._countdown <= 0:
            self._do_refresh()
        else:
            self._countdown -= 1
            self._cd_label.configure(text=f"↻{self._countdown}s")
        self.after(1000, self._tick)

    def _do_refresh(self):
        if self._refreshing:
            return
        self._refreshing = True
        self._status_label.configure(text="Refreshing…", text_color=C_AMBER)
        threading.Thread(target=self._bg_fetch, daemon=True).start()

    def _bg_fetch(self):
        data = collect_all(self.cfg)
        self.after(0, lambda: self._apply(data))

    def _apply(self, data: dict):
        self._data = data
        self._refreshing = False
        interval = int(self.cfg.get("refresh_interval", 30))
        self._countdown = interval

        self._ts_label.configure(text=f"Updated {data['ts']}")
        self._status_label.configure(text=f"OK — next in {interval}s", text_color=C_GRAY)

        level = data["level"]
        color = LEVEL_COLORS.get(level, C_GRAY)
        self._level_badge.configure(text=f"● {level}", text_color=color)

        self._update_overview(data)
        self._update_attacks(data)
        if self.cfg.get("show_system_tab"):
            self._update_system(data)
        if self.cfg.get("show_log_tab"):
            self._refresh_log_display()
        self._update_xsession(data)

    # ── Overview updates ──────────────────────────────────────────────────────

    def _update_overview(self, d: dict):
        ssh   = d["ssh"]
        f2b   = d["f2b"]
        ufw   = d["ufw"]
        level = d["level"]
        color = LEVEL_COLORS.get(level, C_GRAY)

        # Threat card
        sub_parts = [f"{ssh['failed']} SSH fails/{ssh['window_h']}h"]
        if f2b["banned_now"]:
            sub_parts.append(f"{f2b['banned_now']} IPs currently banned")
        if d["events"]:
            sub_parts.append(f"{len(d['events'])} malware event(s) in log")
        sub_text = "  ·  ".join(sub_parts) if sub_parts else "No threats detected"

        self._threat_card.configure(fg_color=color if level != "CLEAN" else C_CARD,
                                     border_color=color, border_width=1)
        self._threat_level_lbl.configure(text=level, text_color=color if level == "CLEAN" else C_WHITE)
        self._threat_sub_lbl.configure(text=sub_text, text_color=C_GRAY if level == "CLEAN" else C_WHITE)

        # Mini stats
        fail_color = C_RED if ssh["failed"] > 0 else C_GREEN
        self._ov_ssh_fails.configure(text=str(ssh["failed"]), text_color=fail_color)
        ban_color = C_AMBER if f2b["banned_now"] > 0 else C_GREEN
        self._ov_banned.configure(text=str(f2b["banned_now"]), text_color=ban_color)
        self._ov_total_bans.configure(text=str(f2b["total_ban"]),
                                       text_color=C_ORANGE if f2b["total_ban"] > 0 else C_GRAY)

        # Malware events
        for w in self._events_frame.winfo_children():
            w.destroy()
        if not d["events"]:
            ctk.CTkLabel(self._events_frame, text="  ✓  No malware events in log",
                         font=ctk.CTkFont(size=10), text_color=C_GREEN,
                         anchor="w").pack(fill="x", padx=4, pady=4)
        else:
            for ev in d["events"][-5:]:
                ev_color = C_RED if "MALWARE" in ev else C_AMBER
                ctk.CTkLabel(
                    self._events_frame, text=ev[-80:],
                    font=ctk.CTkFont(family="Courier New", size=9),
                    text_color=ev_color, anchor="w", wraplength=390,
                ).pack(fill="x", padx=4, pady=1)

        # UFW
        ufw_color = C_GREEN if ufw["active"] else C_RED
        ufw_text  = "✓ ACTIVE" if ufw["active"] else "✗ INACTIVE"
        self._ufw_status_lbl.configure(text=f"UFW Firewall: {ufw_text}", text_color=ufw_color)

        # fail2ban
        lines = [
            f"Currently banned:  {f2b['banned_now']}",
            f"Total bans:        {f2b['total_ban']}",
        ]
        if f2b["banned_ips"]:
            lines.append("Banned: " + "  ".join(f2b["banned_ips"][:4]))
        self._f2b_lbl.configure(text="\n".join(lines))

    # ── Attacks updates ───────────────────────────────────────────────────────

    def _update_attacks(self, d: dict):
        ssh = d["ssh"]
        f2b = d["f2b"]

        for w in self._atk_stats_frame.winfo_children():
            w.destroy()

        metric_card(self._atk_stats_frame, f"Failed logins ({ssh['window_h']}h window)",
                    str(ssh["failed"]), C_RED if ssh["failed"] > 0 else C_GREEN)
        metric_card(self._atk_stats_frame, "Accepted logins",
                    str(ssh["accepted"]), C_GREEN if ssh["accepted"] > 0 else C_GRAY)

        # Top IPs
        for w in self._top_ips_frame.winfo_children():
            w.destroy()

        if not ssh["top_ips"]:
            ctk.CTkLabel(self._top_ips_frame, text="  No attack IPs detected",
                         font=ctk.CTkFont(size=10), text_color=C_GRAY
                         ).pack(anchor="w", padx=4, pady=6)
        else:
            max_count = ssh["top_ips"][0][1] if ssh["top_ips"] else 1
            for ip, count in ssh["top_ips"]:
                row_f = ctk.CTkFrame(self._top_ips_frame, fg_color=C_CARD, corner_radius=6)
                row_f.pack(fill="x", pady=2, padx=2)
                inner = ctk.CTkFrame(row_f, fg_color="transparent")
                inner.pack(fill="x", padx=10, pady=(6, 2))
                ctk.CTkLabel(inner, text=ip,
                             font=ctk.CTkFont(family="Courier New", size=10),
                             text_color=C_WHITE, anchor="w").pack(side="left")
                ctk.CTkLabel(inner, text=f"{count} attempts",
                             font=ctk.CTkFont(size=10), text_color=C_RED,
                             anchor="e").pack(side="right")
                pct = count / max_count
                bar = ctk.CTkProgressBar(row_f, fg_color=C_SURF, progress_color=C_RED,
                                          height=4, corner_radius=2)
                bar.pack(fill="x", padx=10, pady=(2, 8))
                bar.set(pct)

        # Banned IPs
        for w in self._banned_frame.winfo_children():
            w.destroy()

        if not f2b["banned_ips"]:
            ctk.CTkLabel(self._banned_frame, text="  No IPs currently banned",
                         font=ctk.CTkFont(size=10), text_color=C_GRAY
                         ).pack(anchor="w", padx=4, pady=6)
        else:
            for ip in f2b["banned_ips"]:
                row_f = ctk.CTkFrame(self._banned_frame, fg_color=C_CARD, corner_radius=6)
                row_f.pack(fill="x", pady=2, padx=2)
                ctk.CTkLabel(row_f, text=f"  🔒  {ip}",
                             font=ctk.CTkFont(family="Courier New", size=10),
                             text_color=C_AMBER, anchor="w").pack(fill="x", padx=10, pady=8)

    # ── System updates ────────────────────────────────────────────────────────

    def _update_system(self, d: dict):
        sys_d = d["sys"]
        scroll = self._sys_scroll

        # Remove old resource bars and cards, rebuild
        for w in self._sys_cards_frame.winfo_children():
            w.destroy()

        # Rebuild bars inline in scroll
        for w in scroll.winfo_children():
            if hasattr(w, "_rg_resource_bar"):
                w.destroy()

        cpu_color  = C_RED if sys_d["cpu"] > 80 else C_AMBER if sys_d["cpu"] > 60 else C_GREEN
        mem_color  = C_RED if sys_d["mem_pct"] > 85 else C_AMBER if sys_d["mem_pct"] > 70 else C_GREEN
        disk_color = C_RED if sys_d["disk_pct"] > 85 else C_AMBER if sys_d["disk_pct"] > 70 else C_GREEN

        # Build system cards
        metric_card(self._sys_cards_frame, "CPU Usage",
                    f"{sys_d['cpu']}%", cpu_color)
        bar_widget(self._sys_cards_frame, "CPU", int(sys_d["cpu"]), cpu_color)

        metric_card(self._sys_cards_frame, "Memory Used",
                    f"{sys_d['mem_pct']}%  ({sys_d['mem_total'] - sys_d['mem_avail']}MB / {sys_d['mem_total']}MB)",
                    mem_color)
        bar_widget(self._sys_cards_frame, "RAM", int(sys_d["mem_pct"]), mem_color)

        metric_card(self._sys_cards_frame, "Disk Usage",
                    f"{sys_d['disk_pct']}%  ({sys_d['disk_used']} / {sys_d['disk_total']})",
                    disk_color)
        bar_widget(self._sys_cards_frame, "Disk", sys_d["disk_pct"], disk_color)

        metric_card(self._sys_cards_frame, "Load Average",
                    f"{' / '.join(sys_d['load'])}", C_BLUE)
        metric_card(self._sys_cards_frame, "Uptime", sys_d["uptime"], C_PURPLE)

        if sys_d["temp"] is not None:
            temp_color = C_RED if sys_d["temp"] > 75 else C_AMBER if sys_d["temp"] > 60 else C_GREEN
            metric_card(self._sys_cards_frame, "CPU Temp",
                        f"{sys_d['temp']}°C", temp_color)

        # Services
        for w in self._svc_frame.winfo_children():
            w.destroy()

        services = [
            ("ssh",         "SSH Server"),
            ("fail2ban",    "fail2ban"),
            ("ufw",         "UFW Firewall"),
            ("caddy",       "Caddy Web"),
            ("tailscaled",  "Tailscale"),
            ("postgresql",  "PostgreSQL"),
        ]
        for svc_name, svc_label in services:
            raw = run(["systemctl", "is-active", svc_name])
            active = raw.strip() == "active"
            row_f = ctk.CTkFrame(self._svc_frame, fg_color=C_CARD, corner_radius=6)
            row_f.pack(fill="x", pady=2, padx=2)
            inner = ctk.CTkFrame(row_f, fg_color="transparent")
            inner.pack(fill="x", padx=12, pady=8)
            dot_color = C_GREEN if active else C_RED
            ctk.CTkLabel(inner, text="●", text_color=dot_color,
                         font=ctk.CTkFont(size=10), width=14).pack(side="left")
            ctk.CTkLabel(inner, text=f"  {svc_label}",
                         font=ctk.CTkFont(size=11), text_color=C_WHITE,
                         anchor="w").pack(side="left")
            ctk.CTkLabel(inner, text="active" if active else "inactive",
                         font=ctk.CTkFont(size=10),
                         text_color=C_GREEN if active else C_RED,
                         anchor="e").pack(side="right")

    # ── Log display ───────────────────────────────────────────────────────────

    def _refresh_log_display(self):
        if not hasattr(self, "_log_box"):
            return
        tail = self._data.get("tail", [])
        filt = self._log_filter.get().lower() if hasattr(self, "_log_filter") else ""

        lines = [l for l in tail if filt in l.lower()] if filt else tail

        self._log_box.configure(state="normal")
        self._log_box.delete("1.0", "end")

        for line in lines:
            # Color-code by content
            if "MALWARE" in line or "INFECTED" in line:
                tag = "malware"
            elif "ALERT" in line:
                tag = "alert"
            elif "WARNING" in line or "WARN" in line:
                tag = "warn"
            elif "banned" in line.lower() or "Killed" in line:
                tag = "banned"
            elif "OK" in line or "clean" in line.lower():
                tag = "ok"
            else:
                tag = "normal"

            self._log_box.insert("end", line + "\n", tag)

        # Configure tags
        self._log_box.tag_config("malware", foreground=C_RED)
        self._log_box.tag_config("alert",   foreground=C_ORANGE)
        self._log_box.tag_config("warn",    foreground=C_AMBER)
        self._log_box.tag_config("banned",  foreground=C_AMBER)
        self._log_box.tag_config("ok",      foreground=C_GREEN)
        self._log_box.tag_config("normal",  foreground="#a0aec0")

        self._log_box.see("end")
        self._log_box.configure(state="disabled")

    # ── Settings save ─────────────────────────────────────────────────────────

    def _save_settings(self):
        self.cfg["refresh_interval"]    = int(self._s_refresh.get())
        self.cfg["ssh_lookback_hours"]  = int(self._s_lookback.get())
        self.cfg["log_lines"]           = int(self._s_loglines.get())
        self.cfg["warn_threshold"]      = int(self._s_warn.get())
        self.cfg["alert_threshold"]     = int(self._s_alert.get())
        self.cfg["opacity"]             = round(self._s_opacity.get(), 2)
        self.cfg["position"]            = self._pos_var.get()
        self.cfg["topmost"]             = self._topmost_var.get()
        self.cfg["show_system_tab"]     = self._show_sys_var.get()
        self.cfg["show_log_tab"]        = self._show_log_var.get()

        save_config(self.cfg)
        self._status_label.configure(text="Settings saved — restart to apply tabs",
                                     text_color=C_GREEN)
        self._countdown = int(self.cfg["refresh_interval"])
        self.attributes("-alpha", self.cfg["opacity"])
        self.attributes("-topmost", self.cfg["topmost"])
        log.info("Settings saved: %s", self.cfg)

    # ── Utilities ─────────────────────────────────────────────────────────────

    def _restart_self(self):
        self.destroy()
        os.execv(sys.executable, [sys.executable] + sys.argv)


# ── Entry point ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    log.info("raspi-guard widget starting")
    app = RaspiGuardWidget()
    app.mainloop()
    log.info("Widget exited")
