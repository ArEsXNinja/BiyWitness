#!/usr/bin/env python3
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
#  BitWitness GUI — Native Python Desktop Application
#  Author : Rohit
#  Version: 4.0.0
#  Framework: CustomTkinter
# ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

import os
import sys
import math
import time
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
import customtkinter as ctk

# ── Ensure modules/ is on the path ──
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
MODULES_DIR = os.path.join(SCRIPT_DIR, "modules")
if MODULES_DIR not in sys.path:
    sys.path.insert(0, MODULES_DIR)

# ── Import analysis modules ──
from integrity import get_all_hashes, get_fuzzy_hash, SSDEEP_AVAILABLE
from hex_engine import (check_header, identify_file_type, hex_dump,
                        get_file_entropy, get_entropy_verdict, SIGNATURES)
from imaging import create_image
from metadata_extractor import get_file_metadata, get_exif_data, get_pe_metadata
from pe_analyzer import analyze_pe, is_pe_file, PEFILE_AVAILABLE
from strings_extractor import get_strings_summary
from yara_scanner import scan_file as yara_scan_file, get_rule_count, YARA_AVAILABLE
from vt_lookup import lookup_hash
from report_generator import (generate_html_report, generate_json_report,
                               generate_pdf_report, calculate_risk_score,
                               get_risk_verdict)
from ads_scanner import scan_ads, ADS_AVAILABLE
from process_analyzer import enumerate_processes, PROCESS_ANALYZER_AVAILABLE
from network_inspector import (get_tcp_connections, get_udp_endpoints,
                                NETWORK_INSPECTOR_AVAILABLE)
from sig_verifier import verify_signature, SIG_VERIFIER_AVAILABLE
from eventlog_reader import (read_forensic_events, get_log_summary,
                              EVENTLOG_AVAILABLE)
from emulator import emulate_binary, SPEAKEASY_AVAILABLE


# ══════════════════════════════════════════════════════════════
#  THEME CONFIGURATION
# ══════════════════════════════════════════════════════════════
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")

# Colors
BG_DEEP      = "#06080D"
BG_SURFACE   = "#0B0E14"
BG_ELEVATED  = "#11151F"
BG_CARD      = "#161B26"
BG_HOVER     = "#20283A"
ACCENT_RED   = "#F03A47"
ACCENT_GREEN = "#10B981"
ACCENT_ORANGE= "#F59E0B"
ACCENT_CYAN  = "#06B6D4"
ACCENT_GOLD  = "#EAB308"
ACCENT_VIOLET= "#8B5CF6"
TEXT_PRIMARY  = "#F8FAFC"
TEXT_SECOND   = "#94A3B8"
TEXT_MUTED    = "#475569"

FONT_UI      = ("Bahnschrift", 13)
FONT_UI_BOLD = ("Bahnschrift", 13, "bold")
FONT_UI_SM   = ("Bahnschrift", 11)
FONT_MONO    = ("Cascadia Code", 12)
FONT_MONO_SM = ("Consolas", 11)
FONT_TITLE   = ("Bahnschrift SemiBold", 19)
FONT_HEADING = ("Bahnschrift", 15, "bold")


# ══════════════════════════════════════════════════════════════
#  TOOLTIP CLASS
# ══════════════════════════════════════════════════════════════
class ToolTip:
    def __init__(self, widget, text):
        self.widget = widget
        self.text = text
        self.tooltip_window = None
        self.id = None
        self.widget.bind("<Enter>", self.enter)
        self.widget.bind("<Leave>", self.leave)

    def enter(self, event=None):
        self.schedule()
        
    def leave(self, event=None):
        self.unschedule()
        self.hide_tooltip()

    def schedule(self):
        self.unschedule()
        self.id = self.widget.after(500, self.show_tooltip)

    def unschedule(self):
        id_ = self.id
        self.id = None
        if id_:
            self.widget.after_cancel(id_)

    def show_tooltip(self, event=None):
        if self.tooltip_window or not self.text:
            return
        x, y, cx, cy = self.widget.bbox("insert") if self.widget.bbox("insert") else (0,0,0,0)
        x += self.widget.winfo_rootx() + self.widget.winfo_width() + 5
        y += self.widget.winfo_rooty() + (self.widget.winfo_height() // 2) - 10
        
        self.tooltip_window = tw = tk.Toplevel(self.widget)
        tw.wm_overrideredirect(True)
        tw.wm_geometry(f"+{x}+{y}")
        
        label = tk.Label(tw, text=self.text, justify='left',
                       background="#1a1a2e", relief='solid', borderwidth=1,
                       font=("Segoe UI", 10), foreground="#e4e4f0", padx=8, pady=4)
        label.pack(ipadx=1)
        
    def hide_tooltip(self):
        tw = self.tooltip_window
        self.tooltip_window = None
        if tw:
            tw.destroy()


# ══════════════════════════════════════════════════════════════
#  MAIN APPLICATION
# ══════════════════════════════════════════════════════════════
class BitWitnessApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("BitWitness — Digital Forensics & Evidence Analysis")
        self.geometry("1300x800")
        self.minsize(1000, 600)
        self.configure(fg_color=BG_DEEP)

        self.file_path = None
        self._analysis_data = {}
        self._current_panel = None

        self._build_layout()
        self._show_panel("dashboard")

    # ── Layout ─────────────────────────────────────────────────
    def _build_layout(self):
        # Sidebar
        self.sidebar = ctk.CTkFrame(self, width=240, fg_color=BG_ELEVATED,
                                     corner_radius=4)
        self.sidebar.pack(side="left", fill="y")
        self.sidebar.pack_propagate(False)
        self._build_sidebar()

        # Right side
        right = ctk.CTkFrame(self, fg_color=BG_DEEP, corner_radius=4)
        right.pack(side="right", fill="both", expand=True)

        # Top bar
        self._build_topbar(right)

        # Content area
        self.content_frame = ctk.CTkFrame(right, fg_color=BG_DEEP, corner_radius=4)
        self.content_frame.pack(fill="both", expand=True, padx=16, pady=(8, 16))

    # ── Sidebar ────────────────────────────────────────────────
    def _build_sidebar(self):
        # Brand
        brand = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        brand.pack(fill="x", padx=16, pady=(16, 8))

        ctk.CTkLabel(brand, text="🛡️  BitWitness",
                     font=("Segoe UI", 17, "bold"),
                     text_color=TEXT_PRIMARY).pack(anchor="w")
        ctk.CTkLabel(brand, text="Forensics Framework v4.0",
                     font=FONT_UI_SM, text_color=TEXT_MUTED).pack(anchor="w")

        # Separator
        ctk.CTkFrame(self.sidebar, height=1, fg_color=BG_HOVER).pack(
            fill="x", padx=12, pady=8)

        # Scrollable Nav Frame
        nav_frame = ctk.CTkScrollableFrame(self.sidebar, fg_color="transparent")
        nav_frame.pack(fill="both", expand=True)

        self._nav_buttons = {}
        nav_items = [
            ("dashboard",   "🏠  Dashboard",         None, "Overview of the target file, risk assessment, and quick statistics."),
            (None,          "── FILE ANALYSIS ──",    "section", None),
            ("integrity",   "🔒  Integrity Check",    None, "Performs multi-algorithm hashing (MD5, SHA, etc.) to verify file integrity."),
            ("header",      "🔎  Header Analysis",    None, "Inspects file headers to determine the true file type and calculates entropy."),
            ("hex",         "📟  Hex Viewer",          None, "Displays the raw binary content of the file in a hexadecimal layout."),
            ("imaging",     "💾  Forensic Imaging",    None, "Creates a bit-for-bit forensic copy of the target file to preserve evidence."),
            ("metadata",    "📋  Metadata / EXIF",     None, "Extracts file system properties and hidden EXIF data (e.g., GPS coordinates)."),
            (None,          "── MALWARE ANALYSIS ──",  "section", None),
            ("pe",          "⚙️  PE Analysis",         None, "Parses Portable Executable structures to find suspicious imports and indicators."),
            ("strings",     "📝  Strings",             None, "Extracts printable ASCII and Unicode strings to uncover URLs, IPs, or commands."),
            ("yara",        "🛡️  YARA Scan",           None, "Scans the file against a database of YARA signatures to identify known malware."),
            ("virustotal",  "🦠  VirusTotal",          None, "Queries the file hash against the VirusTotal API for community threat intelligence."),
            ("emulator",    "⚡  Micro-Sandbox",       None, "Safely emulates binary execution in memory, intercepts Windows API calls, unpacks payloads, and detects C2/injection behaviors."),
            (None,          "── WINDOWS FORENSICS ──", "section", None),
            ("ads",         "🔍  ADS Scanner",         None, "Searches for hidden Alternate Data Streams within NTFS volumes."),
            ("processes",   "📊  Processes",           None, "Enumerates running system processes to monitor active behavioral anomalies."),
            ("network",     "🌐  Network",             None, "Inspects active network connections and listening ports for suspicious behavior."),
            ("signatures",  "✍️  Signatures",          None, "Verifies the digital signatures of executables to confirm publisher authenticity."),
            ("eventlogs",   "📜  Event Logs",          None, "Parses Windows Event Logs for forensic artifacts of system and security events."),
            (None,          "── OUTPUT ──",            "section", None),
            ("reports",     "📊  Reports",             None, "Generates comprehensive analysis reports in HTML, JSON, or PDF formats."),
        ]

        for item in nav_items:
            if len(item) == 4:
                key, label, kind, tooltip_text = item
            else:
                key, label, kind = item
                tooltip_text = None

            if kind == "section":
                ctk.CTkLabel(nav_frame, text=label, font=("Segoe UI", 10),
                             text_color=TEXT_MUTED).pack(anchor="w", padx=20, pady=(12, 2))
            else:
                btn = ctk.CTkButton(
                    nav_frame, text=label, font=FONT_UI_SM,
                    fg_color="transparent", hover_color=BG_HOVER,
                    text_color=TEXT_SECOND, anchor="w",
                    height=32, corner_radius=4,
                    command=lambda k=key: self._show_panel(k)
                )
                btn.pack(fill="x", padx=8, pady=1)
                if tooltip_text:
                    ToolTip(btn, tooltip_text)
                self._nav_buttons[key] = btn

        # Footer
        ctk.CTkFrame(self.sidebar, height=1, fg_color=BG_HOVER).pack(
            fill="x", padx=12, pady=4)
        ctk.CTkLabel(self.sidebar, text="● v4.1.0 · By Rohit",
                     font=("Segoe UI", 10), text_color=TEXT_MUTED).pack(
            anchor="w", padx=16, pady=(4, 12))

    # ── Top Bar ────────────────────────────────────────────────
    def _build_topbar(self, parent):
        topbar = ctk.CTkFrame(parent, height=56, fg_color=BG_SURFACE,
                              corner_radius=4)
        topbar.pack(fill="x")
        topbar.pack_propagate(False)

        inner = ctk.CTkFrame(topbar, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=10)

        ctk.CTkLabel(inner, text="📂", font=("Segoe UI", 16)).pack(
            side="left", padx=(0, 6))

        self.file_entry = ctk.CTkEntry(
            inner, placeholder_text="Enter or browse target file path...",
            font=FONT_MONO_SM, width=450, height=34,
            fg_color=BG_CARD, border_color=BG_HOVER,
            text_color=TEXT_PRIMARY
        )
        self.file_entry.pack(side="left", padx=(0, 8))

        ctk.CTkButton(inner, text="Browse", font=FONT_UI_SM,
                      width=80, height=34, fg_color=BG_HOVER,
                      hover_color="#2a2a48", text_color=TEXT_PRIMARY,
                      command=self._browse_file).pack(side="left", padx=(0, 8))

        ctk.CTkButton(inner, text="🔍 Analyze", font=FONT_UI_BOLD,
                      width=110, height=34,
                      fg_color=ACCENT_RED, hover_color="#b30000",
                      text_color="white",
                      command=self._run_full_analysis).pack(side="left")

        # Stats
        stats_frame = ctk.CTkFrame(inner, fg_color="transparent")
        stats_frame.pack(side="right")
        for label, val in [("Modules", "15"), ("YARA", str(get_rule_count()) if YARA_AVAILABLE else "N/A"),
                           ("Sigs", str(len(SIGNATURES)))]:
            ctk.CTkLabel(stats_frame, text=f"{label}: ",
                         font=FONT_UI_SM, text_color=TEXT_MUTED).pack(side="left")
            ctk.CTkLabel(stats_frame, text=val,
                         font=("Segoe UI", 12, "bold"),
                         text_color=TEXT_PRIMARY).pack(side="left", padx=(0, 14))

    # ── Panel Switching ────────────────────────────────────────
    def _show_panel(self, panel_id):
        # Update nav highlight
        for key, btn in self._nav_buttons.items():
            if key == panel_id:
                btn.configure(fg_color=ACCENT_RED, text_color="white",
                              hover_color="#b30000")
            else:
                btn.configure(fg_color="transparent", text_color=TEXT_SECOND,
                              hover_color=BG_HOVER)

        # Clear content
        for w in self.content_frame.winfo_children():
            w.destroy()

        self._current_panel = panel_id

        # Build panel
        builders = {
            "dashboard":   self._panel_dashboard,
            "integrity":   self._panel_integrity,
            "header":      self._panel_header,
            "hex":         self._panel_hex,
            "imaging":     self._panel_imaging,
            "metadata":    self._panel_metadata,
            "pe":          self._panel_pe,
            "strings":     self._panel_strings,
            "yara":        self._panel_yara,
            "virustotal":  self._panel_virustotal,
            "emulator":    self._panel_emulator,
            "ads":         self._panel_ads,
            "processes":   self._panel_processes,
            "network":     self._panel_network,
            "signatures":  self._panel_signatures,
            "eventlogs":   self._panel_eventlogs,
            "reports":     self._panel_reports,
        }
        builder = builders.get(panel_id, self._panel_dashboard)
        builder()

    # ── Helpers ────────────────────────────────────────────────
    def _browse_file(self):
        path = filedialog.askopenfilename(title="Select Target File")
        if path:
            self.file_entry.delete(0, "end")
            self.file_entry.insert(0, path)
            self.file_path = path

    def _get_file(self):
        path = self.file_entry.get().strip().strip('"').strip("'")
        if not path or not os.path.isfile(path):
            messagebox.showwarning("BitWitness",
                                   "Please select a valid file first.")
            return None
        self.file_path = path
        return path

    def _make_scrollable(self, parent=None):
        """Create a scrollable frame in the content area."""
        if parent is None:
            parent = self.content_frame
        scroll = ctk.CTkScrollableFrame(parent, fg_color="transparent",
                                         corner_radius=4)
        scroll.pack(fill="both", expand=True)
        return scroll

    def _add_title(self, parent, icon, title, desc=""):
        frame = ctk.CTkFrame(parent, fg_color="transparent")
        frame.pack(fill="x", pady=(0, 12))
        ctk.CTkLabel(frame, text=f"{icon}  {title}", font=FONT_TITLE,
                     text_color=TEXT_PRIMARY).pack(side="left")
        if desc:
            ctk.CTkLabel(frame, text=f"  — {desc}", font=FONT_UI,
                         text_color=TEXT_MUTED).pack(side="left", padx=(4, 0))

    def _add_card(self, parent, title=None):
        card = ctk.CTkFrame(parent, fg_color=BG_CARD, corner_radius=4,
                            border_width=1, border_color=BG_HOVER)
        card.pack(fill="x", pady=(0, 12))
        if title:
            ctk.CTkLabel(card, text=title, font=FONT_UI_BOLD,
                         text_color=TEXT_SECOND).pack(
                anchor="w", padx=16, pady=(12, 4))
        return card

    def _add_row(self, parent, label, value, val_color=TEXT_PRIMARY):
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", padx=16, pady=3)
        ctk.CTkLabel(row, text=label, font=FONT_UI_SM,
                     text_color=TEXT_MUTED, width=160,
                     anchor="w").pack(side="left")
        ctk.CTkLabel(row, text=str(value), font=FONT_MONO_SM,
                     text_color=val_color, anchor="w",
                     wraplength=700).pack(side="left", fill="x", expand=True)

    def _add_status(self, parent, text, color=ACCENT_GREEN):
        ctk.CTkLabel(parent, text=text, font=FONT_UI_SM,
                     text_color=color).pack(anchor="w", padx=16, pady=4)

    def _run_threaded(self, func, callback, *args):
        """Run func in a thread, call callback(result) on completion."""
        def worker():
            try:
                result = func(*args)
                self.after(0, callback, result)
            except Exception as e:
                self.after(0, callback, {"error": str(e)})
        t = threading.Thread(target=worker, daemon=True)
        t.start()

    def _add_loading(self, parent, msg="Analyzing..."):
        lbl = ctk.CTkLabel(parent, text=f"⏳ {msg}", font=FONT_UI,
                           text_color=ACCENT_CYAN)
        lbl.pack(anchor="w", padx=16, pady=8)
        return lbl

    # ── Risk Gauge (Canvas) ─────────────────────────────────
    def _draw_risk_gauge(self, parent, score):
        """Draw an animated arc-based risk gauge on a Canvas."""
        size = 180
        canvas = tk.Canvas(parent, width=size, height=size,
                           bg=BG_CARD, highlightthickness=0, bd=0)
        canvas.pack(pady=(12, 4))

        cx, cy, r = size // 2, size // 2, 70
        lw = 12

        # Background arc (270 degrees, from 135 to 405)
        canvas.create_arc(cx - r, cy - r, cx + r, cy + r,
                          start=135, extent=270,
                          style="arc", width=lw, outline=BG_HOVER)

        # Score arc
        color = ACCENT_RED if score >= 70 else ACCENT_ORANGE if score >= 40 else ACCENT_GREEN
        extent = (score / 100) * 270
        canvas.create_arc(cx - r, cy - r, cx + r, cy + r,
                          start=135 + 270 - extent, extent=extent,
                          style="arc", width=lw, outline=color)

        # Center text
        canvas.create_text(cx, cy - 8, text=str(score),
                           fill=color, font=("Segoe UI", 28, "bold"))
        canvas.create_text(cx, cy + 18, text="RISK SCORE",
                           fill=TEXT_MUTED, font=("Segoe UI", 8))
        return canvas

    # ── Summary Stat Card ──────────────────────────────────────
    def _add_stat_card(self, parent, icon, label, value, color=TEXT_PRIMARY):
        """Small stat card with icon, label, value."""
        card = ctk.CTkFrame(parent, fg_color=BG_ELEVATED, corner_radius=4,
                            border_width=1, border_color=BG_HOVER,
                            height=80)
        card.pack_propagate(False)
        ctk.CTkLabel(card, text=icon, font=("Segoe UI", 20)).pack(
            anchor="w", padx=14, pady=(10, 0))
        ctk.CTkLabel(card, text=str(value), font=("Segoe UI", 16, "bold"),
                     text_color=color).pack(anchor="w", padx=14)
        ctk.CTkLabel(card, text=label, font=("Segoe UI", 9),
                     text_color=TEXT_MUTED).pack(anchor="w", padx=14)
        return card

    # ══════════════════════════════════════════════════════════════
    #  PANEL: Dashboard
    # ══════════════════════════════════════════════════════════════
    def _panel_dashboard(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "🏠", "Executive Dashboard", "Intelligence Summary & Risk Assessment")

        has_file = self.file_path and os.path.isfile(self.file_path)
        has_data = bool(self._analysis_data)

        # ── TOP LAYER: Risk & Identity Banner ───
        banner = ctk.CTkFrame(scroll, fg_color="transparent")
        banner.pack(fill="x", pady=(0, 16))

        # Risk gauge card
        gauge_card = ctk.CTkFrame(banner, fg_color=BG_CARD, corner_radius=4,
                                   border_width=1, border_color=BG_HOVER, width=220)
        gauge_card.pack(side="left", fill="y", padx=(0, 16))
        gauge_card.pack_propagate(False)

        if has_data:
            score = calculate_risk_score(self._analysis_data)
            verdict, _ = get_risk_verdict(score)
            color = ACCENT_RED if score >= 70 else ACCENT_ORANGE if score >= 40 else ACCENT_GREEN
            self._draw_risk_gauge(gauge_card, score)
            
            # Actionable badge below verdict
            action_text = "ISOLATE HOST" if score >= 70 else "MONITOR" if score >= 40 else "CLEAN"
            verdict_frame = ctk.CTkFrame(gauge_card, fg_color="transparent")
            verdict_frame.pack(fill="x", pady=(0, 8))
            ctk.CTkLabel(verdict_frame, text=verdict, font=FONT_UI_BOLD, text_color=color).pack()
            badge = ctk.CTkFrame(verdict_frame, fg_color="#331111" if score >= 70 else ("#332200" if score>=40 else "#002211"), 
                                 corner_radius=4)
            badge.pack(pady=4)
            ctk.CTkLabel(badge, text=action_text, font=("Segoe UI", 10, "bold"), text_color=color).pack(padx=8, pady=2)
        else:
            self._draw_risk_gauge(gauge_card, 0)
            ctk.CTkLabel(gauge_card, text="NO DATA", font=FONT_UI_SM, text_color=TEXT_MUTED).pack(pady=(0, 8))

        # Target Identity Card
        identity = ctk.CTkFrame(banner, fg_color=BG_CARD, corner_radius=4,
                                 border_width=1, border_color=BG_HOVER)
        identity.pack(side="left", fill="both", expand=True)
        
        id_header = ctk.CTkFrame(identity, fg_color="transparent")
        id_header.pack(fill="x", padx=16, pady=(12, 4))
        ctk.CTkLabel(id_header, text="🎯 TARGET PROFILE", font=FONT_UI_BOLD, text_color=TEXT_SECOND).pack(side="left")
        
        if has_file:
            size = os.path.getsize(self.file_path)
            size_mb = size / (1024 * 1024)
            ext = os.path.splitext(self.file_path)[1] or "UNKNOWN"
            
            # Badge for extension
            ext_badge = ctk.CTkFrame(id_header, fg_color=ACCENT_VIOLET, corner_radius=4)
            ext_badge.pack(side="right")
            ctk.CTkLabel(ext_badge, text=ext.upper(), font=("Segoe UI", 10, "bold"), text_color="white").pack(padx=8, pady=2)
            
            self._add_row(identity, "Filename", os.path.basename(self.file_path))
            self._add_row(identity, "Absolute Path", self.file_path, TEXT_MUTED)
            self._add_row(identity, "Size", f"{size:,} bytes ({size_mb:.2f} MB)")
            
            if self._analysis_data.get("hashes"):
                h = self._analysis_data["hashes"]
                self._add_row(identity, "SHA-256", h.get("sha256", "N/A"), ACCENT_GREEN)
                self._add_row(identity, "MD5", h.get("md5", "N/A"), TEXT_MUTED)
            else:
                self._add_status(identity, "Run integrity check for hashes.", TEXT_MUTED)
                
            ptype = self._analysis_data.get("pe_analysis", {}).get("basic", {}).get("pe_type")
            if ptype:
                self._add_row(identity, "Architecture", ptype, ACCENT_CYAN)
        else:
            self._add_status(identity, "No local file selected for analysis.", TEXT_MUTED)

        # ── SECOND LAYER: Intelligence Grid ───
        if has_data:
            grid = ctk.CTkFrame(scroll, fg_color="transparent")
            grid.pack(fill="x", pady=(0, 16))
            grid.columnconfigure((0, 1, 2), weight=1)
            
            # Column 1: Threat Intelligence
            col1 = ctk.CTkFrame(grid, fg_color=BG_CARD, corner_radius=4, border_width=1, border_color=BG_HOVER)
            col1.grid(row=0, column=0, padx=(0, 8), sticky="nsew")
            ctk.CTkLabel(col1, text="🌐 Threat Intelligence", font=FONT_UI_BOLD, text_color=TEXT_SECOND).pack(anchor="w", padx=16, pady=(12, 8))
            vt = self._analysis_data.get("vt", {})
            n_yara = self._analysis_data.get("yara", {}).get("total_matches", 0)
            yara_color = ACCENT_RED if n_yara > 0 else ACCENT_GREEN
            
            if vt.get("status") == "found":
                vt_score = vt.get("detection_ratio", "0/0")
                vt_verdict = vt.get("verdict", "UNKNOWN")
                vt_color = ACCENT_RED if vt_verdict == "MALICIOUS" else ACCENT_ORANGE if vt_verdict == "SUSPICIOUS" else ACCENT_GREEN
                self._add_row(col1, "VirusTotal", f"{vt_score} [{vt_verdict}]", vt_color)
            else:
                self._add_row(col1, "VirusTotal", "Not Scanned / Not Found", TEXT_MUTED)
                
            self._add_row(col1, "YARA Hits", str(n_yara), yara_color)
            if n_yara > 0:
                matches = self._analysis_data.get("yara", {}).get("matches", [])
                if matches:
                    self._add_row(col1, "Family", matches[0], ACCENT_RED)
            
            # Column 2: Execution & Behavior
            col2 = ctk.CTkFrame(grid, fg_color=BG_CARD, corner_radius=4, border_width=1, border_color=BG_HOVER)
            col2.grid(row=0, column=1, padx=8, sticky="nsew")
            ctk.CTkLabel(col2, text="⚙️ Static Behavior", font=FONT_UI_BOLD, text_color=TEXT_SECOND).pack(anchor="w", padx=16, pady=(12, 8))
            
            entropy_val = self._analysis_data.get("entropy", "N/A")
            is_packed = isinstance(entropy_val, float) and entropy_val > 7.0
            ent_color = ACCENT_RED if is_packed else (ACCENT_ORANGE if (isinstance(entropy_val, float) and entropy_val > 6.0) else ACCENT_GREEN)
            ent_str = f"{entropy_val:.2f}" if isinstance(entropy_val, float) else str(entropy_val)
            self._add_row(col2, "Entropy", f"{ent_str} {'(Packed)' if is_packed else ''}", ent_color)
            
            n_sus_apis = len(self._analysis_data.get("pe_analysis", {}).get("suspicious_apis", []))
            self._add_row(col2, "Sus. APIs", str(n_sus_apis), ACCENT_ORANGE if n_sus_apis > 0 else ACCENT_GREEN)
            
            n_strings = self._analysis_data.get("strings", {}).get("suspicious_count", 0)
            self._add_row(col2, "Sus. Strings", str(n_strings), ACCENT_ORANGE if n_strings > 0 else ACCENT_GREEN)

            # Column 3: Telemetry / Environment
            col3 = ctk.CTkFrame(grid, fg_color=BG_CARD, corner_radius=4, border_width=1, border_color=BG_HOVER)
            col3.grid(row=0, column=2, padx=(8, 0), sticky="nsew")
            ctk.CTkLabel(col3, text="⏱️ Telemetry", font=FONT_UI_BOLD, text_color=TEXT_SECOND).pack(anchor="w", padx=16, pady=(12, 8))
            
            if has_file and not self._analysis_data.get("metadata"):
                # Quick load meta if not fully scanned
                try:
                   ctime = time.ctime(os.path.getctime(self.file_path))
                   mtime = time.ctime(os.path.getmtime(self.file_path))
                   self._add_row(col3, "Created", ctime, TEXT_MUTED)
                   self._add_row(col3, "Modified", mtime, TEXT_MUTED)
                except Exception:
                   self._add_row(col3, "Timestamps", "N/A", TEXT_MUTED)
            elif self._analysis_data.get("metadata"):
                meta = self._analysis_data["metadata"]
                self._add_row(col3, "Created", meta.get("created", "N/A")[:19], TEXT_MUTED)
                self._add_row(col3, "Modified", meta.get("modified", "N/A")[:19], TEXT_MUTED)
                
            pe_time = self._analysis_data.get("pe_analysis", {}).get("basic", {}).get("compile_time")
            if pe_time:
                self._add_row(col3, "Compiled", pe_time, ACCENT_CYAN)

        # ── THIRD LAYER: Actionable Threat Summary ───
        if has_data:
            summary_card = ctk.CTkFrame(scroll, fg_color=BG_CARD, corner_radius=4, border_width=1, border_color=BG_HOVER)
            summary_card.pack(fill="x", pady=(0, 16))
            
            hdr = ctk.CTkFrame(summary_card, fg_color="transparent")
            hdr.pack(fill="x", padx=16, pady=(12, 8))
            ctk.CTkLabel(hdr, text="🚨 Actionable Threat Highlights", font=FONT_UI_BOLD, text_color=TEXT_SECOND).pack(side="left")
            
            # Combine indicators from multiple modules
            indicators = []
            if self._analysis_data.get("pe_analysis"):
                indicators.extend(self._analysis_data["pe_analysis"].get("indicators", []))
            
            # Adding extra calculated threat logic for the summary
            n_yara = self._analysis_data.get("yara", {}).get("total_matches", 0)
            if n_yara > 0:
                indicators.append({"severity": "HIGH", "type": "YARA Hit", "detail": f"{n_yara} malicious signatures triggered."})
                
            vt = self._analysis_data.get("vt", {})
            if vt.get("verdict") == "MALICIOUS":
                indicators.append({"severity": "HIGH", "type": "VT Detection", "detail": f"Detected by {vt.get('detection_ratio')} engines."})
                
            entropy_val = self._analysis_data.get("entropy", 0)
            is_packed = isinstance(entropy_val, float) and entropy_val > 7.0
            if is_packed:
                indicators.append({"severity": "MEDIUM", "type": "Packed Logic", "detail": "High entropy indicates obfuscation or packing."})
                
            n_sus_apis = len(self._analysis_data.get("pe_analysis", {}).get("suspicious_apis", []))
            if n_sus_apis > 0:
                indicators.append({"severity": "MEDIUM", "type": "Suspicious Imports", "detail": f"Imports {n_sus_apis} potentially stealthy/malicious APIs."})

            emu = self._analysis_data.get("emulation")
            if emu:
                for t in emu.get("mitre_techniques", []):
                    indicators.append({"severity": "HIGH", "type": f"MITRE {t['id']}", "detail": f"{t['name']} observed in CPU micro-sandbox."})
                if emu.get("unpacked_payloads"):
                    indicators.append({"severity": "HIGH", "type": "Unpacked Payload", "detail": f"{len(emu['unpacked_payloads'])} decrypted in-memory payload(s) extracted from RAM."})

            if not indicators:
                self._add_status(summary_card, "✅ No significant threat indicators found. File appears benign.", ACCENT_GREEN)
            else:
                # Sort indicators implicitly HIGH first, then MEDIUM
                highs = [i for i in indicators if i.get("severity", "LOW").upper() == "HIGH"]
                meds = [i for i in indicators if i.get("severity", "LOW").upper() == "MEDIUM"]
                lows = [i for i in indicators if i.get("severity", "LOW").upper() == "LOW"]
                
                for section, color in [(highs, ACCENT_RED), (meds, ACCENT_ORANGE), (lows, ACCENT_CYAN)]:
                    for ind in section:
                        row = ctk.CTkFrame(summary_card, fg_color=BG_ELEVATED, corner_radius=4)
                        row.pack(fill="x", padx=16, pady=4)
                        
                        icon_color = "#4d0000" if color == ACCENT_RED else ("#4d2600" if color == ACCENT_ORANGE else "#003333")
                        icon_frame = ctk.CTkFrame(row, fg_color=icon_color, corner_radius=4, width=80, height=24)
                        icon_frame.pack(side="left", padx=8, pady=6)
                        icon_frame.pack_propagate(False)
                        ctk.CTkLabel(icon_frame, text=f"[{ind.get('severity', 'UNK')}]", font=("Segoe UI", 10, "bold"), text_color=color).pack(expand=True)
                        
                        ctk.CTkLabel(row, text=ind.get("type", "Alert") + ":", font=FONT_UI_BOLD, text_color=TEXT_PRIMARY).pack(side="left", padx=(4, 8))
                        ctk.CTkLabel(row, text=ind.get("detail", ""), font=FONT_UI_SM, text_color=TEXT_MUTED, wraplength=800).pack(side="left", fill="x", expand=True)
                        
            ctk.CTkFrame(summary_card, height=12, fg_color="transparent").pack()

        # ── System / Module Status (Moved to bottom) ───
        mod_frame = ctk.CTkFrame(scroll, fg_color="transparent")
        mod_frame.pack(fill="x", pady=8)
        modules = [
            ("pefile", PEFILE_AVAILABLE), ("yara-python", YARA_AVAILABLE),
            ("ppdeep", SSDEEP_AVAILABLE), ("Speakeasy Emulator", SPEAKEASY_AVAILABLE),
            ("WinAPI: ADS", ADS_AVAILABLE),
            ("WinAPI: Process", PROCESS_ANALYZER_AVAILABLE),
            ("WinAPI: Network", NETWORK_INSPECTOR_AVAILABLE)
        ]
        status_text = " • ".join([f"{'✅' if a else '❌'} {n}" for n, a in modules])
        ctk.CTkLabel(mod_frame, text=status_text, font=("Segoe UI", 10), text_color=TEXT_MUTED).pack(anchor="w", padx=16)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Integrity Check
    # ══════════════════════════════════════════════════════════
    def _panel_integrity(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "🔒", "Integrity Check", "Multi-Algorithm Hashing")

        fp = self._get_file()
        if not fp:
            return

        card = self._add_card(scroll, "Computing hashes...")
        loading = self._add_loading(card)

        def on_done(hashes):
            loading.destroy()
            if "error" in hashes:
                self._add_status(card, f"Error: {hashes['error']}", ACCENT_RED)
                return
            self._analysis_data["hashes"] = hashes
            for algo in ["md5", "sha1", "sha256", "sha512"]:
                color = ACCENT_GREEN if algo == "sha256" else TEXT_PRIMARY
                self._add_row(card, algo.upper(), hashes[algo], color)

            fuzzy = get_fuzzy_hash(fp)
            if fuzzy:
                self._add_row(card, "SSDEEP", fuzzy, ACCENT_CYAN)
            elif not SSDEEP_AVAILABLE:
                self._add_row(card, "SSDEEP", "Not installed", TEXT_MUTED)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        self._run_threaded(get_all_hashes, on_done, fp)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Header Analysis
    # ══════════════════════════════════════════════════════════
    def _panel_header(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "🔎", "Header Analysis", "File Signature & Entropy")

        fp = self._get_file()
        if not fp:
            return

        card = self._add_card(scroll, "File Type Detection")
        result = check_header(fp)
        types = identify_file_type(fp)
        for t in types:
            color = ACCENT_GREEN if t["confidence"] == "HIGH" else ACCENT_ORANGE
            self._add_row(card, "Detected", f"{t['type']}  [{t['confidence']}]", color)
        self._add_row(card, "Verdict", result)

        # Raw header
        try:
            with open(fp, "rb") as f:
                raw = f.read(16)
            hex_str = " ".join(f"{b:02X}" for b in raw)
            self._add_row(card, "Raw Header", hex_str, ACCENT_CYAN)
        except Exception:
            pass

        # Entropy
        entropy = get_file_entropy(fp)
        if isinstance(entropy, float):
            verdict = get_entropy_verdict(entropy)
            color = ACCENT_RED if entropy > 7.0 else ACCENT_ORANGE if entropy > 6.0 else ACCENT_GREEN
            self._add_row(card, "Entropy", f"{entropy:.4f} — {verdict}", color)

        self._add_row(card, "Known Signatures", f"{len(SIGNATURES)} in database")
        ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

    # ══════════════════════════════════════════════════════════
    #  PANEL: Hex Viewer
    # ══════════════════════════════════════════════════════════
    def _panel_hex(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "📟", "Hex Viewer", "Binary Data Inspector")

        fp = self._get_file()
        if not fp:
            return

        card = self._add_card(scroll, "Hex Dump (first 256 bytes)")
        dump = hex_dump(fp, 0, 256)

        # Header row
        hdr = ctk.CTkFrame(card, fg_color=BG_ELEVATED)
        hdr.pack(fill="x", padx=12, pady=(8, 0))
        ctk.CTkLabel(hdr, text="OFFSET", font=("Consolas", 10, "bold"),
                     text_color=TEXT_MUTED, width=80).pack(side="left", padx=4)
        ctk.CTkLabel(hdr, text="HEX DUMP", font=("Consolas", 10, "bold"),
                     text_color=TEXT_MUTED, width=400).pack(side="left", padx=4)
        ctk.CTkLabel(hdr, text="ASCII", font=("Consolas", 10, "bold"),
                     text_color=TEXT_MUTED).pack(side="left", padx=4)

        for dl in dump:
            row = ctk.CTkFrame(card, fg_color="transparent")
            row.pack(fill="x", padx=12, pady=1)
            ctk.CTkLabel(row, text=dl["offset"], font=FONT_MONO_SM,
                         text_color=ACCENT_CYAN, width=80).pack(side="left", padx=4)
            ctk.CTkLabel(row, text=dl["hex"], font=FONT_MONO_SM,
                         text_color=TEXT_PRIMARY, width=400,
                         anchor="w").pack(side="left", padx=4)
            ctk.CTkLabel(row, text=dl["ascii"], font=FONT_MONO_SM,
                         text_color=ACCENT_GREEN).pack(side="left", padx=4)
        ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

    # ══════════════════════════════════════════════════════════
    #  PANEL: Forensic Imaging
    # ══════════════════════════════════════════════════════════
    def _panel_imaging(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "💾", "Forensic Imaging", "Bit-for-Bit Copy")

        card = self._add_card(scroll, "Create Forensic Image")
        self._add_status(card, "Select source file above, then choose destination.",
                        TEXT_MUTED)

        dest_entry = ctk.CTkEntry(card, placeholder_text="Destination path...",
                                   font=FONT_MONO_SM, width=450,
                                   fg_color=BG_ELEVATED, border_color=BG_HOVER)
        dest_entry.pack(padx=16, pady=8)

        def do_imaging():
            fp = self._get_file()
            if not fp:
                return
            dest = dest_entry.get().strip()
            if not dest:
                dest = filedialog.asksaveasfilename(
                    title="Save Forensic Copy",
                    defaultextension=os.path.splitext(fp)[1])
            if not dest:
                return
            ok = create_image(fp, dest)
            if ok:
                self._add_status(card, f"✅ Image saved → {dest}", ACCENT_GREEN)
            else:
                self._add_status(card, "❌ Imaging failed", ACCENT_RED)

        ctk.CTkButton(card, text="Create Image", font=FONT_UI_BOLD,
                      fg_color=ACCENT_RED, hover_color="#b30000",
                      command=do_imaging).pack(padx=16, pady=(0, 12))

    # ══════════════════════════════════════════════════════════
    #  PANEL: Metadata
    # ══════════════════════════════════════════════════════════
    def _panel_metadata(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "📋", "Metadata Extraction", "File Properties & EXIF")

        fp = self._get_file()
        if not fp:
            return

        # File metadata
        meta = get_file_metadata(fp)
        card = self._add_card(scroll, "📁 File System Properties")
        if "error" not in meta:
            for key in ["file_name", "full_path", "size_human", "created",
                        "modified", "accessed", "permissions"]:
                self._add_row(card, key.replace("_", " ").title(),
                              meta.get(key, "N/A"))
        ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        # EXIF
        exif = get_exif_data(fp)
        if exif.get("available"):
            card2 = self._add_card(scroll,
                                    f"📸 EXIF Data ({exif.get('tag_count', 0)} tags)")
            for k, v in exif.get("summary", {}).items():
                self._add_row(card2, k, str(v)[:80])
            gps = exif.get("gps", {})
            if gps:
                self._add_status(card2, "⚠️ GPS LOCATION DATA FOUND", ACCENT_RED)
                for k, v in gps.items():
                    self._add_row(card2, f"GPS.{k}", str(v)[:80], ACCENT_RED)
            ctk.CTkFrame(card2, height=8, fg_color="transparent").pack()

        # PE version info
        pe_meta = get_pe_metadata(fp)
        if pe_meta.get("available"):
            card3 = self._add_card(scroll, "⚙️ PE Version Info")
            for k, v in pe_meta["version_info"].items():
                self._add_row(card3, k, str(v)[:80])
            ctk.CTkFrame(card3, height=8, fg_color="transparent").pack()

    # ══════════════════════════════════════════════════════════
    #  PANEL: PE Analysis
    # ══════════════════════════════════════════════════════════
    def _panel_pe(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "⚙️", "PE Static Analysis", "PEStudio-Style")

        fp = self._get_file()
        if not fp:
            return

        if not PEFILE_AVAILABLE:
            self._add_status(scroll, "pefile not installed: pip install pefile",
                            ACCENT_RED)
            return
        if not is_pe_file(fp):
            self._add_status(scroll, "Not a PE file — skipping.", ACCENT_ORANGE)
            return

        card = self._add_card(scroll, "Parsing PE structure...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            if "error" in result:
                self._add_status(card, f"Error: {result['error']}", ACCENT_RED)
                return
            self._analysis_data["pe_analysis"] = result

            # ── Tabbed view ──
            tabview = ctk.CTkTabview(scroll, fg_color=BG_CARD,
                                     segmented_button_fg_color=BG_ELEVATED,
                                     segmented_button_selected_color=ACCENT_RED,
                                     segmented_button_unselected_color=BG_HOVER,
                                     corner_radius=4, height=500)
            tabview.pack(fill="x", pady=(0, 12))

            # Tab 1: Headers
            tab_hdr = tabview.add("Headers")
            basic = result.get("basic", {})
            for key in ["pe_type", "machine", "compile_time", "entry_point",
                        "image_base", "subsystem", "num_sections"]:
                self._add_row(tab_hdr, key.replace("_", " ").title(),
                              basic.get(key, "N/A"))
            imphash = result.get("imphash")
            if imphash:
                self._add_row(tab_hdr, "Imphash", imphash, ACCENT_VIOLET)

            # Tab 2: Sections with entropy bars
            tab_sec = tabview.add("Sections")
            sections = result.get("sections", [])
            for s in sections:
                sec_row = ctk.CTkFrame(tab_sec, fg_color=BG_ELEVATED,
                                       corner_radius=4)
                sec_row.pack(fill="x", padx=8, pady=3)

                # Name + flags
                flags = []
                if s["high_entropy"]:
                    flags.append("⚠ PACKED")
                if s["suspicious_name"]:
                    flags.append("⚠ SUS")
                name_color = ACCENT_RED if flags else ACCENT_CYAN
                ctk.CTkLabel(sec_row, text=s["name"], font=FONT_MONO,
                             text_color=name_color, width=80).pack(
                    side="left", padx=(10, 6))

                # Sizes
                ctk.CTkLabel(sec_row, text=f"V:{s['virtual_size']:,}  R:{s['raw_size']:,}",
                             font=("Consolas", 10), text_color=TEXT_MUTED,
                             width=200).pack(side="left", padx=4)

                # Entropy progress bar
                ent = s["entropy"]
                ent_color = ACCENT_RED if ent > 7.0 else ACCENT_ORANGE if ent > 6.0 else ACCENT_GREEN
                bar = ctk.CTkProgressBar(sec_row, width=100, height=8,
                                          progress_color=ent_color,
                                          fg_color=BG_HOVER, corner_radius=4)
                bar.pack(side="left", padx=6)
                bar.set(ent / 8.0)
                ctk.CTkLabel(sec_row, text=f"{ent:.2f}",
                             font=("Consolas", 10, "bold"),
                             text_color=ent_color).pack(side="left", padx=4)

                if flags:
                    ctk.CTkLabel(sec_row, text=" ".join(flags),
                                 font=("Segoe UI", 9, "bold"),
                                 text_color=ACCENT_RED).pack(side="left", padx=6)
                ctk.CTkFrame(sec_row, height=4, fg_color="transparent").pack()

            # Tab 3: Imports
            tab_imp = tabview.add("Imports")
            imports = result.get("imports", [])
            if imports:
                for imp in imports:
                    self._add_row(tab_imp, imp.get("dll", "?"),
                                  f"{imp.get('count', '?')} functions", ACCENT_CYAN)
            else:
                self._add_status(tab_imp, "No import data available.", TEXT_MUTED)

            # Tab 4: Suspicious APIs
            tab_sus = tabview.add("Sus. APIs")
            sus = result.get("suspicious_apis", [])
            if sus:
                ctk.CTkLabel(tab_sus, text=f"⚠ {len(sus)} Suspicious API Imports",
                             font=FONT_UI_BOLD, text_color=ACCENT_RED).pack(
                    anchor="w", padx=12, pady=6)
                for a in sus:
                    row = ctk.CTkFrame(tab_sus, fg_color=BG_ELEVATED,
                                       corner_radius=4)
                    row.pack(fill="x", padx=8, pady=2)
                    ctk.CTkLabel(row, text=a["dll"], font=FONT_MONO_SM,
                                 text_color=ACCENT_GOLD, width=160).pack(
                        side="left", padx=(10, 4))
                    ctk.CTkLabel(row, text="→", font=FONT_UI_SM,
                                 text_color=TEXT_MUTED).pack(side="left")
                    ctk.CTkLabel(row, text=a["func"], font=("Consolas", 12, "bold"),
                                 text_color=ACCENT_RED).pack(
                        side="left", padx=6)
            else:
                self._add_status(tab_sus, "✅ No suspicious APIs detected.",
                                ACCENT_GREEN)

            # Tab 5: Threats
            tab_thr = tabview.add("Threats")
            inds = result.get("indicators", [])
            if inds:
                for ind in inds:
                    sev = ind["severity"]
                    color = (ACCENT_RED if sev == "HIGH" else
                             ACCENT_ORANGE if sev == "MEDIUM" else
                             ACCENT_CYAN if sev == "LOW" else ACCENT_GREEN)
                    icon = {"HIGH": "🔴", "MEDIUM": "🟠",
                            "LOW": "🟡", "OK": "🟢"}.get(sev, "⚪")
                    self._add_status(tab_thr,
                                    f"{icon} [{sev}] {ind['type']}: {ind['detail']}",
                                    color)
            else:
                self._add_status(tab_thr, "✅ No threat indicators found.",
                                ACCENT_GREEN)

        self._run_threaded(analyze_pe, on_done, fp)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Strings
    # ══════════════════════════════════════════════════════════
    def _panel_strings(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "📝", "Strings Extraction", "ASCII & Unicode")

        fp = self._get_file()
        if not fp:
            return

        card = self._add_card(scroll, "Extracting strings...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            if "error" in result:
                self._add_status(card, f"Error: {result['error']}", ACCENT_RED)
                return
            self._analysis_data["strings"] = result
            self._add_row(card, "Total", f"{result['total_count']:,}")
            self._add_row(card, "ASCII", f"{result['ascii_count']:,}")
            self._add_row(card, "Unicode", f"{result['unicode_count']:,}")
            self._add_row(card, "Suspicious",
                          f"{result.get('suspicious_count', 0)}",
                          ACCENT_RED if result.get('suspicious_count', 0) > 0 else ACCENT_GREEN)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

            suspicious = result.get("suspicious", {})
            if suspicious:
                card2 = self._add_card(scroll, "⚠️ Suspicious Strings")
                for cat, items in suspicious.items():
                    self._add_status(card2, f"  {cat} ({len(items)} found):",
                                    ACCENT_GOLD)
                    for item in items[:8]:
                        self._add_status(card2, f"    ▸ {item}", TEXT_PRIMARY)
                    if len(items) > 8:
                        self._add_status(card2,
                                        f"    ... and {len(items) - 8} more",
                                        TEXT_MUTED)
                ctk.CTkFrame(card2, height=8, fg_color="transparent").pack()

        self._run_threaded(get_strings_summary, on_done, fp, 80)

    # ══════════════════════════════════════════════════════════
    #  PANEL: YARA Scan
    # ══════════════════════════════════════════════════════════
    def _panel_yara(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "🛡️", "YARA Scan", "Rule-Based Detection")

        if not YARA_AVAILABLE:
            self._add_status(scroll,
                            "yara-python not installed: pip install yara-python",
                            ACCENT_ORANGE)
            return

        fp = self._get_file()
        if not fp:
            return

        card = self._add_card(scroll, f"Scanning with {get_rule_count()} rules...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            if "error" in result:
                self._add_status(card, f"Error: {result['error']}", ACCENT_RED)
                return
            self._analysis_data["yara"] = result
            total = result.get("total_matches", 0)
            if total == 0:
                self._add_status(card, "✅ No YARA rules matched — file appears clean.",
                                ACCENT_GREEN)
            else:
                self._add_status(card, f"⚠️ {total} rule(s) matched!", ACCENT_RED)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

            for m in result.get("matches", []):
                sev = m.get("severity", "low")
                color = (ACCENT_RED if sev == "critical" else
                         ACCENT_ORANGE if sev == "high" else
                         ACCENT_GOLD if sev == "medium" else ACCENT_CYAN)
                icon = {"critical": "🔴", "high": "🟠",
                        "medium": "🟡", "low": "🟢"}.get(sev, "⚪")
                mc = self._add_card(scroll,
                                     f"{icon} {m['rule']}  [{sev.upper()}]")
                self._add_status(mc, m.get("description", "N/A"), TEXT_SECOND)
                self._add_status(mc, f"Category: {m.get('category', 'N/A')}",
                                TEXT_MUTED)
                for ms in m.get("matched_strings", [])[:5]:
                    self._add_status(
                        mc,
                        f"  @ {ms['offset']} {ms['identifier']}: {ms['data']}",
                        TEXT_MUTED)
                ctk.CTkFrame(mc, height=8, fg_color="transparent").pack()

        self._run_threaded(yara_scan_file, on_done, fp)

    # ══════════════════════════════════════════════════════════
    #  PANEL: VirusTotal
    # ══════════════════════════════════════════════════════════
    def _panel_virustotal(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "🦠", "VirusTotal Lookup", "Hash-Based")

        fp = self._get_file()
        if not fp:
            return

        # ── Check if API key already exists ──
        from vt_lookup import _get_api_key
        existing_key = _get_api_key()

        if not existing_key:
            # Show API key input card
            key_card = self._add_card(scroll, "🔑 VirusTotal API Key Required")
            self._add_status(key_card,
                            "No API key found. Get a free key from virustotal.com",
                            ACCENT_ORANGE)
            self._add_status(key_card,
                            "Your key will be saved locally and reused automatically.",
                            TEXT_MUTED)

            key_entry = ctk.CTkEntry(key_card,
                                      placeholder_text="Paste your VirusTotal API key here...",
                                      font=FONT_MONO_SM, width=500,
                                      fg_color=BG_ELEVATED, border_color=BG_HOVER,
                                      show="•")
            key_entry.pack(padx=16, pady=(8, 4))

            # Toggle visibility
            show_var = ctk.BooleanVar(value=False)
            def toggle_show():
                key_entry.configure(show="" if show_var.get() else "•")
            ctk.CTkCheckBox(key_card, text="Show key", variable=show_var,
                           command=toggle_show, font=FONT_UI_SM,
                           text_color=TEXT_MUTED, fg_color=ACCENT_RED,
                           hover_color="#b30000").pack(anchor="w", padx=16, pady=(0, 4))

            status_label = ctk.CTkLabel(key_card, text="", font=FONT_UI_SM,
                                         text_color=ACCENT_RED)
            status_label.pack(anchor="w", padx=16)

            def save_and_lookup():
                api_key = key_entry.get().strip()
                if not api_key:
                    status_label.configure(text="⚠️ Please enter an API key.")
                    return
                if len(api_key) < 20:
                    status_label.configure(text="⚠️ Key looks too short. Check and retry.")
                    return
                # Save key to .vt_api_key in project root
                key_file = os.path.join(SCRIPT_DIR, ".vt_api_key")
                try:
                    with open(key_file, "w") as f:
                        f.write(api_key)
                    status_label.configure(text="✅ Key saved!", text_color=ACCENT_GREEN)
                except Exception as e:
                    status_label.configure(text=f"❌ Could not save: {e}")
                    return
                # Now run the lookup
                key_card.pack_forget()
                self._do_vt_lookup(scroll, fp, api_key)

            ctk.CTkButton(key_card, text="💾  Save & Lookup", font=FONT_UI_BOLD,
                          fg_color=ACCENT_RED, hover_color="#b30000",
                          command=save_and_lookup).pack(padx=16, pady=(4, 12))
            return

        # Key exists — run lookup directly
        self._do_vt_lookup(scroll, fp, existing_key)

    def _do_vt_lookup(self, scroll, fp, api_key):
        """Run the actual VirusTotal lookup with the given API key."""
        card = self._add_card(scroll, "Querying VirusTotal...")
        self._add_status(card,
                        "Only the file HASH is sent — file is NEVER uploaded.",
                        TEXT_MUTED)
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            self._analysis_data["vt"] = result
            status = result.get("status", "")
            if status == "found":
                verdict = result.get("verdict", "UNKNOWN")
                color = (ACCENT_RED if verdict == "MALICIOUS" else
                         ACCENT_ORANGE if verdict == "SUSPICIOUS" else
                         ACCENT_GREEN)
                self._add_row(card, "Verdict", verdict, color)
                self._add_row(card, "Detection",
                              result.get("detection_ratio", "N/A"), color)
                self._add_row(card, "Threat Label",
                              result.get("threat_label", "N/A"), ACCENT_ORANGE)
                self._add_row(card, "File Type",
                              result.get("file_type", "N/A"))
                self._add_row(card, "Reputation",
                              str(result.get("reputation", "N/A")))
                ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

                dets = result.get("detections", [])
                if dets:
                    card2 = self._add_card(scroll,
                                            f"🔍 Engine Detections ({len(dets)})")
                    for d in dets[:20]:
                        self._add_row(card2, d["engine"], d["result"],
                                      ACCENT_RED)
                    ctk.CTkFrame(card2, height=8, fg_color="transparent").pack()
            elif status == "not_found":
                self._add_status(card, "File hash not found in VT database.",
                                ACCENT_CYAN)
            elif status == "no_key":
                self._add_status(card,
                                "No API key. Set VT_API_KEY or create .vt_api_key",
                                ACCENT_ORANGE)
            else:
                self._add_status(card,
                                f"Error: {result.get('error', 'Unknown')}",
                                ACCENT_RED)

        self._run_threaded(lookup_hash, on_done, fp, api_key)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Behavioral Emulation & Micro-Sandbox
    # ══════════════════════════════════════════════════════════
    def _panel_emulator(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "⚡", "Micro-Sandbox & Emulation", "In-Memory CPU Execution & API Interception")

        fp = self._get_file()
        if not fp:
            return

        # Engine notice card
        engine_card = self._add_card(scroll, "🛡️ Sandboxed CPU Emulation Environment")
        engine_name = "Speakeasy (Unicorn x86/x64)" if SPEAKEASY_AVAILABLE else "Static Behavioral Tracer"
        engine_desc = (
            f"Active Engine: {engine_name}\n"
            "• Zero Host Infection Risk — 100% isolated virtual memory and emulated Windows APIs.\n"
            "• Intercepts Process Injection, Persistence (Run keys), C2 Network traffic, and File drops.\n"
            "• Dynamic Unpacking: Automatically detects runtime decryption loops and extracts unpacked payloads from RAM."
        )
        ctk.CTkLabel(engine_card, text=engine_desc, font=FONT_UI_SM,
                     text_color=TEXT_SECOND, justify="left").pack(anchor="w", padx=16, pady=(0, 10))

        # Controls Card
        ctrl_card = self._add_card(scroll, "⚙️ Emulation Execution Controls")
        ctrl_frame = ctk.CTkFrame(ctrl_card, fg_color="transparent")
        ctrl_frame.pack(fill="x", padx=16, pady=(4, 12))

        ctk.CTkLabel(ctrl_frame, text="Timeout (sec):", font=FONT_UI_SM,
                     text_color=TEXT_MUTED).pack(side="left", padx=(0, 6))
        timeout_menu = ctk.CTkOptionMenu(ctrl_frame, values=["10", "15", "30", "60"],
                                         width=80, fg_color=BG_ELEVATED,
                                         button_color=BG_HOVER, button_hover_color=ACCENT_RED)
        timeout_menu.pack(side="left", padx=(0, 16))
        timeout_menu.set("15")

        dump_mem_var = ctk.BooleanVar(value=True)
        dump_check = ctk.CTkCheckBox(ctrl_frame, text="Extract Decrypted Payloads from RAM",
                                     variable=dump_mem_var, font=FONT_UI_SM,
                                     fg_color=ACCENT_RED, hover_color="#b30000")
        dump_check.pack(side="left", padx=(0, 16))

        run_btn = ctk.CTkButton(ctrl_frame, text="⚡ Run Emulation", font=FONT_UI_BOLD,
                                fg_color=ACCENT_RED, hover_color="#b30000", width=140, height=32)
        run_btn.pack(side="right")

        # Container for results
        results_container = ctk.CTkFrame(scroll, fg_color="transparent")
        results_container.pack(fill="both", expand=True)

        def display_results(result):
            for w in results_container.winfo_children():
                w.destroy()

            if result.get("status") == "error":
                self._add_status(results_container, f"Emulation Error: {result.get('message')}", ACCENT_RED)
                return

            self._analysis_data["emulation"] = result

            # Metric Cards Row
            score = result.get("behavioral_score", 0)
            verdict = result.get("verdict", "UNKNOWN")
            verdict_color = ACCENT_RED if result.get("verdict_color") == "RED" else ACCENT_ORANGE if result.get("verdict_color") == "ORANGE" else ACCENT_GREEN

            metrics_frame = ctk.CTkFrame(results_container, fg_color="transparent")
            metrics_frame.pack(fill="x", pady=(0, 12))

            for col_idx in range(4):
                metrics_frame.grid_columnconfigure(col_idx, weight=1)

            # Card 1: Verdict
            c1 = ctk.CTkFrame(metrics_frame, fg_color=BG_CARD, corner_radius=4,
                              border_width=1, border_color=verdict_color)
            c1.grid(row=0, column=0, sticky="ew", padx=(0, 6))
            ctk.CTkLabel(c1, text="BEHAVIORAL VERDICT", font=("Segoe UI", 10), text_color=TEXT_MUTED).pack(anchor="w", padx=12, pady=(10, 2))
            ctk.CTkLabel(c1, text=verdict.split("(")[0].strip(), font=FONT_HEADING, text_color=verdict_color).pack(anchor="w", padx=12, pady=(0, 10))

            # Card 2: Score
            c2 = ctk.CTkFrame(metrics_frame, fg_color=BG_CARD, corner_radius=4, border_width=1, border_color=BG_HOVER)
            c2.grid(row=0, column=1, sticky="ew", padx=6)
            ctk.CTkLabel(c2, text="RISK SCORE", font=("Segoe UI", 10), text_color=TEXT_MUTED).pack(anchor="w", padx=12, pady=(10, 2))
            ctk.CTkLabel(c2, text=f"{score} / 100", font=FONT_HEADING, text_color=verdict_color).pack(anchor="w", padx=12, pady=(0, 10))

            # Card 3: Engine
            c3 = ctk.CTkFrame(metrics_frame, fg_color=BG_CARD, corner_radius=4, border_width=1, border_color=BG_HOVER)
            c3.grid(row=0, column=2, sticky="ew", padx=6)
            ctk.CTkLabel(c3, text="EMULATION ENGINE", font=("Segoe UI", 10), text_color=TEXT_MUTED).pack(anchor="w", padx=12, pady=(10, 2))
            ctk.CTkLabel(c3, text=f"{result.get('arch')} · {result.get('execution_time')}s", font=FONT_HEADING, text_color=ACCENT_CYAN).pack(anchor="w", padx=12, pady=(0, 10))

            # Card 4: MITRE hits
            mitre_techs = result.get("mitre_techniques", [])
            c4 = ctk.CTkFrame(metrics_frame, fg_color=BG_CARD, corner_radius=4, border_width=1, border_color=BG_HOVER)
            c4.grid(row=0, column=3, sticky="ew", padx=(6, 0))
            ctk.CTkLabel(c4, text="MITRE TECHNIQUES", font=("Segoe UI", 10), text_color=TEXT_MUTED).pack(anchor="w", padx=12, pady=(10, 2))
            ctk.CTkLabel(c4, text=f"{len(mitre_techs)} Detected", font=FONT_HEADING, text_color=ACCENT_GOLD if mitre_techs else ACCENT_GREEN).pack(anchor="w", padx=12, pady=(0, 10))

            # Tabview for details
            tabview = ctk.CTkTabview(results_container, fg_color=BG_CARD,
                                     segmented_button_fg_color=BG_ELEVATED,
                                     segmented_button_selected_color=ACCENT_RED,
                                     segmented_button_unselected_color=BG_HOVER,
                                     corner_radius=4, height=450)
            tabview.pack(fill="both", expand=True)

            # Tab 1: Intercepted APIs
            tab_apis = tabview.add("Intercepted APIs")
            api_events = result.get("api_events", [])
            if api_events:
                ctk.CTkLabel(tab_apis, text=f"Intercepted {len(api_events)} Windows API calls during execution",
                             font=FONT_UI_BOLD, text_color=TEXT_PRIMARY).pack(anchor="w", padx=12, pady=(8, 6))
                apis_scroll = ctk.CTkScrollableFrame(tab_apis, fg_color="transparent", height=320)
                apis_scroll.pack(fill="both", expand=True, padx=4, pady=4)
                for ev in api_events:
                    sev = ev.get("severity", "INFO")
                    sev_col = ACCENT_RED if sev in ("CRITICAL", "HIGH") else ACCENT_ORANGE if sev == "MEDIUM" else ACCENT_CYAN
                    row_f = ctk.CTkFrame(apis_scroll, fg_color=BG_ELEVATED, corner_radius=4)
                    row_f.pack(fill="x", pady=2)
                    ctk.CTkLabel(row_f, text=f"[{sev}]", font=("Consolas", 10, "bold"), text_color=sev_col, width=80).pack(side="left", padx=8)
                    ctk.CTkLabel(row_f, text=ev.get("api"), font=FONT_MONO, text_color=TEXT_PRIMARY, width=220, anchor="w").pack(side="left", padx=4)
                    args_text = " ".join(ev.get("args", []))[:70]
                    ctk.CTkLabel(row_f, text=args_text, font=("Consolas", 10), text_color=TEXT_MUTED, anchor="w").pack(side="left", padx=8, fill="x", expand=True)
            else:
                self._add_status(tab_apis, "No API calls recorded during emulation.", TEXT_MUTED)

            # Tab 2: MITRE ATT&CK
            tab_mitre = tabview.add("MITRE ATT&CK")
            if mitre_techs:
                for t in mitre_techs:
                    m_card = ctk.CTkFrame(tab_mitre, fg_color=BG_ELEVATED, corner_radius=4)
                    m_card.pack(fill="x", padx=8, pady=4)
                    ctk.CTkLabel(m_card, text=f"[{t['id']}]  {t['name']}", font=FONT_UI_BOLD, text_color=ACCENT_RED).pack(anchor="w", padx=12, pady=(6, 2))
                    apis_joined = ", ".join(t.get("apis", []))
                    ctk.CTkLabel(m_card, text=f"Triggering APIs: {apis_joined}", font=FONT_MONO_SM, text_color=TEXT_SECOND).pack(anchor="w", padx=12, pady=(0, 6))
            else:
                self._add_status(tab_mitre, "No suspicious MITRE ATT&CK techniques observed.", ACCENT_GREEN)

            # Tab 3: Network & Persistence
            tab_net = tabview.add("Network & IOCs")
            net_evs = result.get("network_events", [])
            reg_evs = result.get("registry_events", [])
            if net_evs or reg_evs:
                if net_evs:
                    ctk.CTkLabel(tab_net, text="🌐 Simulated Network C2 Connections", font=FONT_UI_BOLD, text_color=ACCENT_RED).pack(anchor="w", padx=12, pady=(6, 2))
                    for n in net_evs:
                        self._add_row(tab_net, n.get("type"), f"{n.get('target')} ({n.get('details')})", ACCENT_CYAN)
                if reg_evs:
                    ctk.CTkLabel(tab_net, text="🔑 Registry Operations", font=FONT_UI_BOLD, text_color=ACCENT_GOLD).pack(anchor="w", padx=12, pady=(12, 2))
                    for r in reg_evs[:10]:
                        self._add_row(tab_net, r.get("action"), f"{r.get('path')} \\ {r.get('value')} -> {r.get('data')}")
            else:
                self._add_status(tab_net, "No external network connections or registry persistence attempts observed.", ACCENT_GREEN)

            # Tab 4: Decrypted In-Memory Payloads
            tab_payloads = tabview.add("Decrypted Payloads")
            payloads = result.get("unpacked_payloads", [])
            if payloads:
                ctk.CTkLabel(tab_payloads, text=f"💾 {len(payloads)} In-Memory Buffer(s) Extracted", font=FONT_UI_BOLD, text_color=ACCENT_RED).pack(anchor="w", padx=12, pady=(8, 4))
                for p in payloads:
                    p_card = ctk.CTkFrame(tab_payloads, fg_color=BG_ELEVATED, corner_radius=4)
                    p_card.pack(fill="x", padx=8, pady=4)
                    ctk.CTkLabel(p_card, text=f"Payload: {p.get('name')}  ({p.get('size', 0):,} bytes)  Type: {p.get('type')}", font=FONT_UI_BOLD, text_color=TEXT_PRIMARY).pack(anchor="w", padx=12, pady=(6, 2))
                    if p.get("dumped_path"):
                        ctk.CTkLabel(p_card, text=f"Dumped to: {p.get('dumped_path')}", font=FONT_MONO_SM, text_color=ACCENT_GREEN).pack(anchor="w", padx=12, pady=(0, 6))
            else:
                self._add_status(tab_payloads, "No decrypted or unpacked memory buffers detected.", TEXT_MUTED)

        def on_run():
            run_btn.configure(state="disabled", text="⏳ Emulating...")
            t_sec = int(timeout_menu.get())
            d_mem = dump_mem_var.get()
            loading = self._add_loading(results_container, "Emulating binary in CPU micro-sandbox...")

            def worker():
                return emulate_binary(fp, timeout=t_sec, dump_memory=d_mem)

            def on_done(res):
                loading.destroy()
                run_btn.configure(state="normal", text="⚡ Run Emulation")
                display_results(res)

            self._run_threaded(worker, on_done)

        run_btn.configure(command=on_run)

        # If already analyzed in full analysis
        if "emulation" in self._analysis_data:
            display_results(self._analysis_data["emulation"])

    # ══════════════════════════════════════════════════════════
    #  PANEL: ADS Scanner
    # ══════════════════════════════════════════════════════════
    def _panel_ads(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "🔍", "ADS Scanner", "NTFS Alternate Data Streams")

        if not ADS_AVAILABLE:
            self._add_status(scroll, "ADS scanning requires Windows.", ACCENT_ORANGE)
            return

        fp = self._get_file()
        if not fp:
            return

        card = self._add_card(scroll, "Scanning for hidden streams...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            if "error" in result:
                self._add_status(card, f"Error: {result['error']}", ACCENT_RED)
                return
            streams = result.get("streams", [])
            hidden = result.get("hidden_count", 0)
            self._add_row(card, "Total Streams", str(len(streams)))
            self._add_row(card, "Hidden Streams", str(hidden),
                          ACCENT_RED if hidden > 0 else ACCENT_GREEN)
            for s in streams:
                color = ACCENT_RED if s.get("suspicious") else TEXT_PRIMARY
                self._add_row(card, s.get("name", "N/A"),
                              f"{s.get('size_human', 'N/A')}", color)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        self._run_threaded(scan_ads, on_done, fp)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Process Analyzer
    # ══════════════════════════════════════════════════════════
    def _panel_processes(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "📊", "Process Analyzer", "Running Process Audit")

        if not PROCESS_ANALYZER_AVAILABLE:
            self._add_status(scroll, "Process analysis requires Windows.",
                            ACCENT_ORANGE)
            return

        card = self._add_card(scroll, "Enumerating processes...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            if "error" in result:
                self._add_status(card, f"Error: {result['error']}", ACCENT_RED)
                return
            procs = result.get("processes", [])
            suspicious = result.get("suspicious_procs", [])
            self._add_row(card, "Total Processes", str(result.get("total_count", 0)))
            self._add_row(card, "Suspicious",
                          str(result.get("suspicious_count", 0)),
                          ACCENT_RED if suspicious else ACCENT_GREEN)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

            if suspicious:
                card2 = self._add_card(scroll,
                                        f"⚠️ Suspicious Processes ({len(suspicious)})")
                for p in suspicious:
                    self._add_row(card2, f"PID {p.get('pid', '?')}",
                                  f"{p.get('name', '?')} — {', '.join(p.get('flags', []))}",
                                  ACCENT_RED)
                ctk.CTkFrame(card2, height=8, fg_color="transparent").pack()

        self._run_threaded(enumerate_processes, on_done)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Network Inspector
    # ══════════════════════════════════════════════════════════
    def _panel_network(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "🌐", "Network Inspector", "Active Connections")

        if not NETWORK_INSPECTOR_AVAILABLE:
            self._add_status(scroll, "Network inspection requires Windows.",
                            ACCENT_ORANGE)
            return

        card = self._add_card(scroll, "Reading TCP connections...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            if "error" in result:
                self._add_status(card, f"Error: {result['error']}", ACCENT_RED)
                return
            conns = result.get("connections", [])
            self._add_row(card, "Total", str(result.get("total", 0)))
            self._add_row(card, "Established",
                          str(result.get("established", 0)))
            self._add_row(card, "Listening", str(result.get("listening", 0)))
            suspicious = result.get("suspicious", [])
            self._add_row(card, "Suspicious",
                          str(result.get("suspicious_count", 0)),
                          ACCENT_RED if suspicious else ACCENT_GREEN)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

            if suspicious:
                card2 = self._add_card(scroll,
                                        f"⚠️ Suspicious Connections ({len(suspicious)})")
                for c in suspicious:
                    self._add_row(
                        card2, c.get("state", "?"),
                        f"{c.get('local', '?')} → {c.get('remote', '?')} "
                        f"[PID {c.get('pid', '?')} {c.get('process_name', '')}]",
                        ACCENT_RED)
                ctk.CTkFrame(card2, height=8, fg_color="transparent").pack()

        self._run_threaded(get_tcp_connections, on_done)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Signature Verifier
    # ══════════════════════════════════════════════════════════
    def _panel_signatures(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "✍️", "Signature Verifier", "Authenticode Check")

        if not SIG_VERIFIER_AVAILABLE:
            self._add_status(scroll, "Signature verification requires Windows.",
                            ACCENT_ORANGE)
            return

        fp = self._get_file()
        if not fp:
            return

        card = self._add_card(scroll, "Verifying digital signature...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            if "error" in result:
                self._add_status(card, f"Error: {result['error']}", ACCENT_RED)
                return
            status = result.get("status", "unknown")
            color = ACCENT_GREEN if status == "valid" else ACCENT_RED
            self._add_row(card, "Status", status.upper(), color)
            self._add_row(card, "Trust", result.get("trust_text", "N/A"), color)
            self._add_row(card, "Signer", result.get("signer", "N/A"))
            self._add_row(card, "Issuer", result.get("issuer", "N/A"))
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        self._run_threaded(verify_signature, on_done, fp)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Event Log Reader
    # ══════════════════════════════════════════════════════════
    def _panel_eventlogs(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "📜", "Event Log Reader", "Forensic Events")

        if not EVENTLOG_AVAILABLE:
            self._add_status(scroll, "Event log reading requires Windows.",
                            ACCENT_ORANGE)
            return

        card = self._add_card(scroll, "Reading forensic events...")
        loading = self._add_loading(card)

        def on_done(result):
            loading.destroy()
            events = result.get("events", [])
            if not events:
                self._add_status(card, "No forensic events found (may need admin).",
                                TEXT_MUTED)
                return

            for e in events[:30]:
                sev = e.get("severity", "info")
                color = (ACCENT_RED if sev in ("critical", "high") else
                         ACCENT_ORANGE if sev == "warning" else ACCENT_CYAN)
                icon = {"critical": "🔴", "high": "🟠",
                        "warning": "🟡", "info": "🔵"}.get(sev, "⚪")
                self._add_status(
                    card,
                    f"{icon} [{e.get('event_id', '?')}] {e.get('description', 'N/A')} "
                    f"— {e.get('time_generated', '')}",
                    color)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()

        self._run_threaded(read_forensic_events, on_done, 30)

    # ══════════════════════════════════════════════════════════
    #  PANEL: Reports
    # ══════════════════════════════════════════════════════════
    def _panel_reports(self):
        scroll = self._make_scrollable()
        self._add_title(scroll, "📊", "Reports", "Export Analysis Results")

        if not self._analysis_data:
            card = self._add_card(scroll, "No Analysis Data")
            self._add_status(card,
                            "Run an analysis first, then return here to export.",
                            TEXT_MUTED)
            ctk.CTkFrame(card, height=8, fg_color="transparent").pack()
            return

        for fmt, icon, desc in [
            ("PDF", "📄", "Professional forensic PDF report"),
            ("HTML", "🌐", "Self-contained dark-themed HTML"),
            ("JSON", "📦", "Structured JSON for SIEM / automation"),
        ]:
            card = self._add_card(scroll, f"{icon} {fmt} Report")
            self._add_status(card, desc, TEXT_SECOND)

            def gen(f=fmt):
                path = filedialog.asksaveasfilename(
                    title=f"Save {f} Report",
                    defaultextension=f".{f.lower()}",
                    filetypes=[(f"{f} files", f"*.{f.lower()}")])
                if not path:
                    return
                try:
                    if f == "PDF":
                        result = generate_pdf_report(self._analysis_data, path)
                    elif f == "HTML":
                        result = generate_html_report(self._analysis_data, path)
                    else:
                        result = generate_json_report(self._analysis_data, path)
                    messagebox.showinfo("BitWitness",
                                        f"{f} report saved to:\n{result}")
                except Exception as e:
                    messagebox.showerror("Error", str(e))

            ctk.CTkButton(card, text=f"Export {fmt}", font=FONT_UI_BOLD,
                          fg_color=ACCENT_RED, hover_color="#b30000",
                          command=gen).pack(padx=16, pady=(4, 12))

    # ══════════════════════════════════════════════════════════
    #  Full Analysis Runner
    # ══════════════════════════════════════════════════════════
    def _run_full_analysis(self):
        fp = self._get_file()
        if not fp:
            return
        self._analysis_data = {"file_path": fp}

        # Show progress panel
        for w in self.content_frame.winfo_children():
            w.destroy()

        scroll = self._make_scrollable()
        self._add_title(scroll, "🔍", "Full Analysis", "Running all modules...")

        progress_card = self._add_card(scroll, "📊 Analysis Progress")

        status_lbl = ctk.CTkLabel(progress_card, text="⏳ Initializing...",
                                   font=FONT_UI, text_color=ACCENT_CYAN)
        status_lbl.pack(anchor="w", padx=16, pady=(8, 4))

        progress_bar = ctk.CTkProgressBar(progress_card, width=600, height=12,
                                           progress_color=ACCENT_RED,
                                           fg_color=BG_HOVER, corner_radius=4)
        progress_bar.pack(padx=16, pady=(4, 12))
        progress_bar.set(0)

        log_card = self._add_card(scroll, "📋 Analysis Log")
        log_frame = ctk.CTkFrame(log_card, fg_color="transparent")
        log_frame.pack(fill="x", padx=16, pady=(4, 12))

        def update_progress(step_num, total, msg, icon="⏳"):
            self.after(0, lambda: status_lbl.configure(text=f"{icon} {msg}"))
            self.after(0, lambda: progress_bar.set(step_num / total))
            self.after(0, lambda: ctk.CTkLabel(
                log_frame, text=f"  ✅ Step {step_num}/{total}: {msg}",
                font=FONT_UI_SM, text_color=ACCENT_GREEN
            ).pack(anchor="w", pady=1))

        def run_all():
            data = self._analysis_data
            total = 8

            update_progress(1, total, "Computing file hashes (MD5, SHA-256...)")
            data["hashes"] = get_all_hashes(fp)

            update_progress(2, total, "Analyzing file header & entropy...")
            data["header"] = check_header(fp)
            data["file_types"] = identify_file_type(fp)
            data["entropy"] = get_file_entropy(fp)

            update_progress(3, total, "Extracting metadata...")
            data["metadata"] = get_file_metadata(fp)

            update_progress(4, total, "PE static analysis...")
            if PEFILE_AVAILABLE and is_pe_file(fp):
                data["pe_analysis"] = analyze_pe(fp)

            update_progress(5, total, "Extracting strings...")
            data["strings"] = get_strings_summary(fp, 80)

            update_progress(6, total, "Running YARA rules...")
            if YARA_AVAILABLE:
                data["yara"] = yara_scan_file(fp)

            update_progress(7, total, "Querying VirusTotal...")
            data["vt"] = lookup_hash(fp)

            update_progress(8, total, "Behavioral Emulation & Micro-Sandbox...")
            if PEFILE_AVAILABLE and is_pe_file(fp):
                data["emulation"] = emulate_binary(fp, timeout=10)

            return data

        def on_complete(data):
            self._analysis_data = data
            self._show_panel("dashboard")

        self._run_threaded(run_all, on_complete)


# ══════════════════════════════════════════════════════════════
#  ENTRY POINT
# ══════════════════════════════════════════════════════════════
if __name__ == "__main__":
    app = BitWitnessApp()
    app.mainloop()
