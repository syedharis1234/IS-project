"""Tkinter GUI for Data Privacy Guardian - Sensitive Information Leak Detector."""

import os
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Optional

from detector import (
    CATEGORY_EMAIL,
    CATEGORY_PASSWORD,
    CATEGORY_PHONE,
    ScanResult,
    scan_text,
)
from file_handler import read_text_file, save_report_file
from report_generator import generate_report


TAG_STYLES = {
    CATEGORY_EMAIL: {"background": "#FFF3CD", "foreground": "#7A5800"},
    CATEGORY_PHONE: {"background": "#D1ECF1", "foreground": "#0B5360"},
    CATEGORY_PASSWORD: {"background": "#F8D7DA", "foreground": "#721C24"},
}

SAMPLE_DEMO_TEXT = (
    "Project Onboarding Notes\n"
    "------------------------\n"
    "Primary Contact: alice.johnson@example.com\n"
    "Backup Admin Email: support_team@company.org\n"
    "Office Phone: +1-555-234-5678\n"
    "Mobile: 0300-1234567\n"
    "Database password=S3cur3P@ss2026\n"
    "Staging pwd: \"TempPass!99\"\n"
    "Release Version: v2.4.1 (2026-12-12)\n"
    "Note: Keep internal documentation confidential.\n"
)


class PrivacyGuardianApp:
    """Main GUI application class for Data Privacy Guardian."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Data Privacy Guardian - Sensitive Information Leak Detector")
        self.root.geometry("1120x720")
        self.root.minsize(880, 560)
        self.root.configure(bg="#F4F6F9")

        self.current_file_path: Optional[str] = None
        self.last_result: Optional[ScanResult] = None

        self.mask_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Ready. Paste text or open a .txt file to scan.")

        self._build_ui()
        self._configure_tags()

    def _build_ui(self) -> None:
        # Header
        header = tk.Frame(self.root, bg="#1E293B", padx=18, pady=12)
        header.pack(fill=tk.X)

        tk.Label(
            header,
            text="Data Privacy Guardian",
            font=("Segoe UI", 16, "bold"),
            fg="#FFFFFF",
            bg="#1E293B",
        ).pack(side=tk.LEFT)

        tk.Label(
            header,
            text="Sensitive Information Leak Detector",
            font=("Segoe UI", 11),
            fg="#94A3B8",
            bg="#1E293B",
            padx=12,
        ).pack(side=tk.LEFT)

        # Toolbar
        toolbar = tk.Frame(self.root, bg="#E2E8F0", padx=12, pady=8)
        toolbar.pack(fill=tk.X)

        btn_style = {"font": ("Segoe UI", 9, "bold"), "padx": 10, "pady": 5, "bd": 0, "cursor": "hand2"}

        tk.Button(
            toolbar,
            text="Open .txt File",
            command=self.open_file,
            bg="#334155",
            fg="#FFFFFF",
            activebackground="#1E293B",
            activeforeground="#FFFFFF",
            **btn_style,
        ).pack(side=tk.LEFT, padx=(0, 6))

        tk.Button(
            toolbar,
            text="Scan Text",
            command=self.scan_current_text,
            bg="#2563EB",
            fg="#FFFFFF",
            activebackground="#1D4ED8",
            activeforeground="#FFFFFF",
            **btn_style,
        ).pack(side=tk.LEFT, padx=(0, 6))

        tk.Button(
            toolbar,
            text="Load Sample",
            command=self.load_sample,
            bg="#0F766E",
            fg="#FFFFFF",
            activebackground="#115E59",
            activeforeground="#FFFFFF",
            **btn_style,
        ).pack(side=tk.LEFT, padx=(0, 6))

        tk.Button(
            toolbar,
            text="Export Report",
            command=self.export_report,
            bg="#475569",
            fg="#FFFFFF",
            activebackground="#334155",
            activeforeground="#FFFFFF",
            **btn_style,
        ).pack(side=tk.LEFT, padx=(0, 6))

        tk.Button(
            toolbar,
            text="Clear",
            command=self.clear_all,
            bg="#CBD5E1",
            fg="#0F172A",
            activebackground="#94A3B8",
            **btn_style,
        ).pack(side=tk.LEFT, padx=(0, 12))

        tk.Checkbutton(
            toolbar,
            text="Mask sensitive values in report",
            variable=self.mask_var,
            command=self._refresh_report_view,
            bg="#E2E8F0",
            fg="#0F172A",
            font=("Segoe UI", 9),
            activebackground="#E2E8F0",
        ).pack(side=tk.RIGHT)

        # Warning Banner
        self.banner_frame = tk.Frame(self.root, bg="#E2E8F0", padx=16, pady=8)
        self.banner_frame.pack(fill=tk.X, padx=12, pady=(10, 6))

        self.banner_label = tk.Label(
            self.banner_frame,
            text="No scan performed yet. Click 'Scan Text' to analyze the content below.",
            font=("Segoe UI", 10, "bold"),
            bg="#E2E8F0",
            fg="#334155",
            anchor="w",
        )
        self.banner_label.pack(fill=tk.X)

        # Summary Metrics Row
        summary_row = tk.Frame(self.root, bg="#F4F6F9", padx=12)
        summary_row.pack(fill=tk.X, pady=(0, 6))

        self.metric_vars = {
            "total": tk.StringVar(value="0"),
            "email": tk.StringVar(value="0"),
            "phone": tk.StringVar(value="0"),
            "password": tk.StringVar(value="0"),
            "risk": tk.StringVar(value="-"),
        }

        cards = [
            ("Total Findings", self.metric_vars["total"], "#1E293B"),
            ("Emails", self.metric_vars["email"], "#9A6700"),
            ("Phone Numbers", self.metric_vars["phone"], "#0B5360"),
            ("Possible Passwords", self.metric_vars["password"], "#991B1B"),
            ("Risk Level", self.metric_vars["risk"], "#1E293B"),
        ]

        for title, var, color in cards:
            card = tk.Frame(summary_row, bg="#FFFFFF", highlightbackground="#CBD5E1", highlightthickness=1, padx=12, pady=6)
            card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)
            tk.Label(card, text=title, font=("Segoe UI", 8), fg="#64748B", bg="#FFFFFF").pack(anchor="w")
            tk.Label(card, textvariable=var, font=("Segoe UI", 13, "bold"), fg=color, bg="#FFFFFF").pack(anchor="w")

        # Main Split Area
        paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

        # Left Pane: Text Editor + Legend
        left_frame = tk.Frame(paned, bg="#FFFFFF", highlightbackground="#CBD5E1", highlightthickness=1)
        paned.add(left_frame, weight=3)

        left_header = tk.Frame(left_frame, bg="#F8FAFC", padx=10, pady=6)
        left_header.pack(fill=tk.X)

        tk.Label(
            left_header,
            text="Text / File Content",
            font=("Segoe UI", 10, "bold"),
            fg="#0F172A",
            bg="#F8FAFC",
        ).pack(side=tk.LEFT)

        # Highlight Legend
        legend = tk.Frame(left_header, bg="#F8FAFC")
        legend.pack(side=tk.RIGHT)
        for label_text, cat in [("Email", CATEGORY_EMAIL), ("Phone", CATEGORY_PHONE), ("Password", CATEGORY_PASSWORD)]:
            style = TAG_STYLES[cat]
            tk.Label(
                legend,
                text=f" {label_text} ",
                font=("Segoe UI", 8, "bold"),
                bg=style["background"],
                fg=style["foreground"],
                padx=4,
                pady=1,
            ).pack(side=tk.LEFT, padx=3)

        self.text_area = scrolledtext.ScrolledText(
            left_frame,
            wrap=tk.WORD,
            font=("Consolas", 10),
            bg="#FFFFFF",
            fg="#0F172A",
            padx=10,
            pady=10,
            undo=True,
        )
        self.text_area.pack(fill=tk.BOTH, expand=True)

        # Right Pane: Report & Security Suggestions
        right_frame = tk.Frame(paned, bg="#FFFFFF", highlightbackground="#CBD5E1", highlightthickness=1)
        paned.add(right_frame, weight=2)

        right_header = tk.Frame(right_frame, bg="#F8FAFC", padx=10, pady=6)
        right_header.pack(fill=tk.X)

        tk.Label(
            right_header,
            text="Scan Report & Security Suggestions",
            font=("Segoe UI", 10, "bold"),
            fg="#0F172A",
            bg="#F8FAFC",
        ).pack(side=tk.LEFT)

        self.report_area = scrolledtext.ScrolledText(
            right_frame,
            wrap=tk.WORD,
            font=("Consolas", 9),
            bg="#F8FAFC",
            fg="#0F172A",
            padx=10,
            pady=10,
            state=tk.DISABLED,
        )
        self.report_area.pack(fill=tk.BOTH, expand=True)

        # Status Bar
        status_bar = tk.Frame(self.root, bg="#E2E8F0", padx=12, pady=4)
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)
        tk.Label(
            status_bar,
            textvariable=self.status_var,
            font=("Segoe UI", 8),
            fg="#334155",
            bg="#E2E8F0",
            anchor="w",
        ).pack(fill=tk.X)

    def _configure_tags(self) -> None:
        for category, style in TAG_STYLES.items():
            self.text_area.tag_configure(category, **style)

    def _clear_highlights(self) -> None:
        for category in TAG_STYLES:
            self.text_area.tag_remove(category, "1.0", tk.END)

    def _apply_highlights(self, result: ScanResult) -> None:
        self._clear_highlights()
        for det in result.detections:
            start_idx = f"1.0+{det.start}c"
            end_idx = f"1.0+{det.end}c"
            self.text_area.tag_add(det.category, start_idx, end_idx)

    def _update_banner_and_metrics(self, result: ScanResult) -> None:
        self.metric_vars["total"].set(str(result.total))
        self.metric_vars["email"].set(str(result.counts[CATEGORY_EMAIL]))
        self.metric_vars["phone"].set(str(result.counts[CATEGORY_PHONE]))
        self.metric_vars["password"].set(str(result.counts[CATEGORY_PASSWORD]))
        self.metric_vars["risk"].set(result.risk_level)

        if result.total == 0:
            bg, fg = "#DCFCE7", "#166534"
            msg = "Safe: No email addresses, phone numbers, or possible passwords detected."
        elif result.risk_level == "High":
            bg, fg = "#FEE2E2", "#991B1B"
            msg = (
                f"WARNING: {result.total} sensitive entries detected (Risk Level: HIGH). "
                "Review highlighted items and security suggestions immediately!"
            )
        elif result.risk_level == "Medium":
            bg, fg = "#FEF3C7", "#92400E"
            msg = (
                f"CAUTION: {result.total} sensitive entries detected (Risk Level: MEDIUM). "
                "Consider masking personal information before sharing."
            )
        else:
            bg, fg = "#E0F2FE", "#075985"
            msg = f"NOTICE: {result.total} sensitive entry detected (Risk Level: LOW)."

        self.banner_frame.configure(bg=bg)
        self.banner_label.configure(text=msg, bg=bg, fg=fg)

    def _set_report_text(self, content: str) -> None:
        self.report_area.configure(state=tk.NORMAL)
        self.report_area.delete("1.0", tk.END)
        self.report_area.insert("1.0", content)
        self.report_area.configure(state=tk.DISABLED)

    def _refresh_report_view(self) -> None:
        if self.last_result is None:
            return
        source_name = os.path.basename(self.current_file_path) if self.current_file_path else "Direct Text Input"
        report = generate_report(
            self.last_result,
            source_name=source_name,
            mask_values=self.mask_var.get(),
        )
        self._set_report_text(report)

    def open_file(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Select a .txt file to scan",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
        )
        if not file_path:
            return

        try:
            content = read_text_file(file_path)
        except Exception as exc:
            messagebox.showerror("File Error", str(exc))
            return

        self.current_file_path = file_path
        self.text_area.delete("1.0", tk.END)
        self.text_area.insert("1.0", content)
        self.status_var.set(f"Loaded file: {file_path}")
        self.scan_current_text()

    def scan_current_text(self) -> None:
        text = self.text_area.get("1.0", "end-1c")
        if not text.strip():
            messagebox.showinfo("Empty Input", "Please enter text or open a .txt file before scanning.")
            return

        result = scan_text(text)
        self.last_result = result
        self._apply_highlights(result)
        self._update_banner_and_metrics(result)
        self._refresh_report_view()

        source_label = os.path.basename(self.current_file_path) if self.current_file_path else "Direct Text Input"
        self.status_var.set(
            f"Scan complete ({source_label}): {result.total} sensitive entries found | Risk: {result.risk_level}"
        )

    def load_sample(self) -> None:
        self.current_file_path = None
        self.text_area.delete("1.0", tk.END)
        self.text_area.insert("1.0", SAMPLE_DEMO_TEXT)
        self.status_var.set("Loaded sample demo text.")
        self.scan_current_text()

    def export_report(self) -> None:
        if self.last_result is None:
            messagebox.showinfo("No Report", "Please scan text first before exporting a report.")
            return

        save_path = filedialog.asksaveasfilename(
            title="Save Scan Report",
            defaultextension=".txt",
            initialfile="privacy_scan_report.txt",
            filetypes=[("Text Files", "*.txt")],
        )
        if not save_path:
            return

        source_name = os.path.basename(self.current_file_path) if self.current_file_path else "Direct Text Input"
        report_content = generate_report(
            self.last_result,
            source_name=source_name,
            mask_values=self.mask_var.get(),
        )
        try:
            saved = save_report_file(save_path, report_content)
        except Exception as exc:
            messagebox.showerror("Export Error", str(exc))
            return

        self.status_var.set(f"Report saved to: {saved}")
        messagebox.showinfo("Report Exported", f"Scan report saved successfully to:\n{saved}")

    def clear_all(self) -> None:
        self.current_file_path = None
        self.last_result = None
        self.text_area.delete("1.0", tk.END)
        self._clear_highlights()
        self._set_report_text("")
        for key in ("total", "email", "phone", "password"):
            self.metric_vars[key].set("0")
        self.metric_vars["risk"].set("-")
        self.banner_frame.configure(bg="#E2E8F0")
        self.banner_label.configure(
            text="No scan performed yet. Click 'Scan Text' to analyze the content below.",
            bg="#E2E8F0",
            fg="#334155",
        )
        self.status_var.set("Cleared. Ready for new text or file.")


def launch_app() -> None:
    """Create the root Tkinter window and start the application loop."""
    root = tk.Tk()
    PrivacyGuardianApp(root)
    root.mainloop()
