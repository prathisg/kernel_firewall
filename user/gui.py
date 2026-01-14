#!/usr/bin/env python3
"""
Simple Tkinter GUI for the kernel firewall project.

Features:
- Add / Del rules (ip, optional port, optional proto)
- List rules (invokes your CLI)
- Show /proc/nf_stats
- Run aggregator and show aggregated counters
- Tail /var/log/nf_log.txt live in the text area

Save as user/gui.py and run: python3 user/gui.py
"""

import os
import sys
import subprocess
import threading
import time
import tkinter as tk
from tkinter import ttk, messagebox
from tkinter.scrolledtext import ScrolledText

# Paths (auto-detect firewall CLI if possible)
HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, ".."))
FIREWALL_CLI = os.path.join(REPO_ROOT, "user", "firewall")  # expected path
AGGREGATOR = "/usr/local/sbin/nf-aggregator.py"
LOG_FILE = "/var/log/nf_log.txt"
PROC_STATS = "/proc/nf_stats"
PROC_RULES = "/proc/nf_rules"

def run_cmd_shell(cmd, sudo_if_needed=True, capture_output=True, timeout=None):
    """
    Run a shell command. If not root and sudo_if_needed True, prefix sudo.
    Returns (retcode, stdout, stderr).
    """
    if sudo_if_needed and os.geteuid() != 0:
        cmd = f"sudo {cmd}"
    try:
        p = subprocess.run(cmd, shell=True, check=False,
                           stdout=subprocess.PIPE if capture_output else None,
                           stderr=subprocess.PIPE if capture_output else None,
                           text=True, timeout=timeout)
        return (p.returncode, p.stdout if p.stdout is not None else "", p.stderr if p.stderr is not None else "")
    except subprocess.TimeoutExpired:
        return (124, "", "timeout")

class NFGui(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Kernel Firewall - GUI")
        self.geometry("980x640")

        self.create_widgets()
        self.tail_stop = threading.Event()
        self.tail_thread = threading.Thread(target=self._tail_log_loop, daemon=True)
        self.tail_thread.start()

    def create_widgets(self):
        # Top frame: controls
        top = ttk.Frame(self)
        top.pack(side="top", fill="x", padx=6, pady=6)

        ttk.Label(top, text="IP:").pack(side="left")
        self.ip_entry = ttk.Entry(top, width=18)
        self.ip_entry.pack(side="left", padx=4)

        ttk.Label(top, text="Port:").pack(side="left")
        self.port_entry = ttk.Entry(top, width=6)
        self.port_entry.pack(side="left", padx=4)

        ttk.Label(top, text="Proto:").pack(side="left")
        self.proto_var = tk.StringVar()
        self.proto_combo = ttk.Combobox(top, textvariable=self.proto_var, values=["", "tcp", "udp", "icmp"], width=6)
        self.proto_combo.pack(side="left", padx=4)

        ttk.Button(top, text="Add", command=self.on_add).pack(side="left", padx=6)
        ttk.Button(top, text="Del", command=self.on_del).pack(side="left", padx=6)
        ttk.Button(top, text="List", command=self.on_list).pack(side="left", padx=6)
        ttk.Button(top, text="Stats", command=self.on_stats).pack(side="left", padx=6)
        ttk.Button(top, text="Run Aggregator", command=self.on_aggregate).pack(side="left", padx=6)

        # Middle split: left = logs, right = list/stats
        middle = ttk.Panedwindow(self, orient="horizontal")
        middle.pack(fill="both", expand=True, padx=6, pady=6)

        # Left: tailing log
        left_frame = ttk.Labelframe(middle, text="Live logs (/var/log/nf_log.txt)")
        left_frame.pack(fill="both", expand=True)
        self.log_text = ScrolledText(left_frame, wrap="none", height=30)
        self.log_text.pack(fill="both", expand=True)
        self.log_text.configure(state="disabled")
        middle.add(left_frame, weight=3)

        # Right: list/stats area
        right_frame = ttk.Labelframe(middle, text="Rules & Stats")
        right_frame.pack(fill="both", expand=True)
        middle.add(right_frame, weight=1)

        self.rules_text = ScrolledText(right_frame, height=15)
        self.rules_text.pack(fill="both", expand=True)
        self.rules_text.configure(state="disabled")

        # Bottom: quick status + controls
        bottom = ttk.Frame(self)
        bottom.pack(side="bottom", fill="x", padx=6, pady=6)
        ttk.Button(bottom, text="Clear Log View", command=self.clear_log_view).pack(side="left", padx=4)
        ttk.Button(bottom, text="Export Counters", command=self.export_counters).pack(side="left", padx=4)
        ttk.Button(bottom, text="Reset Aggregator", command=self.on_reset_aggregator).pack(side="left", padx=4)
        ttk.Button(bottom, text="Quit", command=self.on_quit).pack(side="right", padx=4)


    def append_log(self, txt):
        self.log_text.configure(state="normal")
        self.log_text.insert("end", txt + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def set_rules_text(self, txt):
        self.rules_text.configure(state="normal")
        self.rules_text.delete("1.0", "end")
        self.rules_text.insert("1.0", txt)
        self.rules_text.configure(state="disabled")

    def clear_log_view(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def on_add(self):
        ip = self.ip_entry.get().strip()
        port = self.port_entry.get().strip()
        proto = self.proto_var.get().strip()
        # IP is optional now; allow rules like "ADD PORT 53 PROTO udp" (ip=any)
        if not ip and not port and not proto:
            messagebox.showerror("Input", "Provide at least one of: IP, Port, or Proto to add a rule.")
            return
        # build CLI command dynamically (omit flags that are empty)
        cmd = f"{FIREWALL_CLI} add"
        if ip:
            cmd += f" --ip {ip}"
        if port:
            cmd += f" --port {port}"
        if proto:
            cmd += f" --proto {proto}"
        self.append_log(f"> {cmd}")
        rc, out, err = run_cmd_shell(cmd, sudo_if_needed=True)
        if rc != 0:
            self.append_log(f"ERR: {err.strip()}")
            messagebox.showerror("Add failed", err.strip()[:200])
        else:
            self.append_log(out.strip() or "OK")
            self.on_list()

    def on_del(self):
        ip = self.ip_entry.get().strip()
        port = self.port_entry.get().strip()
        proto = self.proto_var.get().strip()
        # allow deletion by IP OR port OR proto (or combination). But require at least one token
        if not ip and not port and not proto:
            messagebox.showerror("Input", "Provide at least one of: IP, Port, or Proto to delete a rule.")
            return
        # Build CLI command dynamically
        cmd = f"{FIREWALL_CLI} del"
        if ip:
            cmd += f" --ip {ip}"
        if port:
            cmd += f" --port {port}"
        if proto:
            cmd += f" --proto {proto}"
        self.append_log(f"> {cmd}")
        rc, out, err = run_cmd_shell(cmd, sudo_if_needed=True)
        if rc != 0:
            self.append_log(f"ERR: {err.strip()}")
            messagebox.showerror("Del failed", err.strip()[:200])
        else:
            self.append_log(out.strip() or "OK")
            self.on_list()


    def on_list(self):
        # Use CLI list if available; else read /proc
        if os.path.exists(FIREWALL_CLI):
            rc, out, err = run_cmd_shell(f"{FIREWALL_CLI} list", sudo_if_needed=False)
            if rc != 0:
                # try with sudo
                rc, out, err = run_cmd_shell(f"{FIREWALL_CLI} list", sudo_if_needed=True)
            self.set_rules_text(out if out else (err if err else "No output"))
        else:
            # fallback: read /proc
            if os.path.exists(PROC_RULES):
                try:
                    with open(PROC_RULES, "r") as f:
                        txt = f.read()
                except Exception as e:
                    txt = f"Error reading {PROC_RULES}: {e}"
            else:
                txt = f"{PROC_RULES} not found."
            self.set_rules_text(txt)

    def on_stats(self):
        if os.path.exists(PROC_STATS):
            try:
                with open(PROC_STATS, "r") as f:
                    txt = f.read()
            except Exception as e:
                txt = f"Error reading {PROC_STATS}: {e}"
        else:
            txt = f"{PROC_STATS} not found."
        self.set_rules_text(txt)

    def on_aggregate(self):
        # run the aggregator script (sudo may be required)
        if not os.path.exists(AGGREGATOR):
            self.append_log(f"Aggregator not found at {AGGREGATOR}")
            return
        rc, out, err = run_cmd_shell(f"{AGGREGATOR}", sudo_if_needed=True, capture_output=True)
        if rc != 0:
            self.append_log(f"Aggregator ERR: {err.strip()}")
            messagebox.showerror("Aggregator failed", err.strip()[:200])
        else:
            # show counters file if available
            try:
                with open("/var/lib/nf_log/counters.txt", "r") as f:
                    txt = f.read()
            except Exception as e:
                txt = f"Aggregator ran; but counters file missing or unreadable: {e}"
            self.set_rules_text(txt)
            
    def on_reset_aggregator(self):
        """
        Truncate the log and counters files, then optionally re-run the aggregator.
        Uses sudo because these files are owned by root.
        """
        if not messagebox.askyesno("Reset aggregator",
                                   "This will clear /var/log/nf_log.txt and /var/lib/nf_log/counters.txt.\n"
                                   "Are you sure you want to continue?"):
            return

        # Paths to clear
        log_path = LOG_FILE
        counters_path = "/var/lib/nf_log/counters.txt"

        errs = []
        # Truncate log file
        if os.path.exists(log_path):
            rc, out, err = run_cmd_shell(f"truncate -s 0 {log_path}", sudo_if_needed=True)
            if rc != 0:
                errs.append(f"Failed to truncate {log_path}: {err.strip()}")
        else:
            errs.append(f"{log_path} not found")

        # Truncate counters file
        if os.path.exists(counters_path):
            rc, out, err = run_cmd_shell(f"truncate -s 0 {counters_path}", sudo_if_needed=True)
            if rc != 0:
                errs.append(f"Failed to truncate {counters_path}: {err.strip()}")
        else:
            # create an empty counters file (so aggregator has something)
            rc, out, err = run_cmd_shell(f"sudo mkdir -p $(dirname {counters_path}) && sudo touch {counters_path} && sudo chown root:root {counters_path}", sudo_if_needed=True)
            if rc != 0:
                errs.append(f"Failed to create {counters_path}: {err.strip()}")

        # Optionally re-run aggregator now to repopulate counters (useful)
        if os.path.exists(AGGREGATOR):
            rc, out, err = run_cmd_shell(f"{AGGREGATOR}", sudo_if_needed=True)
            if rc != 0:
                errs.append(f"Aggregator run failed: {err.strip()}")
        else:
            # no aggregator present — not fatal
            pass

        if errs:
            self.append_log("Reset aggregator encountered errors:")
            for e in errs:
                self.append_log(e)
            messagebox.showerror("Reset failed", "\n".join(errs)[:1000])
        else:
            self.append_log("Reset aggregator: truncated logs & counters, aggregator re-run.")
            # refresh GUI panes
            self.clear_log_view()
            self.on_list()
            self.on_aggregate()


    def export_counters(self):
        try:
            with open("/var/lib/nf_log/counters.txt", "r") as f:
                txt = f.read()
        except Exception as e:
            messagebox.showerror("Export error", f"Could not read counters: {e}")
            return
        dest = os.path.join(REPO_ROOT, "screenshots", "counters_latest.txt")
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "w") as out:
            out.write(txt)
        messagebox.showinfo("Exported", f"Saved counters to {dest}")

    def on_quit(self):
        self.tail_stop.set()
        self.destroy()

    def _tail_log_loop(self):
        # Tail the log file; robust to file rotation.
        last_seek = 0
        while not self.tail_stop.is_set():
            if os.path.exists(LOG_FILE):
                try:
                    with open(LOG_FILE, "r", errors="ignore") as f:
                        f.seek(last_seek)
                        data = f.read()
                        if data:
                            for line in data.rstrip().splitlines():
                                self.append_log(line)
                        last_seek = f.tell()
                except Exception:
                    pass
            time.sleep(1.0)

def main():
    app = NFGui()
    app.on_list()
    app.on_stats()
    app.mainloop()

if __name__ == "__main__":
    main()

