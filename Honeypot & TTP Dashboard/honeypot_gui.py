import ctypes
import json
import socket
import threading
import tkinter as tk
from collections import Counter
from datetime import datetime
from pathlib import Path
from tkinter import ttk

# Import listener helpers from honeypot.py in the same folder
import honeypot

NAVY = "#1B365D"
NAVY_HOVER = "#264B82"
PALE_BLUE = "#E6F0FA"
WHITE = "#FFFFFF"
TEXT_DARK = "#102A43"
BORDER_BLUE = "#B8CDE2"
GREEN = "#1E7E34"
GREEN_ACTIVE = "#186429"
RED = "#B02A37"
RED_ACTIVE = "#8E222C"

LOG_FILE = Path("logs/events.jsonl")


class HoneypotDashboard:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("Honeypot TTP Dashboard (Defender)")
        self.root.geometry("760x660+30+40")
        self.root.minsize(780, 520)

        self.server_socket: socket.socket | None = None
        self.server_thread: threading.Thread | None = None
        self.is_running = False

        self.total_var = tk.StringVar(value="0")
        self.ips_var = tk.StringVar(value="0")
        self.ttps_var = tk.StringVar(value="0")
        self.status_var = tk.StringVar(value="Honeypot is offline. Click 'Activate Honeypot' to start listening.")

        self._configure_styles()
        self._build_ui()
        self.refresh()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    def _configure_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        self.root.configure(bg=PALE_BLUE)

        style.configure("TFrame", background=PALE_BLUE)
        style.configure(
            "TLabelframe",
            background=WHITE,
            bordercolor=BORDER_BLUE,
            relief="solid",
            borderwidth=1,
        )
        style.configure(
            "TLabelframe.Label",
            background=WHITE,
            foreground=NAVY,
            font=("Segoe UI", 10, "bold"),
        )
        style.configure("Header.TLabel", background=NAVY, foreground=WHITE, font=("Segoe UI", 15, "bold"))
        style.configure("CardTitle.TLabel", background=WHITE, foreground="#5C6F82", font=("Segoe UI", 9, "bold"))
        style.configure("CardVal.TLabel", background=WHITE, foreground=NAVY, font=("Segoe UI", 18, "bold"))
        style.configure("Status.TLabel", background=PALE_BLUE, foreground=NAVY, font=("Segoe UI", 9, "bold"))

        style.configure(
            "Treeview",
            background=WHITE,
            foreground=TEXT_DARK,
            fieldbackground=WHITE,
            rowheight=26,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=NAVY,
            foreground=WHITE,
            font=("Segoe UI", 9, "bold"),
            padding=5,
        )
        style.map("Treeview.Heading", background=[("active", NAVY_HOVER)])

    def _build_ui(self) -> None:
        # Title Bar
        header_bar = tk.Frame(self.root, bg=NAVY, padx=20, pady=14)
        header_bar.pack(fill=tk.X)

        ttk.Label(header_bar, text="Low-Interaction Honeypot — TTP Dashboard", style="Header.TLabel").pack(side=tk.LEFT)

        btn_group = tk.Frame(header_bar, bg=NAVY)
        btn_group.pack(side=tk.RIGHT)

        tk.Button(
            btn_group,
            text="Refresh Logs",
            bg=WHITE,
            fg=NAVY,
            activebackground=PALE_BLUE,
            activeforeground=NAVY,
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
            cursor="hand2",
            command=self.refresh,
        ).pack(side=tk.LEFT, padx=(0, 8))

        tk.Button(
            btn_group,
            text="Clear Logs",
            bg="#D6E4F0",
            fg=NAVY,
            activebackground=WHITE,
            activeforeground=NAVY,
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=12,
            pady=5,
            cursor="hand2",
            command=self.clear_logs,
        ).pack(side=tk.LEFT)

        # Full-width horizontal Activate Honeypot button right below the title bar
        self.toggle_btn = tk.Button(
            self.root,
            text="Activate Honeypot  (Listen on 127.0.0.1:2222)",
            bg=GREEN,
            fg=WHITE,
            activebackground=GREEN_ACTIVE,
            activeforeground=WHITE,
            font=("Segoe UI", 11, "bold"),
            relief="flat",
            pady=10,
            cursor="hand2",
            command=self.toggle_honeypot,
        )
        self.toggle_btn.pack(fill=tk.X)

        main = ttk.Frame(self.root, padding=16)
        main.pack(fill=tk.BOTH, expand=True)

        # Metric Cards
        cards = ttk.Frame(main)
        cards.pack(fill=tk.X, pady=(0, 12))
        for i in range(3):
            cards.columnconfigure(i, weight=1)

        self._make_card(cards, 0, "TOTAL EVENTS", self.total_var)
        self._make_card(cards, 1, "UNIQUE SOURCE IPs", self.ips_var)
        self._make_card(cards, 2, "UNIQUE TTPs DETECTED", self.ttps_var)

        # Middle split: TTP Breakdown + Top Credentials
        mid = ttk.Frame(main)
        mid.pack(fill=tk.X, pady=(0, 12))
        mid.columnconfigure(0, weight=1)
        mid.columnconfigure(1, weight=1)

        ttp_frame = ttk.LabelFrame(mid, text="MITRE ATT&CK TTP Breakdown", padding=8)
        ttp_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        self.ttp_tree = ttk.Treeview(ttp_frame, columns=("ttp", "count"), show="headings", height=5)
        self.ttp_tree.heading("ttp", text="Technique")
        self.ttp_tree.heading("count", text="Hits")
        self.ttp_tree.column("ttp", width=310, anchor="w")
        self.ttp_tree.column("count", width=60, anchor="center", stretch=False)
        self.ttp_tree.pack(fill=tk.BOTH, expand=True)

        cred_frame = ttk.LabelFrame(mid, text="Top Credentials / Payloads", padding=8)
        cred_frame.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        self.cred_tree = ttk.Treeview(cred_frame, columns=("payload", "count"), show="headings", height=5)
        self.cred_tree.heading("payload", text="Payload / Login Pair")
        self.cred_tree.heading("count", text="Count")
        self.cred_tree.column("payload", width=310, anchor="w")
        self.cred_tree.column("count", width=60, anchor="center", stretch=False)
        self.cred_tree.pack(fill=tk.BOTH, expand=True)

        # Bottom Event Log
        log_frame = ttk.LabelFrame(main, text="Captured Events (Newest First)", padding=8)
        log_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 8))

        cols = ("time", "ip", "type", "payload", "ttp")
        self.log_tree = ttk.Treeview(log_frame, columns=cols, show="headings", height=10)
        self.log_tree.heading("time", text="Timestamp (UTC)")
        self.log_tree.heading("ip", text="Source IP")
        self.log_tree.heading("type", text="Event")
        self.log_tree.heading("payload", text="Payload")
        self.log_tree.heading("ttp", text="MITRE TTP")

        self.log_tree.column("time", width=160, anchor="w", stretch=False)
        self.log_tree.column("ip", width=110, anchor="center", stretch=False)
        self.log_tree.column("type", width=115, anchor="center", stretch=False)
        self.log_tree.column("payload", width=210, anchor="w")
        self.log_tree.column("ttp", width=260, anchor="w")

        scroll = ttk.Scrollbar(log_frame, orient=tk.VERTICAL, command=self.log_tree.yview)
        self.log_tree.configure(yscrollcommand=scroll.set)
        self.log_tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)

        self.log_tree.tag_configure("shell_command", background="#FFF5F5", foreground="#B02A37")
        self.log_tree.tag_configure("auth_attempt", background=WHITE, foreground=TEXT_DARK)

        ttk.Label(main, textvariable=self.status_var, style="Status.TLabel").pack(anchor="w")

    def _make_card(self, parent: ttk.Frame, col: int, title: str, var: tk.StringVar) -> None:
        pad = (0, 6) if col == 0 else ((6, 0) if col == 2 else (6, 6))
        card = tk.Frame(parent, bg=WHITE, highlightbackground=BORDER_BLUE, highlightthickness=1, padx=14, pady=10)
        card.grid(row=0, column=col, sticky="ew", padx=pad)
        ttk.Label(card, text=title, style="CardTitle.TLabel").pack(anchor="w")
        ttk.Label(card, textvariable=var, style="CardVal.TLabel").pack(anchor="w")

    def toggle_honeypot(self) -> None:
        if self.is_running:
            self.stop_honeypot()
        else:
            self.start_honeypot()

    def start_honeypot(self) -> None:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((honeypot.HOST, honeypot.PORT))
            sock.listen(10)
            sock.settimeout(1.0)
        except OSError as exc:
            self.status_var.set(f"Could not start honeypot on {honeypot.HOST}:{honeypot.PORT} — {exc}")
            return

        self.server_socket = sock
        self.is_running = True
        self.toggle_btn.configure(
            text=f"Stop Honeypot  (ACTIVE — Listening on {honeypot.HOST}:{honeypot.PORT})",
            bg=RED,
            activebackground=RED_ACTIVE,
        )
        self.status_var.set(f"Honeypot ACTIVE on {honeypot.HOST}:{honeypot.PORT} — Waiting for connections...")

        self.server_thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.server_thread.start()
        self._auto_refresh()

    def _accept_loop(self) -> None:
        while self.is_running and self.server_socket is not None:
            try:
                conn, addr = self.server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=honeypot.handle_client, args=(conn, addr), daemon=True)
            t.start()

    def stop_honeypot(self) -> None:
        self.is_running = False
        if self.server_socket is not None:
            try:
                self.server_socket.close()
            except OSError:
                pass
            self.server_socket = None

        self.toggle_btn.configure(
            text=f"Activate Honeypot  (Listen on {honeypot.HOST}:{honeypot.PORT})",
            bg=GREEN,
            activebackground=GREEN_ACTIVE,
        )
        self.status_var.set("Honeypot stopped. Logs remain visible until cleared.")

    def _auto_refresh(self) -> None:
        if self.is_running:
            self.refresh()
            self.root.after(1000, self._auto_refresh)

    def _load_events(self) -> list[dict]:
        if not LOG_FILE.exists():
            return []
        events = []
        with LOG_FILE.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return events

    def refresh(self) -> None:
        events = self._load_events()
        for tree in (self.ttp_tree, self.cred_tree, self.log_tree):
            for item in tree.get_children():
                tree.delete(item)

        if not events:
            self.total_var.set("0")
            self.ips_var.set("0")
            self.ttps_var.set("0")
            if self.is_running:
                self.status_var.set(f"Honeypot ACTIVE on {honeypot.HOST}:{honeypot.PORT} — 0 events captured.")
            else:
                self.status_var.set("No events yet. Click 'Activate Honeypot' and launch the Attack Simulator GUI.")
            return

        ips = {e.get("src_ip", "") for e in events}
        ttp_counts = Counter(e.get("ttp", "Unknown") for e in events)
        payload_counts = Counter(e.get("payload", "") for e in events if e.get("payload"))

        self.total_var.set(str(len(events)))
        self.ips_var.set(str(len(ips)))
        self.ttps_var.set(str(len(ttp_counts)))

        for ttp, count in ttp_counts.most_common():
            self.ttp_tree.insert("", tk.END, values=(ttp, count))

        for payload, count in payload_counts.most_common(10):
            self.cred_tree.insert("", tk.END, values=(payload, count))

        for e in reversed(events):
            ev_type = e.get("event_type", "unknown")
            self.log_tree.insert(
                "",
                tk.END,
                values=(
                    e.get("timestamp", ""),
                    e.get("src_ip", ""),
                    ev_type,
                    e.get("payload", ""),
                    e.get("ttp", ""),
                ),
                tags=(ev_type,),
            )

        now = datetime.now().strftime("%H:%M:%S")
        state = "ACTIVE" if self.is_running else "OFFLINE"
        self.status_var.set(f"[{state}] Refreshed at {now} — Loaded {len(events)} event(s) from {LOG_FILE}.")

    def clear_logs(self) -> None:
        if LOG_FILE.exists():
            LOG_FILE.write_text("", encoding="utf-8")
        self.refresh()

    def _on_close(self) -> None:
        self.stop_honeypot()
        self.root.destroy()


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass

    root = tk.Tk()
    app = HoneypotDashboard(root)
    root.mainloop()

