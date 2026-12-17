import ctypes
import json
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from db import BaselineDB
from fim import compare_snapshots, load_config
from hasher import collect_snapshot

NAVY = "#1B365D"
NAVY_HOVER = "#264B82"
PALE_BLUE = "#E6F0FA"
PALE_BLUE_ALT = "#D6E4F0"
WHITE = "#FFFFFF"
TEXT_DARK = "#102A43"
BORDER_BLUE = "#B8CDE2"


class FIMApp:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("File Integrity Monitor")
        self.root.geometry("900x580")
        self.root.minsize(680, 440)

        self.config_path = "config.json"
        self.folder_var = tk.StringVar(value=self._initial_watch_path())
        self.status_var = tk.StringVar(value="Ready. Pick a folder and initialize or check.")

        self.db_name = None
        self.db_password = None

        self._configure_styles()
        self._build_ui()

    def _configure_styles(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")

        self.root.configure(bg=PALE_BLUE)

        style.configure("TFrame", background=PALE_BLUE)
        style.configure("Card.TFrame", background=WHITE)
        style.configure(
            "TLabelframe",
            background=WHITE,
            bordercolor=BORDER_BLUE,
            lightcolor=BORDER_BLUE,
            darkcolor=BORDER_BLUE,
            relief="solid",
            borderwidth=1,
        )
        style.configure(
            "TLabelframe.Label",
            background=WHITE,
            foreground=NAVY,
            font=("Segoe UI", 10, "bold"),
        )

        style.configure("TLabel", background=PALE_BLUE, foreground=TEXT_DARK, font=("Segoe UI", 10))
        style.configure("Card.TLabel", background=WHITE, foreground=TEXT_DARK, font=("Segoe UI", 10))
        style.configure(
            "Header.TLabel",
            background=NAVY,
            foreground=WHITE,
            font=("Segoe UI", 15, "bold"),
        )
        style.configure(
            "Status.TLabel",
            background=PALE_BLUE,
            foreground=NAVY,
            font=("Segoe UI", 9, "bold"),
        )

        style.configure(
            "TEntry",
            fieldbackground=WHITE,
            foreground=TEXT_DARK,
            bordercolor=BORDER_BLUE,
            padding=5,
        )

        style.configure(
            "Primary.TButton",
            background=NAVY,
            foreground=WHITE,
            bordercolor=NAVY,
            font=("Segoe UI", 10, "bold"),
            padding=(14, 7),
        )
        style.map(
            "Primary.TButton",
            background=[("active", NAVY_HOVER), ("pressed", NAVY_HOVER)],
            foreground=[("active", WHITE)],
        )

        style.configure(
            "Secondary.TButton",
            background=PALE_BLUE_ALT,
            foreground=NAVY,
            bordercolor=BORDER_BLUE,
            font=("Segoe UI", 10, "bold"),
            padding=(12, 6),
        )
        style.map(
            "Secondary.TButton",
            background=[("active", "#C5D9ED"), ("pressed", "#C5D9ED")],
            foreground=[("active", NAVY)],
        )

        style.configure(
            "Treeview",
            background=WHITE,
            foreground=TEXT_DARK,
            fieldbackground=WHITE,
            rowheight=28,
            bordercolor=BORDER_BLUE,
            font=("Segoe UI", 9),
        )
        style.configure(
            "Treeview.Heading",
            background=NAVY,
            foreground=WHITE,
            font=("Segoe UI", 10, "bold"),
            padding=6,
            relief="flat",
        )
        style.map(
            "Treeview.Heading",
            background=[("active", NAVY_HOVER)],
        )
        style.map(
            "Treeview",
            background=[("selected", PALE_BLUE_ALT)],
            foreground=[("selected", NAVY)],
        )

    def _initial_watch_path(self) -> str:
        try:
            cfg = load_config(self.config_path)
            paths = cfg.get("watch_paths", [])
            if paths:
                return str(Path(paths[0]).resolve())
        except (OSError, json.JSONDecodeError):
            pass
        return str(Path("./test_lab").resolve())

    def _build_ui(self) -> None:
        
        header_bar = tk.Frame(self.root, bg=NAVY, padx=20, pady=14)
        header_bar.pack(fill=tk.X)

        header = ttk.Label(
            header_bar,
            text="File Integrity Monitor (SHA-256)",
            style="Header.TLabel",
        )
        header.pack(anchor="w")

        main = ttk.Frame(self.root, padding=16)
        main.pack(fill=tk.BOTH, expand=True)

        folder_frame = ttk.LabelFrame(main, text="Watched Folder", padding=12)
        folder_frame.pack(fill=tk.X, pady=(0, 12))

        entry = ttk.Entry(folder_frame, textvariable=self.folder_var)
        entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        browse_btn = ttk.Button(
            folder_frame,
            text="Browse...",
            style="Secondary.TButton",
            command=self.browse_folder,
        )
        browse_btn.pack(side=tk.RIGHT)

        btn_frame = ttk.Frame(main)
        btn_frame.pack(fill=tk.X, pady=(0, 12))

        init_btn = ttk.Button(
            btn_frame,
            text="Initialize Baseline",
            style="Primary.TButton",
            command=self.run_init,
        )
        init_btn.pack(side=tk.LEFT, padx=(0, 10))

        check_btn = ttk.Button(
            btn_frame,
            text="Check Integrity",
            style="Primary.TButton",
            command=self.run_check,
        )
        check_btn.pack(side=tk.LEFT)

        table_frame = ttk.LabelFrame(main, text="Scan Results", padding=10)
        table_frame.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

        columns = ("status", "path")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
        self.tree.heading("status", text="Status")
        self.tree.heading("path", text="File Path")
        self.tree.column("status", width=140, anchor="center", stretch=False)
        self.tree.column("path", width=660, anchor="w")

        scrollbar = ttk.Scrollbar(table_frame, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.tag_configure("ADDED", foreground="#1E6F5C", background=WHITE)
        self.tree.tag_configure("MODIFIED", foreground="#B02A37", background="#FFF5F5")
        self.tree.tag_configure("DELETED", foreground="#5C6F82", background=PALE_BLUE)
        self.tree.tag_configure("MODE_CHANGED", foreground="#9A6700", background="#FFFBEB")
        self.tree.tag_configure("CLEAN", foreground=NAVY, background=PALE_BLUE)

        status_label = ttk.Label(main, textvariable=self.status_var, style="Status.TLabel")
        status_label.pack(anchor="w")

    def browse_folder(self) -> None:
        selected = filedialog.askdirectory(initialdir=self.folder_var.get())
        if not selected:
            return
        self.folder_var.set(selected)
        try:
            cfg = load_config(self.config_path)
        except (OSError, json.JSONDecodeError):
            cfg = {}
        cfg["watch_paths"] = [selected]
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        self.status_var.set(f"Watching: {selected} (saved to config.json)")

    def _get_settings(self) -> dict:
        try:
            cfg = load_config(self.config_path)
        except (OSError, json.JSONDecodeError):
            cfg = {}
        return {
            "watch_paths": [self.folder_var.get().strip()],
            "ignore_patterns": cfg.get("ignore_patterns", ["*.log", "*.tmp", "__pycache__/*"]),
            "follow_symlinks": bool(cfg.get("follow_symlinks", False)),
            "chunk_size": int(cfg.get("chunk_size", 65536)),
        }

    def _clear_table(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)

    def _prompt_db_credentials(self) -> bool:
        """Show a styled popup asking for MySQL database name and password."""
        dialog = tk.Toplevel(self.root)
        dialog.title("MySQL Credentials")
        dialog.geometry("350x195")
        dialog.resizable(False, False)
        dialog.configure(bg=WHITE)
        dialog.transient(self.root)
        dialog.grab_set()

        result = {"ok": False}

        top_bar = tk.Frame(dialog, bg=NAVY, padx=14, pady=8)
        top_bar.pack(fill=tk.X)
        tk.Label(
            top_bar,
            text="Connect to MySQL",
            bg=NAVY,
            fg=WHITE,
            font=("Segoe UI", 10, "bold"),
        ).pack(anchor="w")

        frame = ttk.Frame(dialog, style="Card.TFrame", padding=14)
        frame.pack(fill=tk.BOTH, expand=True)

        ttk.Label(frame, text="Database Name:", style="Card.TLabel").grid(
            row=0, column=0, sticky="w", pady=(0, 8)
        )
        db_var = tk.StringVar(value=self.db_name or "banking")
        db_entry = ttk.Entry(frame, textvariable=db_var, width=24)
        db_entry.grid(row=0, column=1, sticky="ew", pady=(0, 8), padx=(8, 0))

        ttk.Label(frame, text="Password:", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", pady=(0, 14)
        )
        pw_var = tk.StringVar(value="")
        pw_entry = ttk.Entry(frame, textvariable=pw_var, show="*", width=24)
        pw_entry.grid(row=1, column=1, sticky="ew", pady=(0, 14), padx=(8, 0))

        frame.columnconfigure(1, weight=1)

        def on_connect(event=None) -> None:
            name = db_var.get().strip()
            if not name:
                messagebox.showwarning("Missing Name", "Please enter a database name.", parent=dialog)
                return
            self.db_name = name
            self.db_password = pw_var.get()
            result["ok"] = True
            dialog.destroy()

        btn_row = ttk.Frame(frame, style="Card.TFrame")
        btn_row.grid(row=2, column=0, columnspan=2, sticky="e")
        ttk.Button(
            btn_row,
            text="Cancel",
            style="Secondary.TButton",
            command=dialog.destroy,
        ).pack(side=tk.RIGHT, padx=(8, 0))
        ttk.Button(
            btn_row,
            text="Connect",
            style="Primary.TButton",
            command=on_connect,
        ).pack(side=tk.RIGHT)

        pw_entry.bind("<Return>", on_connect)
        db_entry.focus_set()

        self.root.wait_window(dialog)
        return result["ok"]

    def _connect_db(self):
        if self.db_name is None or self.db_password is None:
            if not self._prompt_db_credentials():
                return None
        try:
            return BaselineDB(database=self.db_name, password=self.db_password)
        except Exception as exc:
            self.db_name = None
            self.db_password = None
            messagebox.showerror("Database Connection Failed", str(exc))
            return None

    def run_init(self) -> None:
        settings = self._get_settings()
        folder = settings["watch_paths"][0]
        if not Path(folder).exists():
            messagebox.showerror("Folder Not Found", f"The folder does not exist:\n{folder}")
            return

        db = self._connect_db()
        if db is None:
            return
        try:
            snapshot = collect_snapshot(**settings)
            db.replace_baseline(snapshot)
            self._clear_table()
            self.tree.insert(
                "",
                tk.END,
                values=("BASELINE", f"Saved {len(snapshot)} file(s) from {folder}"),
                tags=("CLEAN",),
            )
            self.status_var.set(f"[OK] Baseline saved with {len(snapshot)} entries.")
        finally:
            db.close()

    def run_check(self) -> None:
        settings = self._get_settings()
        folder = settings["watch_paths"][0]
        if not Path(folder).exists():
            messagebox.showerror("Folder Not Found", f"The folder does not exist:\n{folder}")
            return

        db = self._connect_db()
        if db is None:
            return
        try:
            baseline = db.load_baseline()
            if not baseline:
                messagebox.showwarning(
                    "No Baseline",
                    "No baseline found yet. Click 'Initialize Baseline' first.",
                )
                return

            current = collect_snapshot(**settings)
            diff = compare_snapshots(baseline, current)

            self._clear_table()
            total = 0
            for category, paths in diff.items():
                tag = category.upper()
                for p in paths:
                    self.tree.insert("", tk.END, values=(tag, p), tags=(tag,))
                    total += 1

            if total == 0:
                self.tree.insert(
                    "",
                    tk.END,
                    values=("CLEAN", "No integrity drift detected."),
                    tags=("CLEAN",),
                )
                self.status_var.set("[CLEAN] All watched files match the baseline.")
            else:
                self.status_var.set(f"[ALERT] {total} change(s) detected.")
        finally:
            db.close()


if __name__ == "__main__":
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass

    root = tk.Tk()
    app = FIMApp(root)
    root.mainloop()

