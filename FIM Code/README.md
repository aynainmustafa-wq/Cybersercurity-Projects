# File Integrity Monitor (FIM)

A lightweight, cross-platform **File Integrity Monitor** built with **Python**, **SQLite**, and **Tkinter**. It creates a cryptographic **SHA-256 baseline** of a target directory and detects unauthorized file modifications, additions, or deletions through a clean desktop GUI.

Designed with a minimal themes and zero external dependencies so it runs out of the box on Windows, Linux, and macOS.

---

## Features

- **SHA-256 Baseline Snapshots:** Hashes every file inside a chosen directory to create a reliable "known-good" state stored locally in SQLite.
- **Change Detection:** Compares the current directory against the saved baseline to flag:
  - **Modified** files (hash mismatch)
  - **Added / New** files (not present in the baseline)
  - **Deleted / Missing** files (present in the baseline but removed)
- **Desktop GUI (`Tkinter`):** Browse for any folder, build or update baselines, run integrity scans, and inspect flagged files clearly—no terminal commands required.
- **Local Audit Storage:** Stores baselines cleanly in SQLite without needing an external database server.
- **Zero External Dependencies:** Built purely on Python's standard library (`hashlib`, `sqlite3`, `tkinter`, `pathlib`).

---

## How It Works

1. **Select a Target Directory:** Choose the folder you want to protect or monitor.
2. **Create a Baseline:** The tool recursively walks the folder, calculates the **SHA-256 hash** of each file, and saves the file paths and hashes into the local SQLite database.
3. **Run an Integrity Check:** Whenever you scan again, it recomputes the hashes and compares them against the baseline:
   - Matching hash → **Unchanged**
   - Different hash → **Modified** (possible tampering)
   - Path missing from disk → **Deleted**
   - Path not in baseline → **Added**

---

## Getting Started

Make sure you have Python 3 installed *(on minimal Linux/Ubuntu installs, run `sudo apt install python3-tk` if Tkinter is missing)*.

```bash
cd "FIM Code"
python FIM_GUI.py
