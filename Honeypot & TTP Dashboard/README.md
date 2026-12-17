# Low-Interaction Honeypot + TTP Dashboard

A safe, zero-dependency SSH honeypot and live detection lab built with Python's standard library (`socket`, `threading`, `json`, `tkinter`, `subprocess`) plus an optional Bash simulator for Linux/macOS.

It emulates a fake Ubuntu SSH login on `127.0.0.1:2222`, logs authentication attempts and post-login commands as structured JSONL (`logs/events.jsonl`), maps each action to **MITRE ATT&CK TTPs**, and displays everything in side-by-side Defender and Attacker desktop GUIs.

> **Safety Note:** This honeypot is strictly **low-interaction** and binds to `127.0.0.1` (localhost only). No commands entered into the fake shell are ever executed on the host machine.

---

## Features

- **Defender Console (`dashboard.py`):** Toggle the honeypot listener on/off with a single button, monitor live auto-refreshing metrics (total events, unique IPs, detected TTPs), inspect top credentials/payloads, and clear audit logs on demand.
- **Attacker Console (`simulator_gui.py`):** Safely fire simulated brute-force guesses, default-credential logins, and post-login discovery commands from a matching GUI—no separate terminals required.
- **One-Command Launcher (`launch_demo.py`):** Opens both desktop windows side by side simultaneously on Windows, Linux, and macOS.
- **CLI Simulators Included:** Supports terminal-only workflows via Bash + netcat (`simulate_attacks.sh`) or Python (`simulate_attacks.py`).
- **Zero External Dependencies:** Runs purely on Python's built-in standard library.

---

## Project Structure

```text
Low_Interaction_Honeypot/
├── honeypot.py          # Fake SSH/terminal listener & MITRE ATT&CK TTP logger
├── dashboard.py         # Defender Tkinter GUI (controls listener & visualizes logs)
├── simulator_gui.py     # Attacker Tkinter GUI (launches safe simulated probes)
├── launch_demo.py       # Opens dashboard.py and simulator_gui.py side by side
├── simulate_attacks.sh  # CLI simulator for Linux/macOS/Git Bash (uses netcat)
├── simulate_attacks.py  # CLI simulator for Windows or systems without netcat
└── README.md
