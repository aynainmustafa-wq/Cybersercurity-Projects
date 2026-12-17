# Cybersecurity Projects

A portfolio of hands-on, resume-ready cybersecurity projects built primarily with **Python**, **Bash**, and **SQL**—focused on practical blue-team engineering, secure coding, and clean documentation.

All desktop GUIs follow a consistent, minimal **navy blue / pale blue / white** aesthetic and rely on standard libraries wherever possible so anyone can clone and run them with minimal setup.

---

## Projects

| Project | Stack | Description |
| :--- | :--- | :--- |
| **[File Integrity Monitor (FIM)](./FIM%20Code)** | Python, SQLite | Tracks file changes using SHA-256 baseline snapshots and flags unauthorized modifications, additions, or deletions via a desktop GUI. |
| **[Low-Interaction Honeypot + TTP Dashboard](./Low_Interaction_Honeypot)** | Python, Bash, Tkinter | Safe localhost SSH honeypot (`127.0.0.1:2222`) that logs probes and post-login commands to JSONL, maps them to **MITRE ATT&CK TTPs**, and visualizes attacks in side-by-side Defender and Attacker GUIs. |

*(Update `./FIM%20Code` if your FIM folder uses a different name in the repository.)*

---

## Getting Started

1. Clone this repository:
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/Cybersecurity-Projects.git
   cd Cybersecurity-Projects


