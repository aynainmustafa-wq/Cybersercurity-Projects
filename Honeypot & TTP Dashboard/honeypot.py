import json
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

HOST = "127.0.0.1"   # Localhost only so it stays safe on our machine
PORT = 2222          # its a non-privileged port so no admin/root required 
LOG_FILE = Path("logs/events.jsonl")

DEFAULT_CREDS = {
    ("root", "root"),
    ("root", "toor"),
    ("root", "123456"),
    ("admin", "admin"),
    ("admin", "password"),
    ("pi", "raspberry"),
    ("ubuntu", "ubuntu"),
}

COMMAND_TTPS = {
    "T1082 (System Information Discovery)": [
        "uname", "whoami", "id", "hostname", "ifconfig", "ip addr", "cat /etc/passwd"
    ],
    "T1083 (File and Directory Discovery)": ["ls", "pwd", "find", "dir"],
    "T1105 (Ingress Tool Transfer)": ["wget", "curl", "tftp", "scp"],
    "T1059 (Command and Scripting Interpreter)": ["sh", "bash", "python", "chmod", "./"],
}

log_lock = threading.Lock()
attempts_by_ip: dict[str, int] = {}


def log_event(event: dict) -> None:
    """Append a structured JSON line to logs/events.jsonl."""
    LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
    event["timestamp"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with log_lock:
        with LOG_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")


def classify_command(cmd: str) -> str:
    lower = cmd.lower().strip()
    for ttp, keywords in COMMAND_TTPS.items():
        if any(k in lower for k in keywords):
            return ttp
    return "T1059 (Unknown Shell Input)"


def recv_line(conn: socket.socket, max_bytes: int = 1024) -> str:
    data = bytearray()
    while len(data) < max_bytes:
        chunk = conn.recv(1)
        if not chunk or chunk in (b"\n", b"\r"):
            break
        data.extend(chunk)
    return data.decode("utf-8", errors="ignore").strip()


def handle_client(conn: socket.socket, addr: tuple[str, int]) -> None:
    ip, client_port = addr
    conn.settimeout(15.0)
    print(f"[+] Connection from {ip}:{client_port}")

    try:
        conn.sendall(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5\r\n")
        conn.sendall(b"Authorized uses only. All activity may be monitored and reported.\r\n\r\n")

        logged_in = False
        for _ in range(3):
            conn.sendall(b"login: ")
            username = recv_line(conn)
            if not username:
                break

            conn.sendall(b"Password: ")
            password = recv_line(conn)

            with log_lock:
                attempts_by_ip[ip] = attempts_by_ip.get(ip, 0) + 1
                count = attempts_by_ip[ip]

            if (username, password) in DEFAULT_CREDS:
                ttp = "T1078.001 (Default Accounts)"
            elif count >= 4:
                ttp = "T1110 (Brute Force)"
            else:
                ttp = "T1110.001 (Password Guessing)"

            log_event({
                "event_type": "auth_attempt",
                "src_ip": ip,
                "src_port": client_port,
                "username": username,
                "password": password,
                "payload": f"{username}:{password}",
                "ttp": ttp,
            })

            # Let default creds into a fake read-only shell to capture post-login commands
            if (username, password) in DEFAULT_CREDS:
                logged_in = True
                break

            conn.sendall(b"Permission denied, please try again.\r\n")

        if logged_in:
            conn.sendall(b"\r\nWelcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-88-generic x86_64)\r\n")
            for _ in range(5):
                conn.sendall(f"{username}@prod-srv-01:~$ ".encode("utf-8"))
                cmd = recv_line(conn)
                if not cmd or cmd.lower() in ("exit", "quit", "logout"):
                    break

                ttp = classify_command(cmd)
                log_event({
                    "event_type": "shell_command",
                    "src_ip": ip,
                    "src_port": client_port,
                    "username": username,
                    "password": "",
                    "payload": cmd,
                    "ttp": ttp,
                })

                # Harmless fake output — NEVER executes the command
                conn.sendall(f"bash: {cmd.split()[0]}: command not found\r\n".encode("utf-8"))

    except (socket.timeout, ConnectionResetError, BrokenPipeError):
        pass
    finally:
        conn.close()
        print(f"[-] Disconnected: {ip}:{client_port}")


def start_honeypot() -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen(10)

    print(f"[*] Low-Interaction SSH Honeypot listening on {HOST}:{PORT}")
    print(f"[*] Logging events to {LOG_FILE.resolve()}")
    print("[*] Press Ctrl+C to stop.\n")

    try:
        while True:
            conn, addr = server.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
    except KeyboardInterrupt:
        print("\n[*] Shutting down honeypot...")
    finally:
        server.close()


if __name__ == "__main__":
    start_honeypot()
