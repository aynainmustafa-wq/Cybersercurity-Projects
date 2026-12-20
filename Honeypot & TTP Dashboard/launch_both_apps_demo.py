#launches both applications simultaneously
import subprocess
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def main() -> None:
    dashboard = BASE_DIR / "honeypot_gui.py"
    simulator = BASE_DIR / "attacker_gui.py"

    print("[*] Launching Honeypot TTP Dashboard and Attack Simulator side by side...")
    p1 = subprocess.Popen([sys.executable, str(dashboard)], cwd=BASE_DIR)
    p2 = subprocess.Popen([sys.executable, str(simulator)], cwd=BASE_DIR)

    # Keep the launcher alive cleanly until the user closes both windows
    try:
        p1.wait()
        p2.wait()
    except KeyboardInterrupt:
        p1.terminate()
        p2.terminate()


if __name__ == "__main__":
    main()
