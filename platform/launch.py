"""One-click launcher for Virus detection system."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
URL = "http://127.0.0.1:8000"
HEALTH_URL = f"{URL}/api/health"


def is_server_up() -> bool:
    try:
        with urllib.request.urlopen(HEALTH_URL, timeout=1.0) as resp:
            return resp.status == 200
    except Exception:
        return False


def open_browser_when_ready() -> None:
    for _ in range(180):  # wait up to 90 seconds
        if is_server_up():
            webbrowser.open(URL)
            return
        time.sleep(0.5)


def main() -> int:
    print("==================================================")
    print("  Virus detection system")
    print(f"  Project: {ROOT_DIR}")
    print(f"  URL    : {URL}")
    print("==================================================")
    print()

    if is_server_up():
        print("[INFO] Server is already running on port 8000. Opening browser...")
        webbrowser.open(URL)
        return 0

    cmd = [
        sys.executable,
        "-m",
        "uvicorn",
        "app.main:app",
        "--app-dir",
        str(ROOT_DIR / "platform"),
        "--host",
        "127.0.0.1",
        "--port",
        "8000",
    ]
    print("> cd /d", str(ROOT_DIR))
    print(">", " ".join(cmd))
    print("\nLoading server... Your browser will open automatically once ready.\n")

    if os.getenv("VDS_NO_BROWSER") != "1":
        t = threading.Thread(target=open_browser_when_ready, daemon=True)
        t.start()

    try:
        return subprocess.call(cmd, cwd=str(ROOT_DIR))
    except KeyboardInterrupt:
        print("\nServer stopped.")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
