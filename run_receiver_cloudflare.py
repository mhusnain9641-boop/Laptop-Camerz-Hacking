#!/usr/bin/env python3
"""Start the loopback-only receiver and its public HTTPS Cloudflare Quick Tunnel.

The HTTP URL is an internal origin bound to 127.0.0.1. Cloudflare provides the
public HTTPS endpoint. Keep this foreground terminal open while sharing.
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STARTUP_TIMEOUT_SECONDS = 30


def receiver_port() -> int:
    raw = os.environ.get("RWS_PORT", "8443")
    try:
        port = int(raw)
    except ValueError as exc:
        raise SystemExit("RWS_PORT must be a number between 1 and 65535.") from exc
    if not 1 <= port <= 65535:
        raise SystemExit("RWS_PORT must be between 1 and 65535.")
    return port


def wait_for_receiver(process: subprocess.Popen[bytes], port: int) -> bool:
    deadline = time.monotonic() + STARTUP_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        if process.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.2)
    return False


def stop_process(process: subprocess.Popen[bytes] | None, label: str) -> None:
    if process is None or process.poll() is not None:
        return
    print(f"\nStopping {label}…", flush=True)
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def main() -> int:
    cloudflared = shutil.which("cloudflared")
    if not cloudflared:
        print(
            "ERROR: cloudflared was not found in PATH. Install Cloudflare Tunnel, "
            "open a new terminal, then run this launcher again.",
            file=sys.stderr,
        )
        return 1

    port = receiver_port()
    env = os.environ.copy()
    env["RWS_NETWORK_MODE"] = "cloudflare"
    env["RWS_PORT"] = str(port)

    print("\n=== Remote Webcam Security Lab — Cloudflare HTTPS ===", flush=True)
    print("Starting receiver on 127.0.0.1 (loopback only)…", flush=True)
    receiver = subprocess.Popen(
        [sys.executable, str(ROOT / "server" / "app.py")],
        cwd=str(ROOT),
        env=env,
    )
    tunnel: subprocess.Popen[bytes] | None = None

    try:
        if not wait_for_receiver(receiver, port):
            print(
                "ERROR: receiver did not become ready. Check the receiver error "
                "above and confirm that the configured port is available.",
                file=sys.stderr,
            )
            return receiver.poll() or 1

        print("\nReceiver is ready.", flush=True)
        print(
            f"Internal origin: http://127.0.0.1:{port}/  "
            "(HTTP, loopback only; do NOT enter this URL on the remote client)",
            flush=True,
        )
        print(
            "Starting Cloudflare Quick Tunnel. Use only the public HTTPS "
            "https://…trycloudflare.com URL printed below on the remote client.",
            flush=True,
        )
        print("Keep this terminal open; press Ctrl+C to stop the tunnel and receiver.\n", flush=True)

        tunnel = subprocess.Popen(
            [cloudflared, "tunnel", "--url", f"http://127.0.0.1:{port}"],
            cwd=str(ROOT),
            env=env,
        )
        return tunnel.wait()
    except KeyboardInterrupt:
        print("\nShutdown requested.", flush=True)
        return 0
    finally:
        stop_process(tunnel, "Cloudflare tunnel")
        stop_process(receiver, "receiver")


if __name__ == "__main__":
    raise SystemExit(main())
