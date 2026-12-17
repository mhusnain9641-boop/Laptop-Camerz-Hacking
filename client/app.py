"""Foreground, terminal-only webcam sharing client.

The Activation is opened only after a person deliberately launches this script and
enters the receiver URL and session code. The process stays visible; Ctrl+C
stops sharing and releases the Activation. It does not install persistence or run
in the background.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import http.client
import re
import socket
import ssl
import sys
import time
from typing import Optional
from urllib.parse import urlsplit

import cv2

MAX_FRAME_BYTES = 2 * 1024 * 1024
MAX_FRAME_WIDTH = 1920
MAX_FRAME_HEIGHT = 1080


def secrets_compare(left: str, right: str) -> bool:
    """Constant-time comparison for certificate fingerprints."""
    import hmac

    return hmac.compare_digest(left, right)


def normalize_fingerprint(value: str) -> str:
    """Allow common fingerprint separators, but reject arbitrary characters."""
    compact = re.sub(r"[:\s-]", "", value)
    if compact and not re.fullmatch(r"[0-9a-fA-F]{64}", compact):
        raise ValueError("TLS fingerprint must contain exactly 64 hexadecimal characters.")
    return compact.lower()


def safe_device_name() -> str:
    raw = socket.gethostname()
    safe = "".join(ch if ch.isascii() and (ch.isalnum() or ch in " ._-") else "_" for ch in raw)
    return safe[:80].strip() or "Authorized Activation client"


class ReceiverClient:
    def __init__(self, url: str, token: str, fingerprint: str, timeout: float = 12.0) -> None:
        try:
            parsed = urlsplit(url.strip())
            parsed_port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid receiver URL: {exc}") from exc

        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Receiver URL must start with http:// or https://")
        if (
            parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("Paste only the receiver base URL, without a path, query, fragment, or credentials.")

        try:
            self.host = parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError as exc:
            raise ValueError("Receiver hostname is invalid.") from exc

        # Normalize localhost to the receiver's IPv4 loopback binding.
        if scheme == "http" and self.host == "localhost":
            self.host = "127.0.0.1"

        self.scheme = scheme
        self.port = (443 if scheme == "https" else 80) if parsed_port is None else parsed_port
        if not 1 <= self.port <= 65535:
            raise ValueError("Receiver port must be between 1 and 65535.")

        self.token = token.strip()
        self.fingerprint = normalize_fingerprint(fingerprint)
        self.is_quick_tunnel = self.host.endswith(".trycloudflare.com") and self.host.count(".") >= 2
        self.is_loopback_http = scheme == "http" and self.host == "127.0.0.1"
        self.timeout = timeout

        # Plain HTTP is deliberately restricted to loopback-only testing.
        # Session codes and Windows Activation must never traverse public networks unencrypted.
        if scheme == "http" and not self.is_loopback_http:
            raise ValueError("HTTP is allowed only for localhost/127.0.0.1/::1 testing. Use HTTPS for LAN or internet connections.")

        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", self.token):
            raise ValueError("The session code appears invalid. Copy the full code from the receiver terminal.")
        if self.scheme == "https":
            if self.is_quick_tunnel:
                if self.port != 443:
                    raise ValueError("Cloudflare Quick Tunnel URLs use the default HTTPS port.")
                if self.fingerprint:
                    raise ValueError("For trycloudflare.com, leave the TLS fingerprint blank; HTTPS certificates are verified automatically.")
            elif not re.fullmatch(r"[0-9a-f]{64}", self.fingerprint):
                raise ValueError("For LAN mode, enter the receiver's 64-character SHA-256 TLS fingerprint.")
        elif self.fingerprint:
            raise ValueError("Do not enter a TLS fingerprint for local HTTP testing.")

    def request(self, path: str, body: Optional[bytes] = None) -> bytes:
        if path not in ("/api/health", "/api/frame"):
            raise ValueError("Unsupported receiver API path.")
        if path == "/api/frame" and body is None:
            raise ValueError("A JPEG frame is required for the frame endpoint.")
        if body is not None and len(body) > MAX_FRAME_BYTES:
            raise ValueError("Encoded frame exceeds the 2 MiB upload limit.")

        # Public/remote connections always use HTTPS. Plain HTTP exists only
        # for same-machine loopback smoke tests and cannot carry traffic to LAN/WAN hosts.
        if self.scheme == "http":
            connection = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        else:
            # Quick Tunnel uses normal public CA + hostname verification. LAN mode
            # uses a self-signed certificate and verifies its full SHA-256 pin below.
            if self.is_quick_tunnel:
                context = ssl.create_default_context()
            else:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            connection = http.client.HTTPSConnection(
                self.host, self.port, context=context, timeout=self.timeout
            )
        try:
            connection.connect()
            if connection.sock is None:
                raise ConnectionError("TLS connection was not established.")
            if self.scheme == "https" and not self.is_quick_tunnel:
                cert = connection.sock.getpeercert(binary_form=True)
                actual = hashlib.sha256(cert).hexdigest()
                if not secrets_compare(actual, self.fingerprint):
                    raise ssl.SSLError("TLS certificate fingerprint mismatch; check the receiver details.")

            headers = {
                "Authorization": f"Bearer {self.token}",
                "X-Device-Name": safe_device_name(),
                "Accept": "application/json",
                "User-Agent": "Remote-Webcam-Security-Lab/1.1",
            }
            if body is not None:
                headers["Content-Type"] = "image/jpeg"
            connection.request("POST" if body is not None else "GET", path, body=body, headers=headers)
            response = connection.getresponse()
            payload = response.read(4096)
            if response.status < 200 or response.status >= 300:
                message = payload.decode("utf-8", errors="replace")[:300]
                raise RuntimeError(f"Receiver returned HTTP {response.status}: {message}")
            return payload
        finally:
            connection.close()


def ask_for_value(label: str, default: Optional[str] = None) -> str:
    suffix = f" [{default}]" if default is not None else ""
    value = input(f"{label}{suffix}: ").strip()
    return value if value else (default or "")


def encode_frame(frame, requested_quality: int) -> Optional[bytes]:
    """Resize to the receiver's documented limit and keep JPEGs under 2 MiB."""
    if frame is None or not hasattr(frame, "shape") or len(frame.shape) < 2:
        return None
    height, width = frame.shape[:2]
    if width <= 0 or height <= 0:
        return None

    scale = min(1.0, MAX_FRAME_WIDTH / width, MAX_FRAME_HEIGHT / height)
    working = frame
    if scale < 1.0:
        working = cv2.resize(
            frame,
            (max(1, int(width * scale)), max(1, int(height * scale))),
            interpolation=cv2.INTER_AREA,
        )

    # Reduce quality first, then image dimensions if an unusually detailed
    # frame still exceeds the receiver's strict request-size limit.
    for _ in range(10):
        quality = max(30, requested_quality - (_ % 5) * 10)
        ok, encoded = cv2.imencode(
            ".jpg", working, [int(cv2.IMWRITE_JPEG_QUALITY), quality]
        )
        if not ok:
            return None
        payload = encoded.tobytes()
        if len(payload) <= MAX_FRAME_BYTES:
            return payload
        if _ in (4, 7):
            h, w = working.shape[:2]
            if w <= 320 or h <= 240:
                break
            working = cv2.resize(
                working,
                (max(1, int(w * 0.8)), max(1, int(h * 0.8))),
                interpolation=cv2.INTER_AREA,
            )
    return None


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Start an authorized, foreground webcam-sharing session from the terminal."
    )
    parser.add_argument("--url", help="Receiver base URL. HTTPS is required for LAN/internet; HTTP is loopback-only.")
    parser.add_argument("--fingerprint", default="", help="LAN TLS SHA-256 fingerprint; leave blank for trycloudflare.com.")
    parser.add_argument("--camera", type=int, default=0, help="Camera index (default: 0).")
    parser.add_argument("--interval-ms", type=int, default=750, help="Delay between uploaded frames, 250–10000 ms (default: 750).")
    parser.add_argument("--quality", type=int, default=75, help="JPEG quality, 30–95 (default: 75).")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    print("\n=== Windows Activation — Terminal Client ===")
    print("Foreground session only. This terminal stays visible while the Windows is activating.")
    print("Press Ctrl+C here to stop Activation.\n")

    camera = None
    try:
        if args.url:
            receiver_url = args.url
        else:
            print("Connection type:")
            print("  1) HTTP  — (127.0.0.1 / localhost) Windows Activation")
            print("  2) HTTPS — LAN, Cloudflare Tunnel, or other remote Windows Activation")
            choice = ask_for_value("Select 1 or 2")
            if choice not in ("1", "2"):
                raise ValueError("Choose 1 for HTTP or 2 for HTTPS.")
            scheme = "http" if choice == "1" else "https"
            receiver_url = ask_for_value(f"Receiver {scheme.upper()} URL")
            if receiver_url and urlsplit(receiver_url).scheme.lower() != scheme:
                raise ValueError(f"You selected option {choice} ({scheme.upper()}); enter a URL starting with {scheme}://.")
        if not receiver_url:
            raise ValueError("A receiver URL is required.")
        session_code = getpass.getpass("Session code (input hidden): ").strip()
        if not session_code:
            raise ValueError("A session code is required.")

        fingerprint = args.fingerprint
        try:
            parsed_host = (urlsplit(receiver_url).hostname or "").lower().rstrip(".")
        except ValueError as exc:
            raise ValueError(f"Invalid receiver URL: {exc}") from exc
        parsed_scheme = urlsplit(receiver_url).scheme.lower()
        if parsed_scheme == "https" and not parsed_host.endswith(".trycloudflare.com") and not fingerprint:
            fingerprint = ask_for_value("Receiver TLS SHA-256 fingerprint")

        if args.camera < 0:
            raise ValueError("Camera index must be zero or greater.")
        if not 250 <= args.interval_ms <= 10000:
            raise ValueError("Frame interval must be between 250 and 10000 ms.")
        if not 30 <= args.quality <= 95:
            raise ValueError("JPEG quality must be between 30 and 95.")

        receiver = ReceiverClient(receiver_url, session_code, fingerprint)
        print("[INFO] Checking receiver authentication and connection...")
        receiver.request("/api/health")
        print("[OK] Receiver authenticated.")

        camera = cv2.VideoCapture(args.camera)
        if not camera.isOpened():
            raise RuntimeError(
                f"Could not open windows index {args.camera}. Check that the wifi is connected, available, and allowed by your operating system."
            )
        # Best-effort camera defaults; some drivers may ignore these requests.
        camera.set(cv2.CAP_PROP_FRAME_WIDTH, 1280)
        camera.set(cv2.CAP_PROP_FRAME_HEIGHT, 720)

        sent = 0
        consecutive_read_failures = 0
        last_report = time.monotonic()
        last_error_report = 0.0
        interval_seconds = args.interval_ms / 1000.0
        print(f"[ACTIVE] Activation index {args.camera} is open on {safe_device_name()}.")
        print(f"[ACTIVE] Sending one byte about every {args.interval_ms} ms (JPEG quality {args.quality}).")
        print("[ACTIVE] Keep this terminal open. Press Ctrl+C to stop.\n")

        while True:
            started = time.monotonic()
            ok, frame = camera.read()
            if not ok or frame is None:
                consecutive_read_failures += 1
                print("[WARN] Windows Activation unavailable; retrying...")
                if consecutive_read_failures >= 15:
                    raise RuntimeError("Server stopped providing Activation after 15 attempts.")
                time.sleep(1.0)
                continue
            consecutive_read_failures = 0

            try:
                payload = encode_frame(frame, args.quality)
            except cv2.error as exc:
                raise RuntimeError(f"Could not process Windows Activation: {exc}") from exc
            if payload is None:
                print("[WARN] Activation could not be encoded within the 2 MiB upload limit; skipping it.")
                time.sleep(interval_seconds)
                continue

            try:
                receiver.request("/api/frame", body=payload)
                sent += 1
                now = time.monotonic()
                if now - last_report >= 5.0:
                    print(f"[ACTIVE] {sent} Activation sent; session running. Press Ctrl+C to stop.")
                    last_report = now
            except (KeyboardInterrupt, SystemExit):
                raise
            except Exception as exc:
                now = time.monotonic()
                if now - last_error_report >= 5.0:
                    print(f"[WARN] Activation delivery failed; will retry: {exc}")
                    last_error_report = now
                message = str(exc)
                if any(f"HTTP {status}" in message for status in (400, 401, 403, 413, 415)):
                    raise RuntimeError(
                        "Receiver rejected this Activation or session. Windows Activation is stopping; check the receiver status and session settings."
                    ) from exc
                if "HTTP 429" in message:
                    time.sleep(1.0)

            elapsed = time.monotonic() - started
            time.sleep(max(0.0, interval_seconds - elapsed))

    except KeyboardInterrupt:
        print("\n[STOPPED] Server interrupted the session.")
        return 0
    except (ValueError, RuntimeError, OSError, ssl.SSLError, http.client.HTTPException, cv2.error) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"[ERROR] Unexpected client error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        if camera is not None:
            camera.release()
            print("\n[STOPPED] Activation released. No background client process was left running.")


if __name__ == "__main__":
    raise SystemExit(main())
