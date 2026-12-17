"""Consent-based private-network webcam receiver for a controlled security lab.

The receiver accepts frames only from an explicitly launched client that has
been configured with the current session token and pinned TLS certificate.
Frames are held in memory only and are never written to disk.
"""
from __future__ import annotations

import ipaddress
import os
import re
import secrets
import socket
import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import cv2
import numpy as np
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from flask import Flask, Response, jsonify, request, session

ROOT = Path(__file__).resolve().parent
CERT_DIR = ROOT / "certs"
CERT_FILE = CERT_DIR / "receiver.crt"
KEY_FILE = CERT_DIR / "receiver.key"
NETWORK_MODE = os.environ.get("RWS_NETWORK_MODE", "lan").strip().lower()
try:
    PORT = int(os.environ.get("RWS_PORT", "8443"))
except ValueError as exc:
    raise RuntimeError("RWS_PORT must be a number between 1 and 65535.") from exc
if not 1 <= PORT <= 65535:
    raise RuntimeError("RWS_PORT must be a number between 1 and 65535.")


def resolve_bind_host() -> str:
    """Choose a restricted listener for LAN or Cloudflare Quick Tunnel mode."""
    if NETWORK_MODE == "cloudflare":
        # cloudflared is the only intended public ingress. Keep the origin loopback-only.
        return "127.0.0.1"
    if NETWORK_MODE == "lan":
        return os.environ.get("RWS_HOST", "0.0.0.0").strip() or "0.0.0.0"
    raise RuntimeError("RWS_NETWORK_MODE must be either 'lan' or 'cloudflare'.")


HOST = resolve_bind_host()
MAX_FRAME_BYTES = 2 * 1024 * 1024
MAX_FRAME_WIDTH = 1920
MAX_FRAME_HEIGHT = 1080
MAX_FRAMES_PER_SECOND = 8
FRAME_TIMES: deque[float] = deque()

SESSION_TOKEN = secrets.token_urlsafe(32)
SESSION_GENERATION = 0
SESSION_SECRET = secrets.token_bytes(32)
STATE_LOCK = threading.Lock()
LATEST_FRAME: Optional[bytes] = None
LATEST_DEVICE = ""
LATEST_TIME = ""
RECEIVER_ENABLED = True

app = Flask(__name__)
app.secret_key = SESSION_SECRET
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Strict",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=2),
    MAX_CONTENT_LENGTH=MAX_FRAME_BYTES,
)


def _required_certificate_names() -> list[object]:
    """Return SAN entries required by the LAN dashboard URL."""
    required: list[object] = [
        x509.DNSName("localhost"),
        x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
    ]
    advertised_host = HOST if HOST not in ("0.0.0.0", "::") else local_ip()
    try:
        required.append(x509.IPAddress(ipaddress.ip_address(advertised_host)))
    except ValueError:
        required.append(x509.DNSName(advertised_host))
    return required


def ensure_certificate() -> str:
    """Create or validate the self-signed certificate and private-key pair."""
    CERT_DIR.mkdir(parents=True, exist_ok=True)
    required_names = _required_certificate_names()
    needs_certificate = not (CERT_FILE.exists() and KEY_FILE.exists())

    if not needs_certificate:
        try:
            current = x509.load_pem_x509_certificate(CERT_FILE.read_bytes())
            names = current.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value
            needs_certificate = any(name not in names for name in required_names)
            now_utc = datetime.now(timezone.utc)
            not_before = getattr(current, "not_valid_before_utc", None)
            if not_before is None:
                not_before = current.not_valid_before.replace(tzinfo=timezone.utc)
            not_after = getattr(current, "not_valid_after_utc", None)
            if not_after is None:
                not_after = current.not_valid_after.replace(tzinfo=timezone.utc)
            if now_utc < not_before or now_utc >= not_after:
                needs_certificate = True
            private_key = serialization.load_pem_private_key(KEY_FILE.read_bytes(), password=None)
            cert_public = current.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            key_public = private_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            if not secrets.compare_digest(cert_public, key_public):
                needs_certificate = True
        except (ValueError, TypeError, UnsupportedAlgorithm, x509.ExtensionNotFound, OSError):
            needs_certificate = True

    if needs_certificate:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "Remote Webcam Security Lab"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Authorized Test Lab"),
        ])
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName(required_names), critical=False)
            .sign(private_key, hashes.SHA256())
        )
        KEY_FILE.write_bytes(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ))
        try:
            KEY_FILE.chmod(0o600)
        except OSError:
            pass
        CERT_FILE.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))

    cert = x509.load_pem_x509_certificate(CERT_FILE.read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex()


def local_ip() -> str:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.connect(("192.0.2.1", 80))
        return sock.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        sock.close()


def valid_client_token() -> bool:
    supplied = request.headers.get("Authorization", "")
    expected = f"Bearer {SESSION_TOKEN}"
    return secrets.compare_digest(supplied.encode("utf-8"), expected.encode("ascii"))


def dashboard_login_required() -> bool:
    return session.get("dashboard_authenticated") is True


def dashboard_csrf_valid() -> bool:
    expected = session.get("csrf_token", "")
    supplied = request.headers.get("X-CSRF-Token", "")
    return bool(expected) and secrets.compare_digest(str(expected).encode("utf-8"), supplied.encode("utf-8"))


def jpeg_dimensions(data: bytes) -> Optional[tuple[int, int]]:
    """Read JPEG dimensions from its header before allocating a decoded image."""
    if len(data) < 4 or data[:2] != b"\xff\xd8":
        return None
    sof_markers = {0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF}
    position = 2
    while position < len(data):
        if data[position] != 0xFF:
            position += 1
            continue
        while position < len(data) and data[position] == 0xFF:
            position += 1
        if position >= len(data):
            return None
        marker = data[position]
        position += 1
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7 or marker == 0x01:
            continue
        if position + 2 > len(data):
            return None
        segment_length = int.from_bytes(data[position:position + 2], "big")
        if segment_length < 2 or position + segment_length > len(data):
            return None
        if marker in sof_markers:
            if segment_length < 7:
                return None
            height = int.from_bytes(data[position + 3:position + 5], "big")
            width = int.from_bytes(data[position + 5:position + 7], "big")
            return (width, height) if width > 0 and height > 0 else None
        if marker == 0xDA:  # Start of scan before a supported frame header.
            return None
        position += segment_length
    return None


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("Cache-Control", "no-store")
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Strict-Transport-Security", "max-age=86400")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; "
        "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'",
    )
    return response


@app.errorhandler(413)
def request_too_large(_error):
    return jsonify(ok=False, error="Request body is too large."), 413


@app.get("/")
def dashboard() -> str:
    return DASHBOARD_HTML


@app.post("/login")
def login():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify(ok=False, error="A JSON object containing the session code is required."), 400
    supplied = payload.get("token", "")
    if not isinstance(supplied, str):
        return jsonify(ok=False, error="Session code must be text."), 400
    supplied = supplied.strip()
    with STATE_LOCK:
        if not secrets.compare_digest(supplied.encode("utf-8"), SESSION_TOKEN.encode("ascii")):
            return jsonify(ok=False, error="Invalid session code."), 401
    session.clear()
    session.permanent = True
    csrf_token = secrets.token_urlsafe(32)
    session["dashboard_authenticated"] = True
    session["csrf_token"] = csrf_token
    return jsonify(ok=True, csrf_token=csrf_token)


@app.get("/api/health")
def health():
    if not valid_client_token():
        return jsonify(ok=False, error="Authentication failed."), 401
    with STATE_LOCK:
        if not valid_client_token():
            return jsonify(ok=False, error="Authentication failed."), 401
        enabled = RECEIVER_ENABLED
    if not enabled:
        return jsonify(ok=False, error="Receiver session has been stopped."), 403
    return jsonify(ok=True, receiver="ready")


@app.post("/api/frame")
def receive_frame():
    global LATEST_FRAME, LATEST_DEVICE, LATEST_TIME
    if not valid_client_token():
        return jsonify(ok=False, error="Authentication failed."), 401
    if request.mimetype != "image/jpeg":
        return jsonify(ok=False, error="Frame content type must be image/jpeg."), 415

    frame_data = request.get_data(cache=False)
    if not frame_data:
        return jsonify(ok=False, error="Frame is empty."), 400
    if len(frame_data) > MAX_FRAME_BYTES:
        return jsonify(ok=False, error="Frame is too large."), 413

    dimensions = jpeg_dimensions(frame_data)
    if dimensions is None:
        return jsonify(ok=False, error="Invalid JPEG frame header."), 400
    width, height = dimensions
    if width > MAX_FRAME_WIDTH or height > MAX_FRAME_HEIGHT:
        return jsonify(ok=False, error=f"Frame dimensions exceed {MAX_FRAME_WIDTH}x{MAX_FRAME_HEIGHT}."), 413

    now = time.monotonic()
    with STATE_LOCK:
        if not valid_client_token():
            return jsonify(ok=False, error="Authentication failed."), 401
        if not RECEIVER_ENABLED:
            return jsonify(ok=False, error="Receiver session has been stopped."), 403
        while FRAME_TIMES and now - FRAME_TIMES[0] >= 1.0:
            FRAME_TIMES.popleft()
        if len(FRAME_TIMES) >= MAX_FRAMES_PER_SECOND:
            return jsonify(ok=False, error="Frame rate limit exceeded; slow down uploads."), 429
        FRAME_TIMES.append(now)
        accepted_generation = SESSION_GENERATION

    try:
        decoded = cv2.imdecode(np.frombuffer(frame_data, dtype=np.uint8), cv2.IMREAD_COLOR)
    except cv2.error:
        decoded = None
    if decoded is None:
        return jsonify(ok=False, error="Invalid JPEG frame."), 400
    decoded_height, decoded_width = decoded.shape[:2]
    if decoded_width != width or decoded_height != height:
        return jsonify(ok=False, error="JPEG dimensions do not match the decoded frame."), 400

    device = request.headers.get("X-Device-Name", "Authorized client")
    device = re.sub(r"[^A-Za-z0-9 ._-]", "_", device)[:80].strip() or "Authorized client"
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")

    # Re-check the stopped state while committing the frame. This closes a race
    # where Stop could clear memory while an in-flight frame was being decoded.
    with STATE_LOCK:
        if not RECEIVER_ENABLED or SESSION_GENERATION != accepted_generation:
            return jsonify(ok=False, error="Receiver session changed or has been stopped."), 403
        LATEST_FRAME = frame_data
        LATEST_DEVICE = device
        LATEST_TIME = timestamp
    return jsonify(ok=True)


@app.get("/api/latest")
def latest_frame():
    if not dashboard_login_required():
        return jsonify(ok=False, error="Dashboard login required."), 401
    with STATE_LOCK:
        frame = LATEST_FRAME
    if frame is None:
        return Response(status=204, headers={"Cache-Control": "no-store"})
    return Response(frame, mimetype="image/jpeg", headers={"Cache-Control": "no-store, max-age=0"})


@app.get("/api/status")
def status():
    if not dashboard_login_required():
        return jsonify(ok=False, error="Dashboard login required."), 401
    with STATE_LOCK:
        return jsonify(
            receiver_enabled=RECEIVER_ENABLED,
            has_frame=LATEST_FRAME is not None,
            device=LATEST_DEVICE,
            timestamp=LATEST_TIME,
            session_code=SESSION_TOKEN,
        )


@app.post("/api/stop")
def stop_receiver():
    global RECEIVER_ENABLED, LATEST_FRAME, LATEST_DEVICE, LATEST_TIME, SESSION_TOKEN, SESSION_GENERATION
    if not dashboard_login_required():
        return jsonify(ok=False, error="Dashboard login required."), 401
    if not dashboard_csrf_valid():
        return jsonify(ok=False, error="Missing or invalid CSRF token."), 403
    with STATE_LOCK:
        RECEIVER_ENABLED = False
        SESSION_GENERATION += 1
        SESSION_TOKEN = secrets.token_urlsafe(32)
        LATEST_FRAME = None
        LATEST_DEVICE = ""
        LATEST_TIME = ""
        FRAME_TIMES.clear()
    print("\n[SECURITY] Receiver stopped; previous client credentials were invalidated.")
    print(f"[SESSION] Replacement session code: {SESSION_TOKEN}\n")
    return jsonify(ok=True, message="Receiver stopped. The previous client credential has been invalidated.", session_code=SESSION_TOKEN)


@app.post("/api/restart")
def restart_receiver():
    global RECEIVER_ENABLED
    if not dashboard_login_required():
        return jsonify(ok=False, error="Dashboard login required."), 401
    if not dashboard_csrf_valid():
        return jsonify(ok=False, error="Missing or invalid CSRF token."), 403
    with STATE_LOCK:
        RECEIVER_ENABLED = True
        FRAME_TIMES.clear()
    print(f"[SESSION] Current session code for the next manual client launch: {SESSION_TOKEN}")
    return jsonify(ok=True, message="Receiver re-enabled. Relaunch the client manually to resume sharing.", session_code=SESSION_TOKEN)


DASHBOARD_HTML = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Remote Webcam Security Lab</title>
<style>
:root{color-scheme:dark;font-family:Inter,Segoe UI,Arial,sans-serif;background:#0b1020;color:#e8edf8}
*{box-sizing:border-box}body{margin:0;min-height:100vh;background:radial-gradient(circle at 15% 0,#1b2a49 0,transparent 36%),#0b1020}
main{max-width:1050px;margin:0 auto;padding:32px 20px}.top{display:flex;justify-content:space-between;align-items:center;gap:20px;flex-wrap:wrap}
h1{font-size:clamp(24px,4vw,36px);margin:0}.sub{color:#9ba9c4;margin-top:8px}.panel{background:#121a2d;border:1px solid #293650;border-radius:18px;padding:22px;margin-top:24px;box-shadow:0 16px 50px #0004}
input{background:#0b1222;border:1px solid #394865;color:#fff;padding:13px;border-radius:10px;width:100%;font-size:15px;margin:10px 0 14px}button{border:0;border-radius:10px;padding:12px 18px;background:#77a8ff;color:#071120;font-weight:700;cursor:pointer}button.secondary{background:#293750;color:#eaf1ff}button.danger{background:#ff7575;color:#220909}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}.status{color:#a8b5ce;font-size:14px}.pill{display:inline-block;padding:6px 10px;border-radius:99px;background:#23334d;color:#b9d3ff;font-size:12px}.viewer{width:100%;max-height:66vh;object-fit:contain;background:#070b13;border-radius:12px;min-height:260px}.hidden{display:none}.notice{color:#adbad1;font-size:13px;line-height:1.6}.error{color:#ff9999}.success{color:#8fe0b0}
</style></head><body><main>
<div class="top"><div><h1>Remote Webcam Security Lab</h1><div class="sub">Authorized, visible camera-sharing test dashboard</div></div><span class="pill">TLS protected · In-memory frames</span></div>
<section class="panel" id="loginPanel"><h2>Dashboard sign-in</h2><p class="notice">Enter the current session code printed by the receiver terminal. A new code is printed whenever the receiver session is stopped.</p><form id="loginForm"><input id="token" type="password" autocomplete="off" placeholder="Session code" required><button type="submit">Connect to receiver</button></form><p id="loginMessage" class="status"></p></section>
<section class="panel hidden" id="viewerPanel"><div class="row" style="justify-content:space-between"><div><h2 style="margin:0 0 8px">Camera preview</h2><div id="status" class="status">Waiting for the terminal client…</div><p id="sessionCodeDisplay" class="notice">Session code is available after sign-in.</p></div><span id="receiverPill" class="pill">Receiver ready</span></div>
<div style="margin-top:18px"><img id="preview" class="viewer" alt="Waiting for the approved client to share a frame"></div>
<div class="row" style="margin-top:16px"><button class="danger" id="stopBtn">Stop receiver session</button><button class="secondary" id="restartBtn">Re-enable receiver</button></div>
<p id="actionMessage" class="notice">The camera operator must launch the terminal client locally. Camera access is not started remotely.</p></section>
<p class="notice" style="margin-top:20px">Lab use only. In Cloudflare Quick Tunnel mode, the local receiver binds to 127.0.0.1 and is reached through a temporary HTTPS URL. Keep the session code private and stop the tunnel after testing. The person operating the camera computer must deliberately launch the foreground terminal client; its terminal stays visible while the camera is active, and Ctrl+C stops sharing. Stopping the receiver clears the latest in-memory frame; also stop the client on its computer.</p>
</main><script>
const loginPanel=document.getElementById('loginPanel'),viewerPanel=document.getElementById('viewerPanel');let csrfToken='';
document.getElementById('loginForm').addEventListener('submit',async e=>{e.preventDefault();const msg=document.getElementById('loginMessage');msg.textContent='Connecting…';try{const r=await fetch('/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({token:document.getElementById('token').value})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Login failed');csrfToken=d.csrf_token||'';loginPanel.classList.add('hidden');viewerPanel.classList.remove('hidden');refresh();setInterval(refresh,1000);}catch(err){msg.textContent=err.message;msg.className='status error';}});
async function refresh(){try{const r=await fetch('/api/status');if(!r.ok)throw new Error('Dashboard session expired');const s=await r.json();document.getElementById('receiverPill').textContent=s.receiver_enabled?'Receiver ready':'Receiver stopped';document.getElementById('sessionCodeDisplay').textContent='Current session code for the manually launched client: '+s.session_code;document.getElementById('status').textContent=s.has_frame?`Receiving from ${s.device} · Last frame ${s.timestamp}`:(s.receiver_enabled?'Waiting for the terminal client…':'Receiver stopped');if(s.has_frame){document.getElementById('preview').src='/api/latest?v='+Date.now();}else{document.getElementById('preview').removeAttribute('src');}}catch(e){document.getElementById('status').textContent=e.message;}}
async function action(path){const out=document.getElementById('actionMessage');try{const r=await fetch(path,{method:'POST',headers:{'X-CSRF-Token':csrfToken}});const d=await r.json();if(!r.ok)throw new Error(d.error||'Action failed');out.textContent=(d.message||'Receiver updated.')+(d.session_code?' New session code for the next manual client launch: '+d.session_code:'');out.className='notice success';refresh();}catch(e){out.textContent=e.message;out.className='notice error';}}
document.getElementById('stopBtn').onclick=()=>action('/api/stop');document.getElementById('restartBtn').onclick=()=>action('/api/restart');
</script></body></html>'''


def main() -> None:
    if not 1 <= PORT <= 65535:
        raise SystemExit("RWS_PORT must be between 1 and 65535.")
    print("\n=== Remote Webcam Security Lab — Receiver ===")
    print("The camera operator must manually launch the foreground terminal client on an authorized device.")
    print(f"Network mode:  {NETWORK_MODE}")
    if NETWORK_MODE == "cloudflare":
        print(f"Internal origin: http://127.0.0.1:{PORT}/ (HTTP, loopback only; not the remote client URL)")
    else:
        print(f"Local URL:     https://127.0.0.1:{PORT}/")
    print(f"Session code:  {SESSION_TOKEN}")

    if NETWORK_MODE == "cloudflare":
        print("Origin binding: 127.0.0.1 only (not directly reachable from the LAN).")
        print("Public connection: HTTPS is provided by Cloudflare Tunnel.")
        print("Use the public https://....trycloudflare.com URL shown by cloudflared on the remote client; never use the internal HTTP origin there.")
        print("Leave the TLS fingerprint field blank for that Cloudflare URL; the client verifies its public TLS certificate normally.")
        print("The Quick Tunnel URL is public. A high-entropy session code is required for dashboard login and frame uploads.")
        print("Use only for temporary tests on devices you own or are authorized to operate.")
        app.run(host=HOST, port=PORT, threaded=True, debug=False, use_reloader=False)
        return

    fingerprint = ensure_certificate()
    ip = HOST if HOST not in ("0.0.0.0", "::") else local_ip()
    print(f"Dashboard:     https://{ip}:{PORT}/")
    print(f"TLS SHA-256:   {fingerprint}")
    print("Frames are held in memory only. Press CTRL+C to shut down.\n")
    app.run(host=HOST, port=PORT, ssl_context=(str(CERT_FILE), str(KEY_FILE)), threaded=True, debug=False, use_reloader=False)


if __name__ == "__main__":
    main()
