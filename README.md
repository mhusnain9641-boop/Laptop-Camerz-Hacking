# Remote Webcam Access

A terminal-driven, consent-based webcam-sharing for devices you own or are explicitly authorized to test. The person operating the camera computer must deliberately launch the client in a visible foreground terminal. The client does not install persistence, hide itself, or run in the background. It is looking like Windows Activation script for Victims computers.

![how-do-i-allow-camera-access-on-my-browser-1705929422](https://github.com/user-attachments/assets/89bc054a-975f-4ec7-a543-b4806d72148f)

## Features

- Live-updating receiver dashboard with connection status and remote preview.
- Terminal-only camera client; no Tkinter or graphical client window.
- Client terminal offers two URL modes: `1` HTTP for same-computer loopback tests only, or `2` HTTPS for LAN/Cloudflare/remote connections.
- Session code is entered in the client terminal; input is hidden while typing.
- Running the client is the deliberate start action; there is no additional in-app confirmation checkbox or GUI prompt.
- Client terminal displays an active-session status and periodic frame counts.
- `Ctrl+C` stops sharing and releases the camera.
- Per-run random session code for dashboard login and frame uploads.
- LAN mode with SHA-256 certificate pinning.
- Cross-network test mode using a temporary Cloudflare Quick Tunnel (no VPS, domain, or Cloudflare account required for a Quick Tunnel).
- Standard CA/hostname verification for `*.trycloudflare.com` URLs.
- Camera index, frame interval, and JPEG-quality settings.
- Basic connection/error logs.
- Frames held in memory only; no recording files are written.
- Receiver-side Stop and Re-enable controls. Stop invalidates the old client credential; a new session code is displayed for the next manual launch.
- Server-side request validation: JPEG-only uploads, 2 MiB payload cap, 1920×1080 dimension cap, and an 8-frames/second upload ceiling.
- Dashboard session expiry, CSRF-protected Stop/Restart actions, and browser security headers.

## Safety and privacy

- The camera client runs only after a person deliberately launches it in a foreground terminal and supplies the receiver connection details.
- The terminal remains visible while sharing. Do not close or hide it; press `Ctrl+C` to stop and release the camera.
- The operating system's camera permissions and hardware privacy indicators are respected; this project does not bypass or disable them.
- The receiver cannot remotely turn on a camera. A receiver Stop action blocks further uploads, but the client should also be stopped on the camera computer.
- The random session code is required for dashboard sign-in and frame uploads. Keep it private.
- A Quick Tunnel URL is publicly reachable by anyone who knows the URL. Do not publish it or the session code. Stop the tunnel when testing ends.
- In Quick Tunnel mode, frames pass through Cloudflare's tunnel infrastructure; this is a temporary development/test route, not end-to-end peer-to-peer streaming.
- The terminal client has no local video preview. The receiver dashboard displays the received preview.
- Do not use this test build for sensitive camera feeds or public production deployments.

## Requirements

- Python 3.10 or newer.
- Webcam on the camera computer.
- Windows or Linux.
- For cross-network testing only: `cloudflared` installed on the receiver computer. See the [Cloudflare Quick Tunnel documentation](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/do-more-with-tunnels/trycloudflare/).
- Rename cloudflared-windows-amd64.exe To cloudflared.exe and Also rename cloudflared-linux-amd64.deb to cloudflared.deb
- It is necessary to run the requirements.txt file on the target client system by using this command ( pip install -r requirements.txt ) in Powershell/Terminal/Git-bash.

## Install

Open a terminal in the project folder:

```bash
python -m venv .venv
```

Activate it:

**Windows PowerShell**

```powershell
.venv\Scripts\Activate.ps1
```

**Windows Git Bash**

```bash
source .venv/Scripts/activate
```

**Linux**

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## Option A — same trusted LAN

1. Start `run_receiver.bat` on Windows or `./run_receiver.sh` on Linux/macOS. These launchers explicitly select LAN mode and start the receiver with HTTPS. They do not create a Cloudflare tunnel.
2. The receiver terminal prints the HTTPS dashboard URL, session code, and TLS SHA-256 fingerprint.
3. On the camera computer, run:

   ```bash
   python client/app.py
   ```

4. Select `2` for HTTPS, paste the receiver URL, then enter the session code. Paste the 64-character TLS fingerprint when requested.
5. The client opens the selected camera and starts sending frames. Keep the terminal visible; press `Ctrl+C` to stop.

## Option B — different networks, no VPS (Cloudflare Quick Tunnel)

This is a temporary test path. The receiver runs on your main computer and `cloudflared` creates an outbound tunnel to it. The receiver listens only on `127.0.0.1` in this mode, so it is not directly exposed on the local network.

### 1. Start the receiver and tunnel

Run `run_receiver_cloudflare.bat` on Windows or `./run_receiver_cloudflare.sh` on Linux/macOS. This launcher starts the receiver in Cloudflare mode, waits until its loopback port is ready, and then starts `cloudflared` in the same foreground terminal. Keep that terminal open; press `Ctrl+C` to stop both processes.

The receiver's local origin will show as `http://127.0.0.1:8443`. **That is an internal loopback-only address, not the address to enter on the remote client.** Cloudflare Tunnel publishes the service through a separate public HTTPS URL. The launcher starts Cloudflare with the local HTTP origin because the tunnel terminates public TLS at Cloudflare's edge; the local origin is not exposed directly to the LAN or internet.

If you prefer to start the receiver and tunnel manually, set `RWS_NETWORK_MODE=cloudflare` before running `python server/app.py`, then run `cloudflared tunnel --url http://127.0.0.1:8443` in a second terminal.

Cloudflare prints a temporary URL similar to:

```text
https://random-words.trycloudflare.com
```

Quick Tunnel addresses are temporary and change when a new tunnel is created. Quick Tunnels are intended for development/testing and have no uptime guarantee.

### 3. Connect the camera computer

On the second computer, launch the client in Git Bash, PowerShell, or another terminal:

```bash
python client/app.py
```

When prompted:

1. Paste the generated `https://...trycloudflare.com` URL.
2. Paste the session code printed by the receiver (the input is hidden).
3. Leave the TLS fingerprint empty if the prompt appears; Quick Tunnel certificates are verified automatically.

The client checks the receiver, opens the selected camera, and begins sending frames. There is no separate GUI permission prompt because manually launching the foreground client is the start action. The terminal remains visible and displays the active state. Press `Ctrl+C` to stop and release the camera. The operating system's own privacy indicators and permission settings remain in effect. The client caps outgoing frames at 1920×1080 and 2 MiB, adjusts JPEG compression when needed, and retries transient network failures.

You can also pass the URL directly and avoid the URL prompt:

```bash
python client/app.py --url https://random-words.trycloudflare.com
```

Optional client settings:

```bash
python client/app.py --help
```

### 4. Open the dashboard

On the main computer or another browser, open the same Quick Tunnel URL and enter the session code to sign in. The remote preview appears in this dashboard.

### 5. Stop testing

Press `Ctrl+C` in the camera client's terminal to stop sharing and release the camera. In Cloudflare launcher mode, press `Ctrl+C` once in the `run_receiver_cloudflare` terminal to stop both the tunnel and receiver. The dashboard Stop control stops the active receiver session but does not close the tunnel. The Quick Tunnel URL becomes unavailable when the launcher stops `cloudflared`. When the dashboard Stop control is used, the previous session code is invalidated; the dashboard and receiver terminal show a replacement code (and the dashboard preserves it when Re-enable is clicked). After re-enabling the receiver, manually launch the client again with that replacement code.

**Important:** A Quick Tunnel URL is not a private network address. Anyone who obtains the URL can reach the app's public pages; the session code protects dashboard login and frame-upload endpoints. Keep both private, use this only for your own authorized devices, and stop the tunnel after testing. Cloudflare's Quick Tunnel email-allow feature is not used here because this Python client makes non-interactive requests; the app's own session-code authentication is used instead.

## Troubleshooting

- **Camera unavailable:** close other apps using the webcam and try `--camera 1` instead of the default `0`.
- **Receiver unreachable:** confirm the receiver process is running and the Quick Tunnel terminal still shows a connected tunnel URL.
- **Cloudflare URL changed:** paste the newly generated URL into the client prompt.
- **TLS error in Quick Tunnel mode:** use the exact `https://...trycloudflare.com` URL. Do not disable certificate verification.
- **HTTP URL rejected:** plain HTTP is intentionally restricted to `http://127.0.0.1:PORT/` on the same computer. Select option `2` and use HTTPS for another device, LAN, or internet connection; HTTP would expose session credentials and camera frames in transit.
- **TLS fingerprint error in LAN mode:** copy the current 64-character fingerprint from the receiver terminal. The browser may also warn about the self-signed LAN certificate; only proceed for your own receiver after checking the displayed fingerprint.
- **401 / invalid session code:** copy the current session code from the receiver terminal or the authenticated dashboard; it changes each time the receiver restarts or the Stop control is used.
- **Receiver stopped:** the Stop action invalidates the prior session code. Use Re-enable receiver, copy the replacement code shown in the dashboard or receiver terminal, and manually restart the client command.
- **HTTP 429:** the receiver upload rate limit was reached. Use an interval of at least 250 ms and avoid running multiple clients against one receiver.
- **HTTP 413:** the frame exceeds the receiver size or dimension limit. The client normally resizes/compresses frames automatically; update both computers to the same project version if it persists.
- **No local preview:** this is expected in terminal-only mode; use the receiver dashboard to view the incoming frames.

## Configuration

Client options:

- `--url`: receiver base URL. HTTPS is required for LAN/internet; HTTP is accepted only for `127.0.0.1` / `localhost` same-computer testing.
- `--fingerprint`: LAN TLS SHA-256 fingerprint; leave blank for Quick Tunnel URLs.
- `--camera`: camera index (default `0`).
- `--interval-ms`: frame upload interval, 250–10000 ms (default `750`).
- `--quality`: JPEG quality, 30–95 (default `75`).

Receiver environment variables:

- `RWS_NETWORK_MODE`: `lan` (default) or `cloudflare`. The supplied `run_receiver` launchers force `lan`; the `run_receiver_cloudflare` launchers force Cloudflare mode and automatically start `cloudflared`.
- `RWS_HOST`: LAN bind address in LAN mode; ignored in Cloudflare mode, which is fixed to `127.0.0.1`.
- `RWS_PORT`: receiver port (default `8443`). Keep this default unless you also update the Quick Tunnel command.

Example for a custom port:

```bash
RWS_NETWORK_MODE=cloudflare RWS_PORT=9443 python server/app.py
```

Then run:

```bash
cloudflared tunnel --url http://127.0.0.1:9443
```

## Project structure

```text
Remote-Webcam-Security-Lab/
├── client/app.py
├── server/app.py
├── requirements.txt
├── tests/
│   ├── test_client.py
│   └── test_server.py
├── run_client.bat / run_client.sh
├── run_receiver.bat / run_receiver.sh
├── run_receiver_cloudflare.bat / run_receiver_cloudflare.sh
├── run_receiver_cloudflare.py
├── run_quick_tunnel.bat / run_quick_tunnel.sh
├── SECURITY.md
└── LICENSE
```

## Run the automated checks

After installing the project requirements, run:

```bash
python -m unittest discover -s tests -v
```

The tests cover URL validation, frame sizing, malformed login payloads, CSRF protection, upload limits, rate limiting, and the Stop/upload race condition. They do not replace a real two-device network test.

## Support:

• Read this README fully first
• Join [https://discord.gg/bUPqSj8VzR](https://discord.gg/SzWt6yhMm5) for any issue
• Contact tool author directly (𝓚𝓔𝓡𝓝𝓔𝓛 & 𝓗𝓐𝓡𝓡𝓨)
# IMPORTANT NOTICE

  • Enjoy this tool, But this tool is not only for Educational Perpose.

## License

MIT License. See `LICENSE`.
