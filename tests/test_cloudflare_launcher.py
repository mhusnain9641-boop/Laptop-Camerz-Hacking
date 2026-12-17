from __future__ import annotations

import contextlib
import io
import os
import unittest
from unittest.mock import MagicMock, patch

import run_receiver_cloudflare as launcher


class CloudflareLauncherTests(unittest.TestCase):
    def test_receiver_port_defaults_to_8443(self):
        with patch.dict(os.environ, {}, clear=True):
            self.assertEqual(launcher.receiver_port(), 8443)

    def test_receiver_port_rejects_invalid_value(self):
        with patch.dict(os.environ, {"RWS_PORT": "not-a-port"}, clear=True):
            with self.assertRaises(SystemExit):
                launcher.receiver_port()

    def test_receiver_port_rejects_out_of_range_value(self):
        with patch.dict(os.environ, {"RWS_PORT": "70000"}, clear=True):
            with self.assertRaises(SystemExit):
                launcher.receiver_port()

    def test_main_starts_public_tunnel_using_loopback_origin_and_cloudflare_mode(self):
        receiver = MagicMock()
        receiver.poll.return_value = None
        tunnel = MagicMock()
        tunnel.wait.return_value = 0
        output = io.StringIO()

        with (
            patch.object(launcher.shutil, "which", return_value="/usr/bin/cloudflared"),
            patch.object(launcher, "wait_for_receiver", return_value=True),
            patch.object(launcher.subprocess, "Popen", side_effect=[receiver, tunnel]) as popen,
            patch.object(launcher, "stop_process"),
            patch.dict(os.environ, {"RWS_PORT": "9443", "RWS_NETWORK_MODE": "lan"}, clear=True),
            contextlib.redirect_stdout(output),
        ):
            result = launcher.main()

        self.assertEqual(result, 0)
        self.assertEqual(popen.call_count, 2)
        server_args, server_kwargs = popen.call_args_list[0]
        self.assertEqual(server_args[0][-1].endswith("server/app.py"), True)
        self.assertEqual(server_kwargs["env"]["RWS_NETWORK_MODE"], "cloudflare")
        self.assertEqual(server_kwargs["env"]["RWS_PORT"], "9443")

        tunnel_args = popen.call_args_list[1][0][0]
        self.assertEqual(
            tunnel_args,
            ["/usr/bin/cloudflared", "tunnel", "--url", "http://127.0.0.1:9443"],
        )
        self.assertIn("public HTTPS", output.getvalue())
        self.assertIn("do NOT enter this URL on the remote client", output.getvalue())

    def test_main_fails_cleanly_when_cloudflared_is_missing(self):
        with patch.object(launcher.shutil, "which", return_value=None):
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(launcher.main(), 1)


if __name__ == "__main__":
    unittest.main()
