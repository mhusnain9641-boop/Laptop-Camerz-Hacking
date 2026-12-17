from __future__ import annotations

import os
import time
import unittest
from unittest.mock import patch

import cv2
import numpy as np

os.environ["RWS_NETWORK_MODE"] = "cloudflare"

from server import app as receiver  # noqa: E402


class ReceiverEndpointTests(unittest.TestCase):
    def setUp(self):
        with receiver.STATE_LOCK:
            receiver.RECEIVER_ENABLED = True
            receiver.LATEST_FRAME = None
            receiver.LATEST_DEVICE = ""
            receiver.LATEST_TIME = ""
            receiver.FRAME_TIMES.clear()
        self.client = receiver.app.test_client()
        self.base_url = "https://localhost"
        self.session_code = receiver.SESSION_TOKEN
        self.csrf_token = self._login()

    def _login(self) -> str:
        response = self.client.post(
            "/login",
            json={"token": self.session_code},
            base_url=self.base_url,
        )
        self.assertEqual(response.status_code, 200)
        return response.get_json()["csrf_token"]

    @staticmethod
    def _jpeg(width: int = 32, height: int = 24) -> bytes:
        ok, encoded = cv2.imencode(
            ".jpg", np.zeros((height, width, 3), dtype=np.uint8)
        )
        if not ok:
            raise RuntimeError("Could not create JPEG fixture")
        return encoded.tobytes()

    def _post_frame(self, payload: bytes | None = None):
        return self.client.post(
            "/api/frame",
            data=self._jpeg() if payload is None else payload,
            headers={
                "Authorization": f"Bearer {self.session_code}",
                "Content-Type": "image/jpeg",
                "X-Device-Name": "Test Laptop",
            },
            base_url=self.base_url,
        )

    def test_malformed_login_json_returns_400_not_500(self):
        response = self.client.post(
            "/login", data="[]", content_type="application/json", base_url=self.base_url
        )
        self.assertEqual(response.status_code, 400)

    def test_login_rejects_non_ascii_session_code_without_server_error(self):
        response = self.client.post(
            "/login", json={"token": "☃"}, base_url=self.base_url
        )
        self.assertEqual(response.status_code, 401)

    def test_login_rejects_wrong_session_code(self):
        response = self.client.post(
            "/login", json={"token": "wrong"}, base_url=self.base_url
        )
        self.assertEqual(response.status_code, 401)

    def test_security_headers_are_present(self):
        response = self.client.get("/", base_url=self.base_url)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(response.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("no-store", response.headers.get("Cache-Control", ""))

    def test_stop_requires_csrf_token(self):
        response = self.client.post("/api/stop", base_url=self.base_url)
        self.assertEqual(response.status_code, 403)
        self.assertTrue(receiver.RECEIVER_ENABLED)

    def test_valid_client_frame_is_accepted(self):
        response = self._post_frame()
        self.assertEqual(response.status_code, 200)
        self.assertIsNotNone(receiver.LATEST_FRAME)
        self.assertEqual(receiver.LATEST_DEVICE, "Test Laptop")

    def test_rejects_invalid_jpeg(self):
        response = self._post_frame(b"not-a-jpeg")
        self.assertEqual(response.status_code, 400)

    def test_rejects_oversized_dimensions_before_decode(self):
        oversized = cv2.imencode(
            ".jpg", np.zeros((1081, 1920, 3), dtype=np.uint8)
        )[1].tobytes()
        response = self._post_frame(oversized)
        self.assertEqual(response.status_code, 413)

    def test_frame_rate_is_limited(self):
        now = time.monotonic()
        with receiver.STATE_LOCK:
            receiver.FRAME_TIMES.clear()
            receiver.FRAME_TIMES.extend([now] * receiver.MAX_FRAMES_PER_SECOND)
        response = self._post_frame()
        self.assertEqual(response.status_code, 429)

    def test_rechecks_client_credential_inside_state_lock(self):
        with patch.object(receiver, "valid_client_token", side_effect=[True, False]):
            response = self._post_frame()
        self.assertEqual(response.status_code, 401)
        self.assertIsNone(receiver.LATEST_FRAME)

    def test_stop_race_does_not_commit_an_inflight_frame(self):
        with receiver.STATE_LOCK:
            receiver.RECEIVER_ENABLED = True
            receiver.FRAME_TIMES.clear()

        def stop_during_decode(_buffer, _mode):
            with receiver.STATE_LOCK:
                receiver.RECEIVER_ENABLED = False
                receiver.LATEST_FRAME = None
                receiver.LATEST_DEVICE = ""
                receiver.LATEST_TIME = ""
            return np.zeros((24, 32, 3), dtype=np.uint8)

        with patch.object(receiver.cv2, "imdecode", side_effect=stop_during_decode):
            response = self._post_frame()
        self.assertEqual(response.status_code, 403)
        self.assertIsNone(receiver.LATEST_FRAME)

    def test_stop_rotates_client_credential(self):
        previous_code = receiver.SESSION_TOKEN
        with patch("builtins.print"):
            stopped = self.client.post(
                "/api/stop",
                headers={"X-CSRF-Token": self.csrf_token},
                base_url=self.base_url,
            )
        self.assertEqual(stopped.status_code, 200)
        replacement_code = stopped.get_json()["session_code"]
        self.assertNotEqual(previous_code, replacement_code)
        self.assertEqual(len(replacement_code), 43)
        old_client = self.client.get(
            "/api/health",
            headers={"Authorization": f"Bearer {previous_code}"},
            base_url=self.base_url,
        )
        self.assertEqual(old_client.status_code, 401)

    def test_stop_and_restart_require_csrf_and_work(self):
        with patch("builtins.print"):
            stopped = self.client.post(
                "/api/stop",
                headers={"X-CSRF-Token": self.csrf_token},
                base_url=self.base_url,
            )
        self.assertEqual(stopped.status_code, 200)
        self.assertFalse(receiver.RECEIVER_ENABLED)

        restarted = self.client.post(
            "/api/restart",
            headers={"X-CSRF-Token": self.csrf_token},
            base_url=self.base_url,
        )
        self.assertEqual(restarted.status_code, 200)
        self.assertTrue(receiver.RECEIVER_ENABLED)
        self.assertEqual(restarted.get_json()["session_code"], receiver.SESSION_TOKEN)


if __name__ == "__main__":
    unittest.main()
