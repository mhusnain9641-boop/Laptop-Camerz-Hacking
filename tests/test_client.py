from __future__ import annotations

import unittest

import cv2
import numpy as np

from client.app import ReceiverClient, encode_frame, normalize_fingerprint

TOKEN = "A" * 43
FINGERPRINT = "a" * 64


class ReceiverClientValidationTests(unittest.TestCase):
    def test_accepts_quick_tunnel_url(self):
        client = ReceiverClient(
            "https://example-test.trycloudflare.com/", TOKEN, ""
        )
        self.assertTrue(client.is_quick_tunnel)
        self.assertEqual(client.port, 443)

    def test_accepts_http_only_for_loopback(self):
        client = ReceiverClient("http://127.0.0.1:8443/", TOKEN, "")
        self.assertEqual(client.scheme, "http")
        self.assertTrue(client.is_loopback_http)
        self.assertEqual(client.port, 8443)
        localhost = ReceiverClient("http://localhost:8443/", TOKEN, "")
        self.assertEqual(localhost.host, "127.0.0.1")

    def test_rejects_http_for_remote_or_lan_hosts(self):
        for url in (
            "http://192.168.1.20:8443/",
            "http://example.com/",
            "http://remote.example.net/",
            "http://[::1]:8443/",
        ):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "HTTPS"):
                ReceiverClient(url, TOKEN, "")

    def test_rejects_fingerprint_for_http(self):
        with self.assertRaisesRegex(ValueError, "Do not enter a TLS fingerprint"):
            ReceiverClient("http://localhost:8443/", TOKEN, FINGERPRINT)

    def test_rejects_url_with_path_or_query(self):
        for url in (
            "https://receiver.example.com/app",
            "https://receiver.example.com/?token=secret",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                ReceiverClient(url, TOKEN, FINGERPRINT)

    def test_rejects_url_credentials(self):
        with self.assertRaises(ValueError):
            ReceiverClient("https://user:pass@receiver.example.com/", TOKEN, FINGERPRINT)

    def test_rejects_invalid_port(self):
        with self.assertRaises(ValueError):
            ReceiverClient("https://receiver.example.com:99999/", TOKEN, FINGERPRINT)

    def test_requires_pin_for_lan(self):
        with self.assertRaisesRegex(ValueError, "fingerprint"):
            ReceiverClient("https://192.168.1.20:8443/", TOKEN, "")

    def test_quick_tunnel_does_not_accept_manual_pin(self):
        with self.assertRaisesRegex(ValueError, "leave the TLS fingerprint blank"):
            ReceiverClient("https://example-test.trycloudflare.com", TOKEN, FINGERPRINT)

    def test_fingerprint_parser_rejects_non_hex_characters(self):
        with self.assertRaises(ValueError):
            normalize_fingerprint("g" + FINGERPRINT)

    def test_frame_encoder_respects_receiver_dimensions_and_size(self):
        frame = np.zeros((2160, 3840, 3), dtype=np.uint8)
        payload = encode_frame(frame, 75)
        self.assertIsNotNone(payload)
        self.assertLessEqual(len(payload), 2 * 1024 * 1024)
        decoded = cv2.imdecode(np.frombuffer(payload, dtype=np.uint8), cv2.IMREAD_COLOR)
        self.assertLessEqual(decoded.shape[1], 1920)
        self.assertLessEqual(decoded.shape[0], 1080)


if __name__ == "__main__":
    unittest.main()
