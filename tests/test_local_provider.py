import json
import unittest
from unittest.mock import patch

from devpulse.local_provider import ollama_provider, MAX_ENVELOPE_BYTES


class LocalProviderTests(unittest.TestCase):
    @patch("devpulse.local_provider.http.client.HTTPConnection")
    def test_success(self, factory):
        conn = factory.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"done": True, "response": "[0]"}).encode()
        self.assertEqual(ollama_provider("model:latest")("catalog"), "[0]")
        factory.assert_called_once_with("127.0.0.1", 11434, timeout=5)
        self.assertEqual(conn.request.call_args.args, ("POST", "/api/generate"))
        response.read.assert_called_once_with(MAX_ENVELOPE_BYTES + 1)
        conn.close.assert_called_once()

    @patch("devpulse.local_provider.http.client.HTTPConnection")
    def test_reject_bad_responses(self, factory):
        conn = factory.return_value
        response = conn.getresponse.return_value
        for status, raw in [(302, b""), (200, b"x" * (MAX_ENVELOPE_BYTES + 1)),
                            (200, b"{}"), (200, b"invalid"),
                            (200, json.dumps({"done": True, "response": "x" * 4097}).encode())]:
            with self.subTest(status=status, length=len(raw)):
                response.status = status
                response.read.return_value = raw
                conn.close.reset_mock()
                with self.assertRaises(ValueError):
                    ollama_provider("model")("catalog")
                conn.close.assert_called_once()

    @patch("devpulse.local_provider.http.client.HTTPConnection")
    def test_timeout_closes_connection(self, factory):
        conn = factory.return_value
        conn.getresponse.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            ollama_provider("model")("catalog")
        conn.close.assert_called_once()

    @patch("devpulse.local_provider.http.client.HTTPConnection")
    def test_invalid_input_no_connection(self, factory):
        for kwargs in [{"port": True}, {"port": 0}, {"timeout": float("nan")}, {"timeout": 31}]:
            with self.assertRaises(ValueError):
                ollama_provider("model", **kwargs)
        with self.assertRaises(ValueError):
            ollama_provider("bad model")
        with self.assertRaises(ValueError):
            ollama_provider("model")("x" * 8193)
        factory.assert_not_called()
