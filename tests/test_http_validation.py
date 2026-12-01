import http.client
import threading
import unittest
from unittest.mock import patch

from devpulse.server import DevPulseServer, Handler


class HTTPValidationTests(unittest.TestCase):
    def test_invalid_requests_never_scan(self):
        with DevPulseServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                with patch("devpulse.server.scan") as scan:
                    for target in (
                        "http://[invalid",
                        "http://example.org/api/scan?repo=a/b",
                        "/api/scan?repo=a/b&unknown=1",
                        "/api/scan?repo=a/b&static",
                        "/api/scan?repo=%FF",
                        "/api/scan?repo=a/b#fragment",
                    ):
                        with self.subTest(target=target):
                            conn = http.client.HTTPConnection(*server.server_address, timeout=2)
                            try:
                                conn.putrequest("GET", target, skip_host=True)
                                conn.putheader("Host", f"127.0.0.1:{server.server_port}")
                                conn.endheaders()
                                response = conn.getresponse()
                                self.assertEqual(response.status, 400)
                                response.read()
                            finally:
                                conn.close()
                    scan.assert_not_called()
            finally:
                server.shutdown()
                thread.join(timeout=2)
