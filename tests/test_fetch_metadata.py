import http.client
import threading
import unittest
from unittest.mock import patch

from devpulse.server import DevPulseServer, Handler


class FetchMetadataTests(unittest.TestCase):
    def test_scan_fetch_metadata(self):
        with DevPulseServer(("127.0.0.1", 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                with patch("devpulse.server.scan") as scan:
                    for values in (["cross-site"], ["same-site"], ["invalid"], ["same-origin", "cross-site"]):
                        with self.subTest(values=values):
                            conn = http.client.HTTPConnection(*server.server_address, timeout=2)
                            try:
                                conn.putrequest("GET", "/api/scan?repo=a/b")
                                for value in values:
                                    conn.putheader("Sec-Fetch-Site", value)
                                conn.endheaders()
                                response = conn.getresponse()
                                self.assertEqual(response.status, 403)
                                response.read()
                            finally:
                                conn.close()
                    scan.assert_not_called()
                    # Invalid repo input should reach ordinary validation for allowed clients.
                    for headers in ({}, {"Sec-Fetch-Site": "same-origin"}, {"Sec-Fetch-Site": "none"}):
                        with self.subTest(headers=headers):
                            conn = http.client.HTTPConnection(*server.server_address, timeout=2)
                            try:
                                conn.request("GET", "/api/scan", headers=headers)
                                response = conn.getresponse()
                                self.assertEqual(response.status, 400)
                                response.read()
                            finally:
                                conn.close()
                    scan.assert_not_called()
            finally:
                server.shutdown()
                thread.join(timeout=2)
