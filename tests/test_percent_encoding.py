import http.client
import threading
import unittest
from unittest.mock import patch

from devpulse.server import DevPulseServer, Handler


class PercentEncodingTests(unittest.TestCase):
    def test_malformed_escapes_never_scan(self):
        with DevPulseServer(('127.0.0.1', 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch('devpulse.server.scan') as scan:
                    for suffix in ('%', '%0', '%GG', '%2G'):
                        with self.subTest(suffix=suffix):
                            conn = http.client.HTTPConnection(
                                '127.0.0.1', server.server_port, timeout=3)
                            try:
                                conn.request('GET', '/api/scan?repo=owner/repo' + suffix)
                                response = conn.getresponse()
                                self.assertEqual(response.status, 400)
                                self.assertIn(b'Invalid percent encoding', response.read())
                            finally:
                                conn.close()
                    scan.assert_not_called()
            finally:
                server.shutdown()
                worker.join(timeout=3)
