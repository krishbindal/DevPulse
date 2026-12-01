import http.client
import threading
import unittest
from unittest.mock import Mock, patch

from devpulse.server import DevPulseServer, Handler


class AIListenerBoundaryTests(unittest.TestCase):
    def test_wildcard_listener_rejects_ai_even_with_loopback_host(self):
        with DevPulseServer(('0.0.0.0', 0), Handler) as server:
            server.ai_provider = Mock()
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                with patch('devpulse.server.scan') as scan:
                    conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=5)
                    try:
                        conn.request('GET', '/api/scan?repo=owner/repo&ai=1',
                                     headers={'Sec-Fetch-Site': 'same-origin',
                                              'Host': f'127.0.0.1:{server.server_port}'})
                        response = conn.getresponse()
                        self.assertEqual(response.status, 403)
                        response.read()
                    finally:
                        conn.close()
                    scan.assert_not_called()
                    server.ai_provider.assert_not_called()
            finally:
                server.shutdown()
                worker.join()
