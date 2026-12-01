import http.client
import threading
import unittest
from unittest.mock import patch
from devpulse.server import DevPulseServer, Handler


class LoopbackHostTests(unittest.TestCase):
    def test_untrusted_host_rejected_before_scan(self):
        with DevPulseServer(('127.0.0.1', 0), Handler) as server:
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                with patch('devpulse.server.scan', return_value={'full_name':'a/b'}) as scan:
                    for host, expected in [('attacker.example',403),
                                           (f'localhost:{server.server_port}',200),
                                           (f'127.0.0.1:{server.server_port}',200)]:
                        conn = http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                        try:
                            conn.request('GET','/api/scan?repo=a/b',headers={'Host':host})
                            response=conn.getresponse()
                            response.read()
                            self.assertEqual(response.status,expected)
                        finally:
                            conn.close()
                    for hosts in ([], [f'localhost:{server.server_port}'] * 2):
                        conn = http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                        try:
                            conn.putrequest('GET','/api/scan?repo=a/b',skip_host=True)
                            for host in hosts:
                                conn.putheader('Host',host)
                            conn.endheaders()
                            response=conn.getresponse()
                            response.read()
                            self.assertEqual(response.status,403)
                        finally:
                            conn.close()
                    self.assertEqual(scan.call_count,2)
            finally:
                server.shutdown()
                thread.join(3)
