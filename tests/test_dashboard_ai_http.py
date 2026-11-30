import http.client
import json
import threading
import unittest
from unittest.mock import patch

from devpulse.server import DevPulseServer, Handler


class DashboardAIHTTPTests(unittest.TestCase):
    def setUp(self):
        self.report = {'full_name': 'owner/repo', 'scanned_at': 'fixture'}
        self.provider = unittest.mock.Mock(return_value='invalid')
        self.server = DevPulseServer(('127.0.0.1', 0), Handler, provider=self.provider)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.worker.join, 2)
        self.addCleanup(self.server.shutdown)

    def request(self, suffix='', headers=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            conn.request('GET', '/api/scan?repo=owner/repo' + suffix, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.getheader('X-DevPulse-Cache'), json.loads(response.read())
        finally:
            conn.close()

    def test_opt_in_does_not_pollute_cached_report(self):
        selection = {'mode': 'deterministic', 'entries': []}
        with patch('devpulse.server.scan', return_value=self.report) as scan, patch('devpulse.server.cacheable', return_value=True), patch('devpulse.server.explain', return_value=selection) as explain:
            self.assertEqual(self.request(), (200, 'MISS', self.report))
            explain.assert_not_called()
            self.assertEqual(self.request('&ai=1'), (200, 'HIT', {**self.report, 'explanations': selection}))
            explain.assert_called_once_with(self.report, self.provider, enabled=True)
            self.assertEqual(self.request('&ai=0'), (200, 'HIT', self.report))
            scan.assert_called_once()

    def test_invalid_and_cross_origin_requests_do_not_scan(self):
        with patch('devpulse.server.scan') as scan:
            for suffix in ('&ai=2', '&ai=1&ai=0'):
                self.assertEqual(self.request(suffix)[0], 400)
            self.assertEqual(self.request('&ai=1', {'Sec-Fetch-Site': 'cross-site'})[0], 403)
            scan.assert_not_called()

    def test_busy_provider_falls_back_without_waiting(self):
        self.server.ai_slot.acquire()
        try:
            with patch('devpulse.server.scan', return_value=self.report), patch('devpulse.server.explain', return_value={'mode': 'deterministic', 'entries': []}) as explain:
                self.assertEqual(self.request('&ai=1')[0], 200)
                explain.assert_called_once_with(self.report, None, enabled=False)
        finally:
            self.server.ai_slot.release()
