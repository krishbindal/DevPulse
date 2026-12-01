import json
import threading
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import Mock, patch

from devpulse.server import DevPulseServer, Handler


class DashboardAISelectionTests(unittest.TestCase):
    def test_selection_and_fallback_over_http(self):
        with DevPulseServer(('127.0.0.1', 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            self.addCleanup(worker.join)
            try:
                base = f'http://127.0.0.1:{server.server_port}/api/scan?repo=owner/repo'
                provider = Mock(side_effect=['[1,0]', '[0,0]'])
                server.ai_provider = provider

                def report(*args, **kwargs):
                    return {'languages': {'status': 'unavailable'},
                            'inventory': {'status': 'unavailable'}}

                def request(suffix):
                    with urlopen(Request(base + suffix, headers={
                            'Sec-Fetch-Site': 'same-origin'}), timeout=5) as response:
                        return json.load(response)

                with patch('devpulse.server.scan', side_effect=report):
                    self.assertNotIn('explanations', request(''))
                    provider.assert_not_called()
                    selected = request('&ai=1')['explanations']
                    self.assertEqual(selected['mode'], 'validated_selection')
                    self.assertEqual(selected['entries'][0]['evidence']['section'], 'inventory')
                    fallback = request('&ai=1')['explanations']
                    self.assertEqual(fallback['mode'], 'deterministic')
                    self.assertEqual(fallback['entries'][0]['evidence']['section'], 'languages')
                    self.assertEqual(provider.call_count, 2)
                    self.assertNotIn('explanations', request(''))
                    for suffix in ('&ai=2', '&ai=1&ai=0'):
                        with self.assertRaises(HTTPError) as error:
                            request(suffix)
                        self.assertEqual(error.exception.code, 400)
                    self.assertEqual(provider.call_count, 2)
            finally:
                server.shutdown()
