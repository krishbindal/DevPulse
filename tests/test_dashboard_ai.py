import json
import threading
import unittest
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from unittest.mock import patch
from devpulse.server import DevPulseServer, Handler

class DashboardAITest(unittest.TestCase):
    def test_opt_in_and_origin(self):
        with DevPulseServer(('127.0.0.1', 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                url = f'http://127.0.0.1:{server.server_port}/api/scan?repo=owner/repo&ai=1'
                with self.assertRaises(HTTPError) as error:
                    urlopen(url)
                self.assertEqual(error.exception.code, 403)
                with patch('devpulse.server.scan', return_value={}), patch('devpulse.server.explain', return_value={'mode':'deterministic','entries':[]}) as explain:
                    with urlopen(Request(url, headers={'Sec-Fetch-Site':'same-origin'})) as response:
                        self.assertEqual(json.load(response)['explanations']['mode'], 'deterministic')
                    explain.assert_called_once_with({'explanations':{'mode':'deterministic','entries':[]}}, None, enabled=False)
            finally:
                server.shutdown()
                worker.join()
