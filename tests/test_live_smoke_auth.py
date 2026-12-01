import unittest
from unittest.mock import patch
from urllib.request import Request
from scripts.live_smoke import github_fetch


class SmokeAuthTests(unittest.TestCase):
    def test_token_is_unredirected_and_host_bound(self):
        with patch.dict('os.environ', {'DEVPULSE_SMOKE_TOKEN': 'test-token'}), patch('scripts.live_smoke.urlopen') as fetch:
            req = Request('https://api.github.com/repos/octocat/Hello-World')
            github_fetch(req, 12)
            self.assertEqual(req.unredirected_hdrs.get('Authorization'), 'Bearer test-token')
            self.assertNotIn('Authorization', req.headers)
            with self.assertRaises(RuntimeError):
                github_fetch(Request('https://api.osv.dev/v1/querybatch'), 12)
            fetch.assert_called_once_with(req, timeout=12)
