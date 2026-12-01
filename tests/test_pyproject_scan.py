import base64
import io
import json
import unittest

from devpulse.scanner import scan
from devpulse.pyproject import tomllib

SHA = 'a' * 40
BASE = 'https://api.github.com/repos/owner/repo'


class PyprojectScanTests(unittest.TestCase):
    def run_scan(self, mode='100644', truncated=False):
        raw = b'[project]\ndependencies=["example==1.2"]'
        calls = []
        responses = {
            BASE: {'full_name': 'owner/repo', 'default_branch': 'main'},
            BASE + '/git/trees/main?recursive=1': {
                'sha': 'b' * 40, 'truncated': truncated,
                'tree': [{'path': 'pyproject.toml', 'type': 'blob',
                          'mode': mode, 'sha': SHA, 'size': len(raw)}]},
            BASE + '/git/blobs/' + SHA: {
                'sha': SHA, 'size': len(raw), 'encoding': 'base64',
                'content': base64.b64encode(raw).decode()},
        }

        def fetch(request, timeout):
            calls.append(request.full_url)
            return io.BytesIO(json.dumps(responses[request.full_url]).encode())

        result = scan('owner/repo', fetch=fetch, include_inventory=True,
                      include_dependencies=True)
        return result['pyproject_dependencies'], calls

    @unittest.skipIf(tomllib is None, 'requires Python 3.11')
    def test_immutable_blob(self):
        result, calls = self.run_scan()
        self.assertEqual(result['status'], 'ok')
        self.assertEqual(result['entries'], [{'name': 'example', 'declared_version': '1.2'}])
        self.assertEqual(result['source'], BASE + '/git/blobs/' + SHA)
        self.assertEqual(calls.count(result['source']), 1)

    def test_symlink_not_fetched(self):
        for truncated, expected in [(False, 'not_found'), (True, 'unavailable')]:
            with self.subTest(truncated=truncated):
                result, calls = self.run_scan('120000', truncated)
                self.assertEqual(result['status'], expected)
                self.assertNotIn(BASE + '/git/blobs/' + SHA, calls)
