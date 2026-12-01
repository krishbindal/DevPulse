import base64
import unittest
from unittest.mock import patch
from devpulse.pyproject import summarize_pyproject, tomllib

SHA = 'a' * 40


def blob(text):
    raw = text.encode()
    return {'sha': SHA, 'size': len(raw), 'encoding': 'base64',
            'content': base64.b64encode(raw).decode()}


class PyprojectTests(unittest.TestCase):
    @unittest.skipIf(tomllib is None, 'requires Python 3.11')
    def test_declarations(self):
        result = summarize_pyproject(blob('[project]\ndependencies=["Foo_Bar==1.2", "requests", "x>=2", "y @ https://example.org/secret"]'), SHA)
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['unsupported_declarations'], 2)
        self.assertEqual(result['entries'], [{'name': 'foo-bar', 'declared_version': '1.2'},
                                             {'name': 'requests', 'declared_version': None}])
        self.assertNotIn('secret', str(result))

    @unittest.skipIf(tomllib is None, 'requires Python 3.11')
    def test_dynamic_and_invalid(self):
        self.assertEqual(summarize_pyproject(blob('[project]\ndynamic=["dependencies"]'), SHA)['status'], 'partial')
        with self.assertRaises(ValueError):
            summarize_pyproject(blob('[project]\ndependencies=123'), SHA)

    @unittest.skipIf(tomllib is None, 'requires Python 3.11')
    def test_cap(self):
        result = summarize_pyproject(blob('[project]\ndependencies=[' + ','.join(['"pkg"'] * 201) + ']'), SHA)
        self.assertTrue(result['entries_truncated'])
        self.assertEqual(len(result['entries']), 200)

    def test_unsupported_runtime(self):
        with patch('devpulse.pyproject.tomllib', None):
            self.assertEqual(summarize_pyproject(blob(''), SHA)['status'], 'unavailable')
