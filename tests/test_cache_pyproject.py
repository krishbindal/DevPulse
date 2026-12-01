import unittest
from devpulse.scan_gate import cacheable


class CachePyprojectTests(unittest.TestCase):
    def test_coverage(self):
        report = {'scanned_at': 'fixture'}
        for key in ('languages','inventory','ci','npm_dependencies','python_dependencies','npm_lockfile','advisories','static_python','practices','recommendations'):
            report[key] = {'status': 'ok'}
        self.assertFalse(cacheable(report))
        for status in ('partial','unavailable','ok','not_found','not_analyzed'):
            report['pyproject_dependencies'] = {'status': status}
            self.assertEqual(cacheable(report), status in ('ok','not_found','not_analyzed'))
