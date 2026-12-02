import unittest
from unittest.mock import patch
from devpulse.scanner import scan, ScanError

class ScanModeTests(unittest.TestCase):
    def test_budget_and_denial(self):
        tree={'sha':'b'*40,'truncated':False,'tree':[
            {'path':f'{i:03}.py','type':'blob','mode':'100644','sha':'a'*40,'size':10}
            for i in range(178)]}
        with patch('devpulse.scanner.fetch_json',side_effect=[
            {'full_name':'a/b','default_branch':'main'},tree,
            ScanError('GitHub denied access or rate limited the request.')]) as fetch:
            result=scan('a/b',include_inventory=True,include_static=True,source_limit=50)
        self.assertEqual(fetch.call_count,3)
        review=result['static_python']
        self.assertEqual(review['selected_files'],50)
        self.assertEqual(review['analyzed_files'],0)
        self.assertTrue(review['upstream_denied'])
        self.assertEqual(review['status'],'unavailable')

    def test_invalid_budget(self):
        with self.assertRaises(ValueError):
            scan('a/b',source_limit=201)
