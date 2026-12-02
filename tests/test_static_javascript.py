import unittest
from devpulse.static_javascript import inspect_source
from devpulse.static_python import MAX_FINDINGS, MAX_SOURCE_BYTES


class JavaScriptReviewTests(unittest.TestCase):
    def test_candidates(self):
        result=inspect_source("debugger;\neval(input);\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';")
        self.assertEqual([x['rule'] for x in result['findings']],['JS001','JS002','JS003'])
        self.assertEqual([x['line'] for x in result['findings']],[1,2,3])

    def test_unmatched_lines(self):
        self.assertEqual(inspect_source("// eval(input)\nobj.eval(input)\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '1';")['observed_findings'],0)

    def test_bounds(self):
        result=inspect_source("debugger;\n"*(MAX_FINDINGS+1))
        self.assertEqual(len(result['findings']),MAX_FINDINGS)
        self.assertTrue(result['findings_truncated'])
        with self.assertRaises(ValueError):
            inspect_source('x'*(MAX_SOURCE_BYTES+1))

    def test_sample(self):
        from unittest.mock import Mock, patch
        from devpulse.static_javascript import review_sample
        from devpulse.static_python import MAX_FILES
        sample=[{'path':f'{i}.js','sha':'a'*40} for i in range(MAX_FILES+2)]
        inv={'status':'ok','javascript_sources':{'observed_count':len(sample),'sample':sample}}
        fetch=Mock(return_value={})
        with patch('devpulse.dependencies.decode_manifest',return_value='debugger;'):
            result=review_sample(inv,fetch)
        self.assertEqual(fetch.call_count,MAX_FILES)
        self.assertEqual(result['status'],'partial')
        self.assertEqual(result['analyzed_files'],MAX_FILES)
        self.assertEqual(result['findings'][0]['path'],'0.js')
        with patch('devpulse.dependencies.decode_manifest',side_effect=ValueError):
            self.assertEqual(review_sample(inv,fetch)['status'],'unavailable')
