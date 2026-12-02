import unittest
import json
from devpulse.secret_review import inspect_secrets

class SecretReviewTests(unittest.TestCase):
    def test_redacted(self):
        token='ghp_'+'a'*36
        result=inspect_secrets('token = "'+token+'"')
        self.assertEqual(result['observed_findings'],1)
        self.assertEqual(result['findings'][0]['rule'],'SEC002')
        self.assertNotIn(token,json.dumps(result))
    def test_placeholder(self):
        self.assertEqual(inspect_secrets('token = "YOUR_TOKEN"')['observed_findings'],0)
    def test_cap(self):
        result=inspect_secrets(('ghp_'+'a'*36+'\n')*110)
        self.assertEqual(result['observed_findings'],110)
        self.assertEqual(len(result['findings']),100)
        self.assertTrue(result['findings_truncated'])
