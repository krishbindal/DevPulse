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
    def test_assignment_candidates_and_placeholders(self):
        secret='A1b2C3d4E5f6G7h8I9j0'
        sources=[
            'SERVICE_TOKEN='+secret,
            '{"api_key":"'+secret+'"}',
            'client_secret = "'+secret+'"',
            'password: '+secret,
            'const ACCESS_TOKEN = "'+secret+'";',
        ]
        for source in sources:
            with self.subTest(source=source.split('=')[0][:10]):
                result=inspect_secrets(source)
                self.assertEqual(result['observed_findings'],1)
                self.assertEqual(result['findings'][0]['rule'],'SEC005')
                self.assertNotIn(secret,json.dumps(result))
        self.assertEqual(inspect_secrets('{"api_key":"'+secret+'", "password":"'+secret+'"}')['observed_findings'],2)
        self.assertEqual(inspect_secrets('API_KEY=YOUR_EXAMPLE_TOKEN')['observed_findings'],0)
        self.assertEqual(inspect_secrets('password=aaaaaaaabbbbbbbb')['observed_findings'],0)

    def test_cap(self):
        result=inspect_secrets(('ghp_'+'a'*36+'\n')*110)
        self.assertEqual(result['observed_findings'],110)
        self.assertEqual(len(result['findings']),100)
        self.assertTrue(result['findings_truncated'])
