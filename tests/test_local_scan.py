import json
import tempfile
import subprocess
import unittest
from pathlib import Path
from devpulse.local_scan import scan_local

class LocalScanTests(unittest.TestCase):
    def test_committed_snapshot_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            def git(*args):
                return subprocess.check_output(['git','-C',tmp,*args],stderr=subprocess.DEVNULL)
            git('init')
            (root/'example.py').write_text('def example():\n    eval("1")\n',encoding='utf-8')
            token='ghp_'+'a'*36
            (root/'credential.py').write_text('token = '+repr(token),encoding='utf-8')
            assignment='A1b2C3d4E5f6G7h8I9j0'
            (root/'app.js').write_text('const API_KEY = "'+assignment+'";\ndebugger;\n',encoding='utf-8')
            (root/'app.ts').write_text('const ACCESS_TOKEN = "'+assignment+'";\ndebugger;\n',encoding='utf-8')
            (root/'settings.json').write_text('{"api_key":"'+assignment+'"}\n',encoding='utf-8')
            (root/'settings.yaml').write_text('password: '+assignment+'\n',encoding='utf-8')
            (root/'settings.toml').write_text('client_secret = "'+assignment+'"\n',encoding='utf-8')
            (root/'.env.local').write_text('SERVICE_TOKEN='+assignment+'\n',encoding='utf-8')
            git('add','example.py','credential.py','app.js','app.ts','settings.json','settings.yaml','settings.toml','.env.local')
            git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-m','fixture')
            (root/'example.py').write_text('pass\n',encoding='utf-8')
            (root/'untracked.py').write_text('pass\n',encoding='utf-8')
            (root/'.env.staging').write_text('SERVICE_TOKEN='+assignment+'\n',encoding='utf-8')
            report=scan_local(root)
            self.assertEqual(report['commit_sha'],git('rev-parse','HEAD').decode().strip())
            review=report['static_python']
            self.assertEqual(review['analyzed_files'],2)
            self.assertEqual(report['static_javascript']['analyzed_files'],2)
            self.assertEqual(report['static_javascript']['observed_findings'],2)
            self.assertEqual(report['static_javascript']['findings'][0]['rule'],'JS001')
            secrets=report['secret_review']
            self.assertEqual(secrets['observed_by_type'],{'python':2,'javascript_typescript':2,'configuration':4})
            self.assertEqual(secrets['analyzed_files'],8)
            self.assertEqual(secrets['observed_findings'],7)
            self.assertEqual(len(secrets['findings']),7)
            self.assertEqual(len([f for f in secrets['findings'] if f['rule']=='SEC005']),6)
            self.assertEqual({f['path'] for f in secrets['findings']},{'credential.py','app.js','app.ts','settings.json','settings.yaml','settings.toml','.env.local'})
            self.assertNotIn(token,json.dumps(report))
            self.assertNotIn(assignment,json.dumps(report))
            next_steps=report['offline_triage']
            self.assertIn(next_steps['status'],('ok','partial'))
            self.assertTrue(any(step['rule']=='SEC002' for step in next_steps['entries']))
            self.assertTrue(any(step['rule']=='PY001' for step in next_steps['entries']))
            self.assertTrue(all('source' not in step for step in next_steps['entries']))
            small=scan_local(root,1)['secret_review']
            self.assertEqual(small['selected_files'],3)
            self.assertEqual(small['status'],'partial')
            self.assertEqual(small['observed_files'],8)
            self.assertEqual(report['complexity']['analyzed_files'],2)
            self.assertEqual(report['complexity']['observed_functions'],1)
            self.assertEqual(report['complexity']['functions'][0]['path'],'example.py')
            self.assertEqual(review['findings'][0]['rule'],'PY001')
    def test_invalid_limit(self):
        with self.assertRaises(ValueError):
            scan_local('.',201)
