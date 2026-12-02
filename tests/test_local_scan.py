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
            (root/'example.py').write_text('eval("1")\n',encoding='utf-8')
            git('add','example.py')
            git('-c','user.name=Test','-c','user.email=test@example.invalid','commit','-m','fixture')
            (root/'example.py').write_text('pass\n',encoding='utf-8')
            (root/'untracked.py').write_text('pass\n',encoding='utf-8')
            report=scan_local(root)
            self.assertEqual(report['commit_sha'],git('rev-parse','HEAD').decode().strip())
            review=report['static_python']
            self.assertEqual(review['analyzed_files'],1)
            self.assertEqual(review['findings'][0]['rule'],'PY001')
    def test_invalid_limit(self):
        with self.assertRaises(ValueError):
            scan_local('.',201)
