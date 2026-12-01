import unittest
from devpulse.static_python import inspect_source


class StaticSecurityRulesTests(unittest.TestCase):
    def test_positive(self):
        findings = inspect_source("requests.get(url, verify=False)\nos.system(cmd)\ntempfile.mktemp()")
        self.assertEqual([(f['rule'], f['line']) for f in findings],
                         [('PY005', 1), ('PY006', 2), ('PY007', 3)])

    def test_negative(self):
        self.assertEqual(inspect_source("requests.get(url, verify=True)\nrequests.get(url, verify=flag)\nos.getcwd()\ntempfile.mkstemp()\nother.system(cmd)"), [])
