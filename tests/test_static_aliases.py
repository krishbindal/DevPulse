import unittest
from devpulse.static_python import inspect_source


class StaticAliasesTests(unittest.TestCase):
    def test_alias(self):
        self.assertEqual([x['rule'] for x in inspect_source('import os as operating\noperating.system(cmd)')], ['PY006'])

    def test_rebound_alias(self):
        self.assertEqual(inspect_source('import os as operating\noperating = other\noperating.system(cmd)'), [])

    def test_parameter_shadow(self):
        self.assertEqual(inspect_source('import os as operating\ndef f(operating):\n    operating.system(cmd)'), [])

    def test_match_capture(self):
        self.assertEqual(inspect_source('import os as operating\nmatch obj:\n    case operating:\n        operating.system(cmd)'), [])

    def test_match_mapping_rest(self):
        self.assertEqual(inspect_source('import os as operating\nmatch obj:\n    case {**operating}:\n        operating.system(cmd)'), [])
