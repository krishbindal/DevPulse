import unittest
from devpulse.complexity import inspect_complexity

class ComplexityTests(unittest.TestCase):
    def test_nested_function_isolation(self):
        source='def outer(x):\n    def inner(y):\n        if y:\n            return 1\n    if x and x > 1:\n        return inner(x)\n'
        result=inspect_complexity(source)
        self.assertEqual(result['observed_functions'],2)
        by_line={f['line']:f for f in result['functions']}
        self.assertEqual(by_line[1]['complexity_estimate'],3)
        self.assertEqual(by_line[2]['complexity_estimate'],2)
        self.assertEqual(by_line[1]['control_nesting'],1)
    def test_empty(self):
        self.assertEqual(inspect_complexity('pass')['observed_functions'],0)
    def test_cap(self):
        result=inspect_complexity('def f():\n    pass\n'*101)
        self.assertEqual(len(result['functions']),100)
        self.assertTrue(result['functions_truncated'])
