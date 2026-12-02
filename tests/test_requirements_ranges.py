import unittest
from unittest.mock import patch
from devpulse.python_requirements import summarize_requirements


class RequirementsRangeTests(unittest.TestCase):
    def test_ranges_and_platform(self):
        source='requests>=2.31\npywin32>=306; platform_system == "Windows"\nnumpy>=1.26,<3\nfoo==1.2; platform_system != "Linux"\n'
        with patch('devpulse.python_requirements.decode_manifest',return_value=source):
            result=summarize_requirements({},'a'*40)
        self.assertEqual(result['status'],'ok')
        self.assertEqual(result['counts']['version_ranges'],3)
        self.assertEqual(result['counts']['unsupported_lines'],0)
        self.assertTrue(all(x['declared_version'] is None for x in result['entries']))
        self.assertEqual(result['entries'][1]['environment_marker'],'platform_system == "Windows"')
        self.assertEqual(result['entries'][2]['declared_spec'],'>=1.26,<3')
