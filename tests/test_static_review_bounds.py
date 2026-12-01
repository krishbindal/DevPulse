import unittest
from unittest.mock import Mock, patch
from devpulse.static_python import review_sample, MAX_FILES


class ReviewBoundsTests(unittest.TestCase):
    def test_partial_empty_inventory(self):
        fetch = Mock()
        result = review_sample({'status':'partial'}, fetch)
        self.assertEqual(result['status'], 'partial')
        fetch.assert_not_called()

    def test_sample_limit(self):
        sample = [{'sha':'a'*40,'path':f'{i}.py'} for i in range(MAX_FILES+2)]
        fetch = Mock()
        with patch('devpulse.static_python.decode_manifest', return_value='pass'):
            result = review_sample({'status':'ok','python_sources':{
                'sample':sample,'observed_count':len(sample),'eligible_count':len(sample)}},fetch)
        self.assertEqual(fetch.call_count, MAX_FILES)
        self.assertEqual(result['selected_files'], MAX_FILES)
        self.assertEqual(result['analyzed_files'], MAX_FILES)
        self.assertEqual(result['status'], 'partial')
