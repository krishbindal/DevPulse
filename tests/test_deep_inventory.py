import unittest
from unittest.mock import Mock, patch
from devpulse.inventory import summarize_tree
from devpulse.static_python import review_sample


class DeepInventoryTests(unittest.TestCase):
    def test_expanded_selection(self):
        tree={'sha':'b'*40,'truncated':False,'tree':[
            {'path':f'{i:03}.py','type':'blob','mode':'100644','sha':'a'*40,'size':10}
            for i in range(178)]}
        self.assertEqual(len(summarize_tree(tree)['python_sources']['sample']),5)
        inv=summarize_tree(tree,source_limit=200)
        self.assertEqual(len(inv['python_sources']['sample']),178)
        fetch=Mock(return_value={})
        with patch('devpulse.static_python.decode_manifest',return_value='pass'):
            result=review_sample(inv,fetch,source_limit=50)
        self.assertEqual(fetch.call_count,50)
        self.assertEqual(result['status'],'partial')
        self.assertEqual(result['analyzed_files'],50)
        with self.assertRaises(ValueError):
            summarize_tree(tree,source_limit=201)
        with self.assertRaises(ValueError):
            review_sample(inv,fetch,source_limit=201)
