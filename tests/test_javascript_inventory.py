import unittest
from devpulse.inventory import summarize_tree
from devpulse.static_python import MAX_FILES, MAX_SOURCE_BYTES


class JavaScriptInventoryTests(unittest.TestCase):
    def test_bounded_regular_sources(self):
        def entry(path,size=10,mode='100644'):
            return {'path':path,'type':'blob','mode':mode,'size':size,'sha':'a'*40}
        files=[entry(f'{i}.js') for i in range(7)]
        files += [entry('a.mjs'),entry('b.cjs'),entry('c.jsx'),
                  entry('large.js',MAX_SOURCE_BYTES+1),entry('link.js',mode='120000'),
                  entry('other.ts'),entry('other.py')]
        result=summarize_tree({'sha':'b'*40,'truncated':False,'tree':files})
        js=result['javascript_sources']
        self.assertEqual(js['observed_count'],11)
        self.assertEqual(js['eligible_count'],10)
        self.assertEqual(len(js['sample']),MAX_FILES)
        self.assertEqual([x['path'] for x in js['sample']], [f'{i}.js' for i in range(5)])
        self.assertEqual(result['python_sources']['observed_count'],1)
