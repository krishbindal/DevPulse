import base64
import io
import json
import unittest
from devpulse.pipfile_lock import summarize_pipfile_lock
from devpulse.advisories import lookup_advisories
from devpulse.scanner import scan

SHA='d'*40
def blob(value):
    raw=json.dumps(value).encode('utf-8')
    return {'sha':SHA,'size':len(raw),'encoding':'base64','content':base64.b64encode(raw).decode('ascii')}
def data(default=None,develop=None):
    return {'_meta':{'pipfile-spec':6,'sources':[{'name':'pypi','url':'https://pypi.org/simple','verify_ssl':True}]},'default':default or {},'develop':develop or {}}

class PipfileLockTests(unittest.TestCase):
    def test_exact_and_redacted_unsupported(self):
        payload=data({'Django':{'version':'==3.2.1','hashes':['sha256:abc']},
                      'bad':{'version':'>=1.0','url':'https://private.example/token'},
                      'gitpkg':{'version':'==1.0','git':'https://private.example/repo'}},
                     {'django':{'version':'==3.2.1'},'Flask':{'version':'==2.0'}})
        out=summarize_pipfile_lock(blob(payload),SHA)
        self.assertEqual(out['status'],'partial')
        self.assertEqual(out['observed_records'],5)
        self.assertEqual(out['eligible_unique_versions'],2)
        self.assertEqual(out['excluded_records'],2)
        self.assertEqual(out['entries'][0],{'name':'django','locked_version':'3.2.1','sections':['default','develop']})
        self.assertNotIn('private.example',json.dumps(out))
    def test_invalid_and_budget(self):
        for value in ({},{'_meta':{'pipfile-spec':True}},dict(data(),default=[]),data({f'pkg{i}':{'version':'==1.0'} for i in range(10001)})):
            with self.subTest(kind=str(type(value))),self.assertRaises(ValueError):
                summarize_pipfile_lock(blob(value),SHA)
    def test_non_pypi_and_bad_entry_are_excluded(self):
        out=summarize_pipfile_lock(blob(data({'ok':{'version':'==1.0','index':'pypi'},
            'external':{'version':'==1.0','index':'private-index'},
            'bad':'not-a-package'})),SHA)
        self.assertEqual(out['status'],'partial')
        self.assertEqual(out['excluded_records'],2)
        self.assertEqual(out['entries'][0]['name'],'ok')
        self.assertEqual(out['eligible_unique_versions'],1)

    def test_spoofed_index_not_attributed_to_pypi(self):
        payload=data({'foo':{'version':'==1.0','index':'pypi'}})
        payload['_meta']['sources'][0]['url']='https://private.example/simple'
        out=summarize_pipfile_lock(blob(payload),SHA)
        self.assertEqual(out['eligible_unique_versions'],0)
        self.assertEqual(out['excluded_records'],1)
        self.assertEqual(out['status'],'partial')
        self.assertNotIn('private.example',json.dumps(out))
        payload=data({'foo':{'version':'==1.0'}})
        payload['_meta']['sources'].append({'name':'alternate','url':'https://private.example/simple','verify_ssl':True})
        out=summarize_pipfile_lock(blob(payload),SHA)
        self.assertEqual(out['eligible_unique_versions'],0)
        self.assertEqual(out['excluded_records'],1)

    def test_malformed_index_does_not_crash(self):
        payload=data({'pkg':{'version':'==1.0','index':['pypi']}})
        out=summarize_pipfile_lock(blob(payload),SHA)
        self.assertEqual(out['excluded_records'],1)
        self.assertEqual(out['eligible_unique_versions'],0)
        self.assertEqual(out['status'],'partial')

    def test_osv_pipfile_provenance_and_dedup(self):
        report={'python_dependencies':{'status':'ok','entries':[{'name':'django','declared_version':'3.2.1'}]},
                'npm_dependencies':{'status':'not_found'},'pyproject_dependencies':{'status':'not_found'},
                'npm_lockfile':{'status':'not_found'},
                'pipfile_lock':summarize_pipfile_lock(blob(data({'Django':{'version':'==3.2.1'}})),SHA)}
        def fetch(req,timeout):
            self.assertEqual(json.loads(req.data)['queries'],[
                {'package':{'ecosystem':'PyPI','name':'django'},'version':'3.2.1'}])
            return io.BytesIO(b'{"results":[{}]}')
        out=lookup_advisories(report,fetch)
        self.assertEqual(out['queried_versions'],1)
        self.assertEqual(out['status'],'ok')
        self.assertEqual(out['entries'][0]['evidence'],['declaration','pipfile_lock'])
        self.assertFalse(out['coverage_limited'])
    def test_ranges_never_looked_up(self):
        report={'python_dependencies':{'status':'ok','entries':[{'name':'django','declared_version':None,'declared_spec':'>=3.0'}]},
                'npm_dependencies':{'status':'not_found'},'pyproject_dependencies':{'status':'not_found'},
                'npm_lockfile':{'status':'not_found'},'pipfile_lock':{'status':'not_found'}}
        out=lookup_advisories(report, lambda *a,**k:self.fail('No version should be guessed'))
        self.assertEqual(out['queried_versions'],0)
        self.assertEqual(out['status'],'partial')
    def test_scanner_oversized_and_partial_tree(self):
        def make_fetch(truncated, oversized):
            def fetch(req,timeout):
                if '/git/blobs/' in req.full_url:
                    self.fail('Unknown or oversized lockfile blob must not be fetched')
                if '/git/trees/' in req.full_url:
                    entries=[{'path':'Pipfile.lock','type':'blob','mode':'100644','sha':SHA,
                              'size':1000001}] if oversized else []
                    obj={'sha':'tree','truncated':truncated,'tree':entries}
                else:
                    obj={'full_name':'a/b','default_branch':'main'}
                return io.BytesIO(json.dumps(obj).encode())
            return fetch
        for truncated,oversized in ((False,True),(True,False)):
            with self.subTest(truncated=truncated,oversized=oversized):
                out=scan('a/b',make_fetch(truncated,oversized),include_inventory=True,include_dependencies=True)
                self.assertEqual(out['pipfile_lock']['status'],'unavailable')

    def test_scanner_root_blob(self):
        payload=blob(data({'requests':{'version':'==2.28.0'}}))
        def fetch(req,timeout):
            if '/git/trees/' in req.full_url:
                obj={'sha':'tree','truncated':False,'tree':[{'path':'Pipfile.lock','type':'blob','mode':'100644','sha':SHA,'size':payload['size']}]}
            elif '/git/blobs/' in req.full_url:
                self.assertTrue(req.full_url.endswith(SHA))
                obj=payload
            else:
                obj={'full_name':'a/b','default_branch':'main'}
            return io.BytesIO(json.dumps(obj).encode())
        out=scan('a/b',fetch,include_inventory=True,include_dependencies=True)
        self.assertEqual(out['pipfile_lock']['status'],'ok')
        self.assertEqual(out['pipfile_lock']['entries'][0]['locked_version'],'2.28.0')
