import unittest
from devpulse.offline_compare import compare_offline_audits

def report(sha, *, findings=None, status='ok', selected=2, observed=2, truncated=False):
    findings=findings or []
    section={'status':status,'observed_findings':len(findings),'findings':findings,
             'selected_files':selected,'analyzed_files':selected,'findings_truncated':truncated}
    return {'source':'local committed Git snapshot','commit_sha':sha,
            'static_python':dict(section,observed_python_files=observed),
            'secret_review':dict(section,observed_files=observed),
            'static_javascript':dict(section,observed_files=observed)}

def finding(rule='PY004',path='core/a.py',line=10):
    return {'rule':rule,'path':path,'line':line}

class OfflineCompareTests(unittest.TestCase):
    def test_comparable_changes_and_direction(self):
        before=report('a'*40,findings=[finding()])
        after=report('b'*40,findings=[finding(path='core/b.py')])
        result=compare_offline_audits(before,after)
        section=result['sections']['static_python']
        self.assertEqual(result['status'],'ok')
        self.assertEqual(section['added_count'],1)
        self.assertEqual(section['removed_count'],1)
        self.assertEqual(section['added'][0]['path'],'core/b.py')
        self.assertEqual(section['removed'][0]['path'],'core/a.py')
        self.assertEqual(section['left_coverage'],'2/2')
    def test_same_commit_is_incomparable(self):
        a=report('a'*40)
        result=compare_offline_audits(a,a)
        self.assertTrue(result['same_commit'])
        self.assertEqual(result['status'],'incomparable')
        self.assertIsNone(result['sections']['secret_review']['removed_count'])
    def test_partial_scan_never_claims_disappearance(self):
        a=report('a'*40,findings=[finding()])
        b=report('b'*40,status='partial',selected=1)
        result=compare_offline_audits(a,b)
        self.assertEqual(result['status'],'incomparable')
        self.assertFalse(result['sections']['static_python']['comparable'])
        self.assertEqual(result['sections']['static_python']['removed'],[])
    def test_missing_legacy_section_is_unknown(self):
        a=report('a'*40)
        b=report('b'*40)
        del b['secret_review']
        result=compare_offline_audits(a,b)
        self.assertEqual(result['sections']['secret_review']['right_status'],'not_analyzed')
        self.assertEqual(result['status'],'incomparable')
    def test_rejects_malformed_counts_locations_and_sha(self):
        for mutation in (
            lambda r:r.update(commit_sha='bad'),
            lambda r:r['static_python'].update(selected_files=500),
            lambda r:r['static_python'].update(observed_findings=0,findings=[finding()]),
            lambda r:r['static_python'].update(findings=[finding(rule='SEC005')],observed_findings=1),
            lambda r:r['static_python'].update(findings=[finding(line=0)],observed_findings=1),
        ):
            with self.subTest(mutation=mutation):
                a=report('a'*40)
                mutation(a)
                with self.assertRaises(ValueError):
                    compare_offline_audits(a,report('b'*40))
    def test_observed_not_fully_listed_is_not_comparable(self):
        a=report('a'*40)
        b=report('b'*40)
        b['static_python']['observed_findings']=4
        result=compare_offline_audits(a,b)
        self.assertFalse(result['sections']['static_python']['comparable'])

if __name__=='__main__':
    unittest.main()
