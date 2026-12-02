import json
import unittest
from devpulse.offline_triage import summarize_offline_triage

def section(*findings,status='ok'):
    return {'status':status,'findings':list(findings)}

class OfflineTriageTests(unittest.TestCase):
    def test_priority_rules_and_no_source_values(self):
        secret='ghp_'+'a'*36
        py=section({'rule':'PY004','path':'diagnostics/check.py','line':62})
        sec=section({'rule':'SEC005','path':'skills/communication_skill.py','line':62,
                     'message':'Review possible credential','source':secret})
        js=section({'rule':'JS001','path':'web/app.js','line':3})
        metrics={'status':'ok','functions':[{'path':'core/app.py','line':318,
                                            'complexity_estimate':41},
                                           {'path':'utils/check.py','line':5,
                                            'complexity_estimate':3}]}
        report=summarize_offline_triage(py,sec,metrics,js)
        self.assertEqual(report['status'],'ok')
        self.assertEqual([e['rule'] if 'rule' in e else e['kind'] for e in report['entries']],
                         ['SEC005','PY004','JS001','complexity'])
        self.assertNotIn(secret,json.dumps(report))
        self.assertEqual(report['entries'][0]['path'],'skills/communication_skill.py')
        self.assertIn('not a quality or security score',report['entries'][3]['action'])

    def test_bounded_partial_and_unknown_rules(self):
        findings=[{'rule':'SEC005','path':f'file{i}.py','line':i+1} for i in range(40)]
        report=summarize_offline_triage(section(),section(*findings,status='partial'),{'status':'ok','functions':[]},section())
        self.assertEqual(report['status'],'partial')
        self.assertEqual(len(report['entries']),20)
        self.assertEqual(report['omitted_pattern_locations'],20)
        self.assertTrue(report['entries_truncated'])
        empty=summarize_offline_triage(section({'rule':'OTHER','path':'f.py','line':1}),section(),{'status':'not_applicable'},section())
        self.assertEqual(empty['entries'],[])
        self.assertEqual(empty['status'],'ok')

    def test_complexity_display_limit_is_explicit(self):
        metrics={'status':'ok','functions':[
            {'path':f'core/mod{i}.py','line':i+1,'complexity_estimate':40-i}
            for i in range(8)]}
        result=summarize_offline_triage(section(),section(),metrics,section())
        self.assertEqual(len(result['entries']),5)
        self.assertEqual(result['omitted_complexity_locations'],3)
        self.assertTrue(result['entries_truncated'])
        self.assertEqual(result['status'],'partial')

    def test_unavailable_never_means_clean(self):
        report=summarize_offline_triage({'status':'unavailable'}, {'status':'not_applicable'},
                                        {'status':'unavailable'}, {'status':'not_applicable'})
        self.assertEqual(report['status'],'partial')
        self.assertEqual(report['entries'],[])

if __name__=='__main__':
    unittest.main()
