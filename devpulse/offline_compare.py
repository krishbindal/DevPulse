"""Bounded, evidence-sensitive comparison of two local committed Git audit reports.

Compares displayed finding identities, not inferred vulnerabilities or project scores.
"""
import re

SHA = re.compile(r'[0-9a-f]{40}\Z')
STATUS = frozenset(('ok','partial','unavailable','not_applicable'))
MAX_ITEMS = 100
MAX_DELTA = 50
CATEGORIES = (
    ('static_python','findings','observed_findings'),
    ('secret_review','findings','observed_findings'),
    ('static_javascript','findings','observed_findings'),
)

def _number(value, ceiling=1_000_000):
    return type(value) is int and 0 <= value <= ceiling

def _validate(report):
    if not isinstance(report,dict) or report.get('source') != 'local committed Git snapshot':
        raise ValueError('Unsupported local audit source.')
    commit = report.get('commit_sha')
    if not isinstance(commit,str) or not SHA.fullmatch(commit):
        raise ValueError('Invalid commit SHA.')
    sections = {}
    for key, field, count_key in CATEGORIES:
        section = report.get(key)
        if section is None:
            sections[key] = {'status':'not_analyzed','locations':set(),'observed':None,'complete':False}
            continue
        if not isinstance(section,dict) or section.get('status') not in STATUS:
            raise ValueError('Invalid local audit section.')
        findings=section.get(field)
        observed=section.get(count_key)
        if not isinstance(findings,list) or len(findings)>MAX_ITEMS or not _number(observed):
            raise ValueError('Invalid audit findings.')
        if len(findings)>observed:
            raise ValueError('Invalid audit finding counts.')
        locations=set()
        for f in findings:
            if not isinstance(f,dict) or not isinstance(f.get('rule'),str) or not re.fullmatch(r'(?:PY00[1-7]|SEC00[1-5]|JS00[1-3])',f['rule']) or not isinstance(f.get('path'),str) or len(f['path'])>2048 or not _number(f.get('line'),1_000_000) or f['line']==0:
                raise ValueError('Invalid audit finding location.')
            locations.add((f['rule'],f['path'],f['line']))
        selected=section.get('selected_files')
        analyzed=section.get('analyzed_files')
        if not _number(selected,450) or not _number(analyzed,450) or analyzed>selected:
            raise ValueError('Invalid audit coverage.')
        observed_files=section.get('observed_python_files') if key=='static_python' else section.get('observed_files')
        if not _number(observed_files,1_000_000) or selected>observed_files:
            raise ValueError('Invalid audit source counts.')
        if key=='static_python' and selected>200 or key=='static_javascript' and selected>200:
            raise ValueError('Unsupported source budget.')
        complete=(section['status']=='ok' and selected==analyzed==observed_files and
                  observed==len(findings) and not section.get('findings_truncated',False))
        sections[key]={'status':section['status'],'locations':locations,'observed':observed,
                       'complete':complete,'analyzed':analyzed,'total':observed_files}
    return {'commit_sha':commit,'sections':sections}

def compare_offline_audits(left,right):
    before,after = _validate(left),_validate(right)
    same=before['commit_sha']==after['commit_sha']
    sections={}
    for key,_,_ in CATEGORIES:
        a,b=before['sections'][key],after['sections'][key]
        compatible=a['complete'] and b['complete'] and not same
        added=sorted(b['locations']-a['locations'])
        removed=sorted(a['locations']-b['locations'])
        sections[key]={'left_status':a['status'],'right_status':b['status'],
                       'left_coverage':f"{a.get('analyzed',0)}/{a.get('total','unknown')}",
                       'right_coverage':f"{b.get('analyzed',0)}/{b.get('total','unknown')}",
                       'comparable':compatible,
                       'added_count':len(added) if compatible else None,
                       'removed_count':len(removed) if compatible else None,
                       'added':[{'rule':rule,'path':path,'line':line} for rule,path,line in added[:MAX_DELTA]] if compatible else [],
                       'removed':[{'rule':rule,'path':path,'line':line} for rule,path,line in removed[:MAX_DELTA]] if compatible else [],
                       'display_truncated':compatible and (len(added)>MAX_DELTA or len(removed)>MAX_DELTA)}
    return {'scope':'Two unauthenticated, user-supplied committed Git snapshots; heuristic rule/path/line locations only. No verification of fixes, exploitability or quality.',
            'left_commit':before['commit_sha'],'right_commit':after['commit_sha'],
            'same_commit':same,'status':'incomparable' if same or not all(s['comparable'] for s in sections.values()) else 'ok',
            'sections':sections}
