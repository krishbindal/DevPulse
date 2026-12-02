"""Conservative line-based review hints, not a JavaScript parser."""
import re
from .static_python import MAX_SOURCE_BYTES, MAX_FINDINGS

RULES = {
    'JS001': (re.compile(r'^\s*debugger\s*;?\s*$'), 'Standalone debugger statement candidate; review production debugging.'),
    'JS002': (re.compile(r'^\s*(?:window\.)?eval\s*\('), 'Possible direct eval call; review input trust.'),
    'JS003': (re.compile(r'^\s*process\.env\.NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*([\x27\x22])0\1\s*;?\s*$'), 'Possible disabled Node TLS verification; review transport security.'),
}


def inspect_source(source):
    """Return capped textual candidates; comments/templates can cause false matches."""
    if not isinstance(source, str) or len(source.encode('utf-8')) > MAX_SOURCE_BYTES:
        raise ValueError('Unsupported JavaScript source size.')
    findings = []
    observed = 0
    for number, line in enumerate(source.splitlines(), 1):
        for rule, (pattern, message) in RULES.items():
            if pattern.search(line):
                observed += 1
                if len(findings) < MAX_FINDINGS:
                    findings.append({'rule':rule,'line':number,'message':message})
    return {'findings':findings,'observed_findings':observed,
            'findings_truncated':observed>MAX_FINDINGS,
            'scope':'line-based textual candidates only; no parsing, execution or confirmed vulnerabilities'}


def review_sample(inventory, fetch_blob, *, source_limit=5):
    from .dependencies import decode_manifest, SHA
    if type(source_limit) is not int or not 1 <= source_limit <= 200:
        raise ValueError('Invalid source budget.')
    if inventory.get('status') not in ('ok','partial'):
        return {'status':'unavailable','error':'Repository tree evidence unavailable.'}
    candidates=inventory.get('javascript_sources',{})
    sample=candidates.get('sample',[])
    files=sample[:source_limit]
    observed=candidates.get('observed_count',0)
    result={'status':'ok','scope':'bounded line-based textual candidates; not a parser or confirmed vulnerabilities',
            'observed_files':observed,'selected_files':len(files),'analyzed_files':0,
            'failed_files':[],'analyzed_evidence':[],'findings':[],'observed_findings':0}
    if inventory.get('status')=='partial' or inventory.get('truncated') or observed>len(files) or len(sample)>len(files):
        result['status']='partial'
    for item in files:
        sha,path=item['sha'],item['path']
        try:
            if not isinstance(sha,str) or not SHA.fullmatch(sha):
                raise ValueError('Invalid blob SHA.')
            review=inspect_source(decode_manifest(fetch_blob(sha),sha,max_bytes=MAX_SOURCE_BYTES))
        except (ValueError,RecursionError,OverflowError):
            result['failed_files'].append({'path':path,'blob_sha':sha})
            result['status']='partial'
            continue
        result['analyzed_files']+=1
        result['analyzed_evidence'].append({'path':path,'blob_sha':sha})
        result['observed_findings']+=review['observed_findings']
        remaining=MAX_FINDINGS-len(result['findings'])
        result['findings'].extend(dict(m,path=path,blob_sha=sha) for m in review['findings'][:remaining])
    result['findings_truncated']=result['observed_findings']>MAX_FINDINGS
    if result['findings_truncated']:
        result['status']='partial'
    if files and not result['analyzed_files']:
        result.update(status='unavailable',error='No selected JavaScript file could be reviewed.')
    elif not files and not observed and result['status']=='ok':
        result['status']='not_applicable'
    return result
