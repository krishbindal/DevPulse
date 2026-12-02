"""Opt-in, bounded OSV lookup for supported exact declarations and npm lockfile records."""
import json
import re
from http.client import HTTPException
from urllib.error import URLError
from urllib.request import Request, urlopen

ENDPOINT = 'https://api.osv.dev/v1/querybatch'
MAX_QUERIES = 50
PY_VERSION = re.compile(r'[0-9]+(?:\.[0-9]+)*\Z')
NPM_VERSION = re.compile(r'(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\Z')
ID = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z')

def lookup_advisories(report, fetch=urlopen):
    candidates = set()
    origins = {}
    def add(ecosystem, name, version, origin):
        key = (ecosystem,name,version)
        candidates.add(key)
        origins.setdefault(key,set()).add(origin)
    coverage = {}
    for key, ecosystem, version_key, version_pattern in (
        ('python_dependencies','PyPI','declared_version',PY_VERSION),
        ('npm_dependencies','npm','declared_spec',NPM_VERSION),
    ):
        source = report.get(key, {})
        status = source.get('status','not_analyzed')
        entries = source.get('entries') or []
        excluded = 0
        for item in entries:
            version = item[version_key]
            if version and version_pattern.fullmatch(version):
                add(ecosystem,item['name'],version,'declaration')
            else:
                excluded += 1
        coverage[ecosystem] = {
            'manifest_status':status,
            'observed_declarations':len(entries),
            'ineligible_observed_declarations':excluded,
            'entries_truncated':bool(source.get('entries_truncated')),
            'unsupported_lines':source.get('counts',{}).get('unsupported_lines',0),
        }
    project = report.get('pyproject_dependencies', {})
    project_status = project.get('status', 'not_analyzed')
    project_entries = project.get('entries') or []
    project_excluded = 0
    for item in project_entries:
        version = item.get('declared_version')
        if project_status in ('ok', 'partial') and isinstance(version, str) and PY_VERSION.fullmatch(version):
            add('PyPI', item['name'], version, 'pyproject')
        else:
            project_excluded += 1
    project_coverage = {
        'manifest_status': project_status,
        'observed_declarations': len(project_entries),
        'ineligible_observed_declarations': project_excluded,
        'entries_truncated': bool(project.get('entries_truncated')),
        'unsupported_declarations': project.get('unsupported_declarations', 0),
    }
    project_limited = (project_status not in ('ok', 'not_found')
                       or project_excluded or project_coverage['entries_truncated']
                       or project_coverage['unsupported_declarations'])
    lock = report.get('npm_lockfile',{})
    lock_status = lock.get('status','not_analyzed')
    lock_entries = lock.get('entries') or []
    lock_ineligible = 0
    for item in lock_entries:
        version = item.get('locked_version')
        if lock_status in ('ok','partial') and isinstance(version,str) and NPM_VERSION.fullmatch(version):
            add('npm',item['name'],version,'lockfile')
        else:
            lock_ineligible += 1
    lock_coverage = {'status':lock_status,'observed_unique_pairs':len(lock_entries),
                     'ineligible_pairs':lock_ineligible,'excluded_records':lock.get('excluded_records',0),
                     'entries_truncated':bool(lock.get('entries_truncated'))}
    lock_limited = (lock_status not in ('ok','not_found') or lock_coverage['excluded_records']
                    or lock_coverage['entries_truncated'] or lock_ineligible)
    pip = report.get('pipfile_lock', {})
    pip_status = pip.get('status','not_analyzed')
    pip_entries = pip.get('entries') or []
    pip_ineligible = 0
    for item in pip_entries:
        version = item.get('locked_version')
        if pip_status in ('ok','partial') and isinstance(version,str) and PY_VERSION.fullmatch(version):
            add('PyPI',item['name'],version,'pipfile_lock')
        else:
            pip_ineligible += 1
    pip_coverage = {'status':pip_status,'observed_unique_pairs':len(pip_entries),
                    'excluded_records':pip.get('excluded_records',0),
                    'ineligible_pairs':pip_ineligible,
                    'entries_truncated':bool(pip.get('entries_truncated'))}
    pip_limited = (bool(pip) and (pip_status not in ('ok','not_found')
                   or pip_coverage['excluded_records'] or pip_coverage['entries_truncated']
                   or pip_ineligible))
    coverage_limited = any(
        item['manifest_status'] not in ('ok','not_found')
        or item['entries_truncated'] or item['ineligible_observed_declarations']
        or item['unsupported_lines']
        for item in coverage.values()
    ) or bool(lock_limited) or bool(project_limited) or bool(pip_limited)
    # When capped, favor lockfile evidence, then exact declarations; output is deterministic.
    selected = sorted(candidates,key=lambda key:(not bool(origins[key].intersection({'lockfile','pipfile_lock'})),key))[:MAX_QUERIES]
    result = {'source':ENDPOINT,'scope':'supported exact declarations and npm/Pipfile lockfile assertions only; not installed dependencies',
              'eligible_unique_versions':len(candidates),'queried_versions':0,
              'entries':[],'candidate_limit_reached':len(candidates)>MAX_QUERIES,
              'coverage':coverage,'pyproject_coverage':project_coverage,'lockfile_coverage':lock_coverage,'pipfile_coverage':pip_coverage,'coverage_limited':coverage_limited}
    if not selected:
        if all(item['manifest_status'] in ('unavailable','not_analyzed') for item in coverage.values()) and lock_status in ('unavailable','not_analyzed') and project_status in ('unavailable','not_analyzed') and pip_status in ('unavailable','not_analyzed'):
            result.update(status='unavailable',error='No dependency manifest evidence available to query.')
        else:
            result['status']='partial' if coverage_limited else 'not_applicable'
        return result
    queries = [{'package':{'ecosystem':e,'name':n},'version':v} for e,n,v in selected]
    request = Request(ENDPOINT,data=json.dumps({'queries':queries}).encode(),
                      headers={'Content-Type':'application/json','User-Agent':'DevPulse'},method='POST')
    try:
        with fetch(request,timeout=12) as response:
            raw=response.read(1_000_001)
        if len(raw)>1_000_000:
            raise ValueError('oversized response')
        data=json.loads(raw)
        if not isinstance(data,dict) or not isinstance(data.get('results'),list) or len(data['results'])!=len(selected):
            raise ValueError('invalid response count')
        entries=[]
        partial=result['candidate_limit_reached'] or coverage_limited
        for (ecosystem,name,version), item in zip(selected,data['results']):
            if not isinstance(item,dict) or any(k not in ('vulns','next_page_token') for k in item):
                raise ValueError('invalid result')
            vulns=item.get('vulns',[])
            if not isinstance(vulns,list) or any(not isinstance(v,dict) or not isinstance(v.get('id'),str) or not ID.fullmatch(v['id']) for v in vulns):
                raise ValueError('invalid advisory records')
            ids=sorted({v['id'] for v in vulns})
            token=item.get('next_page_token','')
            if not isinstance(token,str):
                raise ValueError('invalid pagination')
            incomplete=bool(token) or len(ids)>100
            partial=partial or incomplete
            entries.append({'ecosystem':ecosystem,'name':name,'version':version,'evidence':sorted(origins[(ecosystem,name,version)]),
                            'advisory_ids':ids[:100],'observed_advisory_count':len(ids),
                            'partial':incomplete})
        result.update(status='partial' if partial else 'ok',queried_versions=len(selected),entries=entries)
    except (URLError,TimeoutError,ValueError,OSError,HTTPException,RecursionError):
        result.update(status='unavailable',error='OSV lookup unavailable or returned an invalid response.')
    return result
