"""Bounded Pipfile.lock v6 exact-version assertions; never resolve or install packages."""
import json
import re
from .dependencies import decode_manifest, MAX_DECLARATIONS

MAX_PIPFILE_LOCK_BYTES = 1_000_000
NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,198}\Z')
VERSION = re.compile(r'==([0-9]+(?:\.[0-9]+)*)\Z')
MAX_RECORDS = 10000
PYPI_URLS = ('https://pypi.org/simple', 'https://pypi.org/simple/') 

def summarize_pipfile_lock(blob, expected_sha):
    data = json.loads(decode_manifest(blob, expected_sha, max_bytes=MAX_PIPFILE_LOCK_BYTES))
    if not isinstance(data, dict):
        raise ValueError('Invalid Pipfile.lock.')
    meta = data.get('_meta')
    if not isinstance(meta, dict) or not isinstance(meta.get('pipfile-spec'), int) or type(meta['pipfile-spec']) is not int or meta['pipfile-spec'] != 6:
        raise ValueError('Unsupported Pipfile.lock format.')
    sources=meta.get('sources')
    if not isinstance(sources,list) or len(sources)>20:
        raise ValueError('Pipfile.lock sources unavailable or unsupported.')
    trusted=set()
    for source in sources:
        if not isinstance(source,dict) or type(source.get('name')) is not str or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',source['name']):
            raise ValueError('Invalid Pipfile.lock source.')
        if source.get('url') in PYPI_URLS and source.get('verify_ssl') is True:
            trusted.add(source['name'])
    only_source = sources[0]['name'] if len(sources)==1 else None
    results = {}
    observed = 0
    excluded = 0
    for section in ('default', 'develop'):
        records = data.get(section, {})
        if not isinstance(records, dict):
            raise ValueError('Invalid Pipfile.lock section.')
        observed += len(records)
        if observed > MAX_RECORDS:
            raise ValueError('Pipfile.lock record budget exceeded.')
        for name, info in records.items():
            if not isinstance(name, str) or len(name) > 200 or not NAME.fullmatch(name) or not isinstance(info, dict):
                excluded += 1
                continue
            # Non-registry paths, URLs, VCS and editable entries are excluded.
            if any(key in info for key in ('git','path','file','url','editable','ref')):
                excluded += 1
                continue
            index = info.get('index', only_source)
            if type(index) is not str or index not in trusted:
                excluded += 1
                continue
            spec = info.get('version')
            if not isinstance(spec,str):
                excluded += 1
                continue
            match = VERSION.fullmatch(spec)
            if not match:
                excluded += 1
                continue
            normalized = re.sub(r'[-_.]+','-', name).lower()
            results.setdefault((normalized, match.group(1)),set()).add(section)
    keys = sorted(results)
    rows = [{'name':name,'locked_version':version,'sections':sorted(results[(name,version)])}
            for name,version in keys[:MAX_DECLARATIONS]]
    truncated = len(keys) > MAX_DECLARATIONS
    return {'status':'partial' if excluded or truncated else 'ok',
            'manifest':'Pipfile.lock','blob_sha':expected_sha,'observed_records':observed,
            'eligible_unique_versions':len(keys),'excluded_records':excluded,
            'entries':rows,'entries_truncated':truncated,
            'scope':'Committed Pipfile.lock v6 assertions, not installed packages or resolved environment evidence'}
