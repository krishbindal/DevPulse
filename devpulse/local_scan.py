"""Offline review of committed Git blobs; never execute repository code."""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path
from .static_python import review_sample, MAX_SOURCE_BYTES, MAX_FINDINGS
from .secret_review import inspect_secrets
from .complexity import inspect_complexity
from .static_javascript import review_sample as review_js
from .offline_triage import summarize_offline_triage
from .dependencies import decode_manifest

def scan_local(directory, source_limit=200):
    if type(source_limit) is not int or not 1 <= source_limit <= 200:
        raise ValueError('Invalid source budget.')
    root=Path(directory).resolve(strict=True)
    env={k:v for k,v in os.environ.items() if not k.upper().startswith('GIT_')}
    env.update(GIT_NO_LAZY_FETCH='1',GIT_TERMINAL_PROMPT='0',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL=os.devnull)
    def git(*args):
        return subprocess.check_output(['git','--no-replace-objects','-C',str(root),*args],
                                       timeout=20,stderr=subprocess.DEVNULL,env=env)
    commit=git('rev-parse','--verify','HEAD^{commit}').decode().strip()
    if not re.fullmatch(r'[0-9a-f]{40}',commit):
        raise ValueError('Only SHA-1 Git repositories are supported.')
    raw=git('ls-tree','-r','-z','-l',commit)
    if len(raw)>4_000_000:
        raise ValueError('Tree exceeds supported size.')
    files=[]
    observed=0
    js_files=[]
    js_observed=0
    config_files=[]
    config_observed=0
    for record in raw.split(b'\0'):
        if not record:
            continue
        metadata,path=record.split(b'\t',1)
        mode,kind,sha,size=metadata.split()
        if kind!=b'blob' or mode not in (b'100644',b'100755'):
            continue
        item={'path':path.decode('utf-8','replace'),'sha':sha.decode(),'size':int(size)}
        if path.endswith(b'.py'):
            observed+=1
            if item['size']<=MAX_SOURCE_BYTES:
                files.append(item)
        elif path.endswith((b'.js',b'.mjs',b'.cjs',b'.jsx',b'.ts',b'.tsx',b'.mts',b'.cts')):
            js_observed+=1
            if item['size']<=MAX_SOURCE_BYTES:
                js_files.append(item)
        else:
            name=path.rsplit(b'/',1)[-1].lower()
            if name==b'.env' or name.startswith(b'.env.') or name.endswith((b'.json',b'.yaml',b'.yml',b'.toml',b'.ini',b'.properties')):
                config_observed+=1
                if item['size']<=MAX_SOURCE_BYTES:
                    config_files.append(item)
    files.sort(key=lambda item:item['path'])
    selected=files[:source_limit]
    js_selected=sorted(js_files,key=lambda item:item['path'])[:source_limit]
    config_selected=sorted(config_files,key=lambda item:item['path'])[:min(source_limit,50)]
    secret_selected=selected+js_selected+config_selected
    allowed={item['sha']:item['size'] for item in secret_selected}
    cache={}
    def blob(sha):
        if sha in cache:
            return cache[sha]
        if sha not in allowed:
            raise ValueError('Unselected blob.')
        try:
            data=git('cat-file','blob',sha)
        except (subprocess.SubprocessError,OSError) as exc:
            raise ValueError('Local blob unavailable.') from exc
        if len(data)!=allowed[sha] or hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()!=sha:
            raise ValueError('Local blob integrity mismatch.')
        cache[sha]={'sha':sha,'size':len(data),'encoding':'base64','content':base64.b64encode(data).decode()}
        return cache[sha]
    inventory={'status':'ok','truncated':False,'python_sources':{'observed_count':observed,'eligible_count':len(files),'sample':selected}}
    inventory['javascript_sources']={'observed_count':js_observed,'eligible_count':len(js_files),'sample':js_selected}
    javascript=review_js(inventory,blob,source_limit=source_limit)
    python_review=review_sample(inventory,blob,source_limit=source_limit)
    secret_observed=observed+js_observed+config_observed
    secret_eligible=len(files)+len(js_files)+len(config_files)
    secrets={'status':'ok',
             'scope':'Credential pattern candidates in selected committed Python, JavaScript/TypeScript and configuration files; no values or source excerpts; no Git history',
             'observed_files':secret_observed,'eligible_files':secret_eligible,
             'observed_by_type':{'python':observed,'javascript_typescript':js_observed,'configuration':config_observed},
             'selected_files':len(secret_selected),'analyzed_files':0,
             'failed_files':0,'findings':[],'observed_findings':0}
    for item in secret_selected:
        sha=item['sha']
        try:
            result=inspect_secrets(decode_manifest(blob(sha),sha,max_bytes=MAX_SOURCE_BYTES))
        except (ValueError,UnicodeError,RecursionError,OverflowError):
            secrets['failed_files']+=1
            continue
        secrets['analyzed_files']+=1
        secrets['observed_findings']+=result['observed_findings']
        remaining=MAX_FINDINGS-len(secrets['findings'])
        secrets['findings'].extend(dict(m,path=item['path'],blob_sha=sha) for m in result['findings'][:remaining])
    secrets['findings_truncated']=secrets['observed_findings']>MAX_FINDINGS
    if secrets['failed_files'] or secret_observed>len(secret_selected) or secrets['findings_truncated']:
        secrets['status']='partial'
    if secret_selected and not secrets['analyzed_files']:
        secrets['status']='unavailable'
    elif not secret_observed:
        secrets['status']='not_applicable'
    metrics={'status':'ok','scope':'Syntactic function complexity estimates; not a quality score','observed_files':observed,'selected_files':len(selected),'analyzed_files':0,'observed_functions':0,'functions':[]}
    for item in selected:
        sha=item['sha']
        try:
            result=inspect_complexity(decode_manifest(blob(sha),sha,max_bytes=MAX_SOURCE_BYTES))
        except (ValueError,SyntaxError,RecursionError,OverflowError):
            continue
        metrics['analyzed_files']+=1
        metrics['observed_functions']+=result['observed_functions']
        metrics['functions'].extend(dict(m,path=item['path'],blob_sha=sha) for m in result['functions'])
        metrics['functions'].sort(key=lambda m:(-m['complexity_estimate'],-m['lines'],m['path'],m['line']))
        del metrics['functions'][MAX_FINDINGS:]
    metrics['functions_truncated']=metrics['observed_functions']>len(metrics['functions'])
    if metrics['analyzed_files']<observed:
        metrics['status']='partial' if metrics['analyzed_files'] else 'unavailable'
    elif not observed:
        metrics['status']='not_applicable'
    triage=summarize_offline_triage(python_review,secrets,metrics,javascript)
    return {'source':'local committed Git snapshot','commit_sha':commit,
            'static_python':python_review,'secret_review':secrets,'complexity':metrics,
            'static_javascript':javascript,'offline_triage':triage}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory')
    parser.add_argument('--limit',type=int,choices=(5,50,200),default=200)
    args=parser.parse_args()
    try:
        print(json.dumps(scan_local(args.directory,args.limit),indent=2))
    except (ValueError,OSError,subprocess.SubprocessError):
        parser.exit(1,'Local scan failed: invalid or unavailable Git snapshot.\n')

if __name__=='__main__':
    main()
