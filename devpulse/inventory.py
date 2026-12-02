"""Bounded, non-executing inspection of GitHub tree metadata."""
from collections import Counter
from pathlib import PurePosixPath
from .dependencies import SHA
from .static_python import MAX_FILES, MAX_SOURCE_BYTES
from .practices import document_kind

MANIFESTS = {'package.json','package-lock.json','pnpm-lock.yaml','yarn.lock',
             'pyproject.toml','requirements.txt','poetry.lock','uv.lock','Pipfile',
             'Pipfile.lock','Cargo.toml','Cargo.lock','go.mod','go.sum',
             'pom.xml','build.gradle','build.gradle.kts','Gemfile','Gemfile.lock',
             'composer.json','composer.lock','packages.lock.json','bun.lock','bun.lockb'}
MAX_EXAMPLES = 50

def summarize_tree(data, *, source_limit=MAX_FILES):
    if type(source_limit) is not int or not 1 <= source_limit <= 200:
        raise ValueError('Source limit must be between 1 and 200.')
    if (not isinstance(data, dict) or type(data.get('truncated')) is not bool
            or not isinstance(data.get('tree'), list) or not isinstance(data.get('sha'), str)):
        raise ValueError('Unexpected GitHub tree response.')
    paths = set()
    counts = Counter()
    roots = Counter()
    root_package = None
    root_requirements = None
    root_lock = None
    root_pyproject = None
    root_pipfile_lock = None
    javascript_count = 0
    javascript_candidates = []
    python_count = 0
    python_candidates = []
    manifests, workflows, docs, tests = [], [], [], []
    practice_docs={key:[] for key in ('readme','license','security','contributing')}
    for entry in data['tree']:
        if not isinstance(entry, dict):
            raise ValueError('Invalid tree entry.')
        path, kind, mode = entry.get('path'), entry.get('type'), entry.get('mode')
        if not isinstance(path, str) or not path or path in paths or kind not in ('blob','tree','commit'):
            raise ValueError('Invalid or duplicate tree path.')
        paths.add(path)
        if kind == 'tree':
            counts['directories'] += 1
            continue
        if kind == 'commit':
            counts['submodules'] += 1
            continue
        if mode == '120000':
            counts['symlinks'] += 1
            continue
        if mode not in ('100644','100755'):
            raise ValueError('Unexpected file mode.')
        counts['files'] += 1
        p = PurePosixPath(path)
        roots[p.parts[0] if len(p.parts) > 1 else '(root)'] += 1
        name = p.name
        kind=document_kind(path)
        if kind:
            practice_docs[kind].append(path)
        if p.suffix in ('.js','.mjs','.cjs','.jsx'):
            javascript_count += 1
            sha,size=entry.get('sha'),entry.get('size')
            if isinstance(sha,str) and SHA.fullmatch(sha) and type(size) is int and 0<=size<=MAX_SOURCE_BYTES:
                javascript_candidates.append({'path':path,'sha':sha,'size':size})
        if p.suffix == '.py':
            python_count += 1
            sha,size=entry.get('sha'),entry.get('size')
            if isinstance(sha,str) and SHA.fullmatch(sha) and type(size) is int and 0<=size<=MAX_SOURCE_BYTES:
                python_candidates.append({'path':path,'sha':sha,'size':size})
        if path == 'Pipfile.lock':
            root_pipfile_lock = {'sha':entry.get('sha'),'size':entry.get('size')}
        if path == 'pyproject.toml':
            root_pyproject = {'sha':entry.get('sha'),'size':entry.get('size')}
        if path == 'package-lock.json':
            root_lock = {'sha':entry.get('sha'),'size':entry.get('size')}
        if path == 'requirements.txt':
            root_requirements = {'sha':entry.get('sha'),'size':entry.get('size')}
        if path == 'package.json':
            root_package = {'sha':entry.get('sha'),'size':entry.get('size')}
        if name in MANIFESTS or (name.startswith('requirements') and name.endswith('.txt')):
            manifests.append(path)
        if len(p.parts) == 3 and p.parts[:2] == ('.github','workflows') and p.suffix in ('.yml','.yaml'):
            workflows.append(path)
        if name.lower().startswith(('readme','license','security','contributing','code_of_conduct')):
            docs.append(path)
        if any(part in ('test','tests','__tests__','spec') for part in p.parts[:-1]) or name.startswith('test_') or name.endswith(('_test.py','.test.js','.test.ts','.spec.js','.spec.ts')):
            tests.append(path)
    def evidence(items):
        return {'observed_count':len(items),'examples':sorted(items)[:MAX_EXAMPLES],
                'examples_truncated':len(items)>MAX_EXAMPLES}
    return {'status':'partial' if data['truncated'] else 'ok',
            'tree_sha':data['sha'],'truncated':data['truncated'],
            'root_package_json':root_package,'root_requirements_txt':root_requirements,
            'root_package_lock_json':root_lock, 'root_pyproject_toml':root_pyproject,
            'root_pipfile_lock':root_pipfile_lock,
            'javascript_sources':{'observed_count':javascript_count,'eligible_count':len(javascript_candidates),
                                  'sample':sorted(javascript_candidates,key=lambda item:item['path'])[:source_limit]},
            'python_sources':{'observed_count':python_count,'eligible_count':len(python_candidates),
                              'sample':sorted(python_candidates,key=lambda item:item['path'])[:source_limit]},
            'observed':{k:counts[k] for k in ('files','directories','symlinks','submodules')},
            'top_directories':[{'path':k,'observed_files':v} for k,v in sorted(roots.items(),key=lambda i:(-i[1],i[0]))[:20]],
            'practice_documents':{key:evidence(items) for key,items in practice_docs.items()},
            'dependency_manifests':evidence(manifests),'workflow_files':evidence(workflows),
            'documentation_files':evidence(docs),'test_file_candidates':evidence(tests)}
