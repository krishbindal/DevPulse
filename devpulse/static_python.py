"""Small, bounded Python AST heuristic review. Never import or execute scanned code."""
import ast
from .dependencies import decode_manifest, SHA

MAX_FILES = 5
MAX_SOURCE_BYTES = 64_000
MAX_FINDINGS = 100
RULES = {
    'PY001': 'Direct eval/exec call; review whether input is trusted.',
    'PY002': 'Explicit subprocess shell=True; review command construction.',
    'PY003': 'Direct pickle load/loads call; review data provenance.',
    'PY005': 'Explicit TLS verification disabled; review transport security.',
    'PY006': 'Direct os.system call; review command construction.',
    'PY007': 'Direct tempfile.mktemp call; review temporary file race risk.',
    'PY004': 'Bare except clause; review exception handling.',
}

def inspect_source(source):
    tree = ast.parse(source)
    matches = []
    # Only unambiguous top-level module imports; this is not name resolution.
    aliases = {}
    top_level = set(tree.body)
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for item in statement.names:
                if item.asname and item.name in ('requests','os','tempfile','pickle','subprocess'):
                    aliases[item.asname] = item.name
    # Conservatively exclude aliases with any visible rebinding.
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            aliases.pop(node.id, None)
        elif isinstance(node, ast.arg):
            aliases.pop(node.arg, None)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            aliases.pop(node.name, None)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            aliases.pop(node.name, None)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            aliases.pop(node.rest, None)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            aliases.pop(node.name, None)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            for item in node.names:
                bound = item.asname or item.name.split('.')[0]
                if bound in aliases and (not isinstance(node, ast.Import) or item.name != aliases[bound] or node not in top_level):
                    aliases.pop(bound, None)
    for node in ast.walk(tree):
        rule = None
        if isinstance(node,ast.Call):
            func = node.func
            if isinstance(func,ast.Name) and func.id in ('eval','exec'):
                rule = 'PY001'
            elif isinstance(func,ast.Attribute) and isinstance(func.value,ast.Name):
                module = aliases.get(func.value.id, func.value.id)
                if module=='subprocess' and func.attr in ('run','Popen','call','check_call','check_output') and any(
                    k.arg=='shell' and isinstance(k.value,ast.Constant) and k.value.value is True for k in node.keywords
                ):
                    rule = 'PY002'
                elif module=='requests' and func.attr in ('get','post','put','patch','delete','head','options','request') and any(
                    k.arg=='verify' and isinstance(k.value,ast.Constant) and k.value.value is False for k in node.keywords
                ):
                    rule = 'PY005'
                elif module=='os' and func.attr=='system':
                    rule = 'PY006'
                elif module=='tempfile' and func.attr=='mktemp':
                    rule = 'PY007'
                elif module=='pickle' and func.attr in ('load','loads'):
                    rule = 'PY003'
        elif isinstance(node,ast.ExceptHandler) and node.type is None:
            rule = 'PY004'
        if rule:
            matches.append({'rule':rule,'line':node.lineno,'message':RULES[rule]})
    return sorted(matches,key=lambda m:(m['line'],m['rule']))

def review_sample(inventory, fetch_blob, *, source_limit=MAX_FILES):
    if type(source_limit) is not int or not 1 <= source_limit <= 200:
        raise ValueError('Source limit must be between 1 and 200.')
    if inventory.get('status') not in ('ok','partial'):
        return {'status':'unavailable','error':'Repository tree evidence unavailable.'}
    candidates=inventory.get('python_sources',{})
    sample=candidates.get('sample',[])
    files=sample[:source_limit]
    observed=candidates.get('observed_count',0)
    eligible=candidates.get('eligible_count',0)
    result={'status':'ok','scope':'bounded Python AST heuristics; not a complete security audit',
            'observed_python_files':observed,'eligible_python_files':eligible,
            'selected_files':len(files),'analyzed_files':0,'failed_files':[],
            'analyzed_evidence':[],'findings':[],'observed_findings':0,
            'findings_truncated':False}
    if inventory.get('status') == 'partial' or inventory.get('truncated') or observed>len(files) or len(sample)>len(files):
        result['status']='partial'
    for item in files:
        sha,path=item['sha'],item['path']
        try:
            if not isinstance(sha,str) or not SHA.fullmatch(sha):
                raise ValueError('Invalid blob SHA.')
            source=decode_manifest(fetch_blob(sha),sha,max_bytes=MAX_SOURCE_BYTES)
            findings=inspect_source(source)
        except (ValueError,SyntaxError,RecursionError,OverflowError) as exc:
            result['failed_files'].append({'path':path,'blob_sha':sha,'reason':'Unreadable or unsupported Python source.'})
            result['status']='partial'
            continue
        result['analyzed_files']+=1
        result['analyzed_evidence'].append({'path':path,'blob_sha':sha})
        result['observed_findings']+=len(findings)
        remaining=MAX_FINDINGS-len(result['findings'])
        result['findings'].extend(dict(m,path=path,blob_sha=sha) for m in findings[:remaining])
    result['findings_truncated']=result['observed_findings']>MAX_FINDINGS
    if result['findings_truncated']:
        result['status']='partial'
    if files and not result['analyzed_files']:
        result['status']='unavailable'
        result['error']='No selected Python file could be analyzed.'
    elif not files and not observed and result['status']=='ok':
        result['status']='not_applicable'
    return result
