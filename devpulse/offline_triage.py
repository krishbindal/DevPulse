"""Deterministic review prompts from offline findings, never a vulnerability score."""
from .static_python import MAX_FINDINGS

# Recommendations are fixed text; no source snippets or secret values leave the audit.
ACTIONS = {
    'SEC001': ('Review private-key marker', 'Inspect the committed location privately. If a real key is exposed, revoke or rotate it and remove it from current files and relevant history.'),
    'SEC002': ('Review GitHub token candidate', 'Verify the token privately. If genuine, revoke or rotate it, check its permissions and audit recent use.'),
    'SEC003': ('Review GitHub fine-grained token candidate', 'Verify the token privately. If genuine, revoke or rotate it, check repository permissions and audit recent use.'),
    'SEC004': ('Review AWS access-key ID candidate', 'An access-key ID alone is not a secret. Check privately whether associated credentials were exposed; deactivate or rotate only as appropriate.'),
    'SEC005': ('Triage credential-like assignment', 'Inspect the assignment privately to distinguish a placeholder or non-secret from a credential. Do not share its value or rotate anything without confirmation.'),
    'PY001': ('Review dynamic Python evaluation', 'Check whether eval or exec can receive untrusted input. Prefer a constrained parser or explicit dispatch when practical.'),
    'PY002': ('Review shell command execution', 'Inspect argument construction and trust boundaries. Prefer argument arrays and avoid shell=True for untrusted values.'),
    'PY003': ('Review pickle deserialization', 'Confirm the data source is trusted; choose a non-executable serialization format for untrusted input.'),
    'PY004': ('Review bare exception handler', 'Catch expected exception types explicitly, preserve error context, and make unexpected failures observable.'),
    'PY005': ('Review disabled TLS verification', 'Check whether verify=False is necessary. Restore certificate verification for production traffic.'),
    'PY006': ('Review os.system invocation', 'Check whether input is trusted; prefer explicit subprocess arguments without a shell.'),
    'PY007': ('Review temporary-file creation', 'Prefer secure atomic tempfile APIs over mktemp to avoid path races.'),
    'JS001': ('Review debugger statement', 'Check whether the standalone debugger statement belongs in production code.'),
    'JS002': ('Review JavaScript eval', 'Trace input provenance before deciding whether dynamic evaluation can be replaced.'),
    'JS003': ('Review disabled Node TLS verification', 'Review transport security and restore certificate checks for production workloads.'),
}
MAX_STEPS = 20

def summarize_offline_triage(static_python, secret_review, complexity, static_javascript):
    """Rank bounded locations for human review; not exploitability or severity."""
    findings = []
    for section, key in ((secret_review,'secret_review'),(static_python,'static_python'),(static_javascript,'static_javascript')):
        if not isinstance(section,dict) or section.get('status') not in ('ok','partial'):
            continue
        for finding in section.get('findings',[])[:MAX_FINDINGS]:
            if not isinstance(finding,dict):
                continue
            rule = finding.get('rule')
            path, line = finding.get('path'),finding.get('line')
            if rule not in ACTIONS or not isinstance(path,str) or type(line) is not int or line<=0:
                continue
            title, action = ACTIONS[rule]
            group = 0 if rule.startswith('SEC') else (1 if rule.startswith('PY') else 2)
            findings.append((group,rule,path,line,{'kind':'pattern','rule':rule,'path':path,'line':line,
                'title':title,'action':action}))
    findings.sort(key=lambda row:row[:4])
    entries = [item[-1] for item in findings[:MAX_STEPS]]
    observed_complexity = 0
    added_complexity = 0
    if isinstance(complexity,dict) and complexity.get('status') in ('ok','partial'):
        funcs = [f for f in complexity.get('functions',[])[:MAX_FINDINGS]
                 if isinstance(f,dict) and type(f.get('complexity_estimate')) is int
                 and f['complexity_estimate']>=20 and isinstance(f.get('path'),str)
                 and type(f.get('line')) is int and f['line']>0]
        funcs.sort(key=lambda f:(-f['complexity_estimate'],f['path'],f['line']))
        observed_complexity = len(funcs)
        for func in funcs[:5]:
            if len(entries)>=MAX_STEPS:
                break
            entries.append({'kind':'complexity','path':func['path'],'line':func['line'],
                            'complexity_estimate':func['complexity_estimate'],
                            'title':'Review complex function',
                            'action':'Consider extracting smaller units and adding focused regression tests. This estimate is not a quality or security score.'})
            added_complexity += 1
    remaining = max(0,len(findings)-min(len(findings),MAX_STEPS))
    omitted_complexity = observed_complexity-added_complexity
    statuses = [section.get('status') for section in (static_python,secret_review,complexity,static_javascript)
                if isinstance(section,dict)]
    partial = any(status in ('partial','unavailable') for status in statuses)
    return {'status':'partial' if partial or remaining or omitted_complexity else 'ok',
            'scope':'Fixed, evidence-based human review prompts; no secret values, vulnerability severity or proof of exploitability',
            'entries':entries,'entries_truncated':bool(remaining or omitted_complexity),
            'omitted_pattern_locations':remaining,
            'omitted_complexity_locations':omitted_complexity}
