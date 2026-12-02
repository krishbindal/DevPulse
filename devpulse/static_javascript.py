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
