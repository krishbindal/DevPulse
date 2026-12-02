"""Offline credential pattern candidates; never return matched values."""
import re
from .static_python import MAX_SOURCE_BYTES, MAX_FINDINGS

RULES={
    'SEC001': (re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----'), 'Private key marker'),
    'SEC002': (re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b'), 'GitHub token candidate'),
    'SEC003': (re.compile(r'\bgithub_pat_[A-Za-z0-9_]{60,255}\b'), 'GitHub fine-grained token candidate'),
    'SEC004': (re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'), 'AWS access key ID candidate'),
}

def inspect_secrets(source):
    if not isinstance(source,str) or len(source.encode('utf-8'))>MAX_SOURCE_BYTES:
        raise ValueError('Unsupported source size.')
    findings=[]
    observed=0
    for number,line in enumerate(source.splitlines(),1):
        for rule,(pattern,message) in RULES.items():
            if pattern.search(line):
                observed+=1
                if len(findings)<MAX_FINDINGS:
                    findings.append({'rule':rule,'line':number,'message':message})
    return {'findings':findings,'observed_findings':observed,'findings_truncated':observed>MAX_FINDINGS}
