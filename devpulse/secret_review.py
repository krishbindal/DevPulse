"""Offline credential pattern candidates; never return matched values."""
import re
from .static_python import MAX_SOURCE_BYTES, MAX_FINDINGS

RULES={
    'SEC001': (re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----'), 'Private key marker'),
    'SEC002': (re.compile(r'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b'), 'GitHub token candidate'),
    'SEC003': (re.compile(r'\bgithub_pat_[A-Za-z0-9_]{60,255}\b'), 'GitHub fine-grained token candidate'),
    'SEC004': (re.compile(r'\b(?:AKIA|ASIA)[A-Z0-9]{16}\b'), 'AWS access key ID candidate'),
}
# Conservative assignment candidates for JSON, dotenv, YAML, TOML and source files.
# The matched value is used only to reject obvious placeholders and is never emitted.
ASSIGNMENT = re.compile(
    r"""(?i)(?:^|[\\s,{])(?:const\\s+|let\\s+|var\\s+)?["']?
    (?:[A-Za-z_][\\w-]*?)?
    (?:api_key|apikey|client_secret|clientsecret|secret|token|password|passwd|access_key|accesskey)
    ["']?\\s*[:=]\\s*(["']?)([A-Za-z0-9_./+=-]{16,})\\1(?=\\s*[,;#]?\\s*$)""",
    re.VERBOSE,
)
PLACEHOLDERS = ('example', 'sample', 'dummy', 'changeme', 'your_', 'replace', 'placeholder', 'test_', 'fake_')


def inspect_secrets(source):
    if not isinstance(source,str) or len(source.encode('utf-8'))>MAX_SOURCE_BYTES:
        raise ValueError('Unsupported source size.')
    findings=[]
    observed=0
    for number,line in enumerate(source.splitlines(),1):
        matched=False
        for rule,(pattern,message) in RULES.items():
            if pattern.search(line):
                matched=True
                observed+=1
                if len(findings)<MAX_FINDINGS:
                    findings.append({'rule':rule,'line':number,'message':message})
        if not matched:
            assignment=ASSIGNMENT.search(line)
            if assignment:
                value=assignment.group(2)
                if not any(word in value.lower() for word in PLACEHOLDERS) and len(set(value))>2:
                    observed+=1
                    if len(findings)<MAX_FINDINGS:
                        findings.append({'rule':'SEC005','line':number,'message':'Credential-like assignment candidate'})
    return {'findings':findings,'observed_findings':observed,'findings_truncated':observed>MAX_FINDINGS}
