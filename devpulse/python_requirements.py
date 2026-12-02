"""Conservative root requirements.txt parsing; never install or follow includes."""
import re
from .dependencies import decode_manifest, MAX_DECLARATIONS

# Intentionally narrow subset, not a complete PEP 508 parser.
NAME = r'[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,198}[A-Za-z0-9])?'
VERSION = r'[0-9][A-Za-z0-9.!+_-]{0,127}'
PIN = re.compile(r'(' + NAME + r')\s*==\s*(' + VERSION + r')\Z')
RANGE = re.compile(r'(' + NAME + r')\s*((?:>=|<=|~=|!=|>|<)\s*' + VERSION + r'(?:\s*,\s*(?:>=|<=|~=|!=|>|<|==)\s*' + VERSION + r')*)\Z')
PLATFORM = re.compile(r'platform_system\s*(==|!=)\s*([\x27\x22])(Windows|Linux|Darwin)\2\Z')
BARE = re.compile(r'(' + NAME + r')\Z')

def summarize_requirements(blob, expected_sha):
    text = decode_manifest(blob, expected_sha)
    entries = []
    counts = {'exact_pins':0,'bare_names':0,'unsupported_lines':0}
    for line in text.splitlines():
        value = line.strip()
        if not value or value.startswith('#'):
            continue
        # Only strip whitespace-delimited comments; never expose unparsed input.
        value = re.split(r'\s+#', value, maxsplit=1)[0].strip()
        declaration, sep, marker = value.partition(';')
        marker = marker.strip()
        if sep and not PLATFORM.fullmatch(marker):
            counts['unsupported_lines'] += 1
            continue
        value = declaration.strip()
        pin, bare, ranged = PIN.fullmatch(value), BARE.fullmatch(value), RANGE.fullmatch(value)
        if pin:
            kind, name, version = 'exact_pins', pin[1], pin[2]
        elif bare:
            kind, name, version = 'bare_names', bare[1], None
        elif ranged:
            kind, name, version = 'version_ranges', ranged[1], None
        else:
            counts['unsupported_lines'] += 1
            continue
        counts[kind] = counts.get(kind,0)+1
        if len(entries)<MAX_DECLARATIONS:
            entries.append({'name':re.sub(r'[-_.]+','-',name).lower(),
                            'declared_version':version if not sep else None})
            if ranged or sep:
                entries[-1]['declared_spec']=ranged[2] if ranged else ('=='+version if version else None)
            if sep:
                entries[-1]['environment_marker']=marker
    total = counts['exact_pins']+counts['bare_names']+counts.get('version_ranges',0)
    return {'status':'partial' if counts['unsupported_lines'] or total>MAX_DECLARATIONS else 'ok',
            'manifest':'requirements.txt','blob_sha':expected_sha,'counts':counts,
            'entries':entries,'entries_truncated':total>MAX_DECLARATIONS}
