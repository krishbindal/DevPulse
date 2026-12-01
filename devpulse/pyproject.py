"""Read PEP 621 declarations without executing build code."""
import re
from .dependencies import decode_manifest, MAX_DECLARATIONS
from .python_requirements import PIN, BARE

try:
    import tomllib
except ImportError:
    tomllib = None


def summarize_pyproject(blob, expected_sha):
    text = decode_manifest(blob, expected_sha)
    if tomllib is None:
        return {'status': 'unavailable', 'error': 'TOML parsing requires Python 3.11+'}
    data = tomllib.loads(text)
    project = data.get('project', {})
    if not isinstance(project, dict):
        raise ValueError('Invalid project table.')
    values = project.get('dependencies', [])
    if not isinstance(values, list) or any(not isinstance(v, str) for v in values):
        raise ValueError('Invalid project dependencies.')
    entries = []
    unsupported = 0
    for value in values:
        pin, bare = PIN.fullmatch(value.strip()), BARE.fullmatch(value.strip())
        if not (pin or bare):
            unsupported += 1
            continue
        name = (pin or bare)[1]
        if len(entries) < MAX_DECLARATIONS:
            entries.append({'name': re.sub(r'[-_.]+', '-', name).lower(),
                            'declared_version': pin[2] if pin else None})
    truncated = len(values) - unsupported > MAX_DECLARATIONS
    incomplete = ('project' not in data or 'dependencies' in project.get('dynamic', [])
                  or bool(project.get('optional-dependencies')) or bool(data.get('tool', {}).get('poetry')))
    return {'status': 'partial' if unsupported or truncated or incomplete else 'ok',
            'manifest': 'pyproject.toml', 'blob_sha': expected_sha,
            'total_declarations': len(values), 'unsupported_declarations': unsupported,
            'entries': entries, 'entries_truncated': truncated,
            'other_sections_unanalyzed': incomplete}
