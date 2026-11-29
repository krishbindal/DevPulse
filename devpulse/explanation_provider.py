"""Optional trusted provider adapter; no network calls by default."""
import json
from .explanations import evidence_catalog, select_explanations

MAX_REQUEST_BYTES = 8192


def explain(report, provider=None, *, enabled=False):
    """Reorder evidence through an explicitly enabled trusted callable.

    The adapter must enforce its own transport timeout and response size
    limit. No raw report, repository identifiers or credentials are passed.
    Provider exceptions and invalid selections preserve deterministic output.
    """
    fallback = select_explanations(report)
    if enabled is not True or provider is None:
        return fallback
    catalog = evidence_catalog(report)
    if not catalog:
        return fallback
    payload = json.dumps(
        {"instruction": "Return only a JSON array containing every catalog ID exactly once.",
         "catalog": catalog}, ensure_ascii=True, separators=(",", ":"))
    if len(payload.encode("utf-8")) > MAX_REQUEST_BYTES:
        return fallback
    try:
        response = provider(payload)
    except Exception:
        return fallback
    return select_explanations(report, response)
