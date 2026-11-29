"""Explain an exported report offline, optionally using a trusted local Ollama."""
import argparse
import json

from .compare import read_report
from .explanation_provider import explain
from .local_provider import ollama_provider


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report")
    parser.add_argument("--ollama-model", help="Explicitly enable local model selection")
    parser.add_argument("--port", type=int, default=11434)
    parser.add_argument("--timeout", type=float, default=5)
    args = parser.parse_args(argv)
    try:
        report = read_report(args.report)
        if not isinstance(report, dict) or not isinstance(report.get("full_name"), str) or not report["full_name"]:
            raise ValueError("Expected a DevPulse report with full_name")
        provider = None
        if args.ollama_model is not None:
            provider = ollama_provider(args.ollama_model, port=args.port, timeout=args.timeout)
        result = explain(report, provider, enabled=provider is not None)
    except (OSError, ValueError, TypeError, AttributeError, RecursionError):
        parser.exit(2, "Cannot explain report: invalid input or configuration\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
