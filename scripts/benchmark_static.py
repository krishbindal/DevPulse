"""Offline synthetic benchmark; not a production latency claim."""
import json
import platform
import statistics
import time
import tracemalloc
from devpulse.static_python import inspect_source


def main():
    source = "import os as operating\n" + "operating.system(command)\n" * 2000
    assert len(source.encode()) <= 64000
    samples = []
    for _ in range(20):
        start = time.perf_counter()
        findings = inspect_source(source)
        samples.append((time.perf_counter() - start) * 1000)
        if len(findings) != 2000:
            raise RuntimeError("Unexpected benchmark finding count")
    tracemalloc.start()
    try:
        inspect_source(source)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    print(json.dumps({"python": platform.python_version(), "platform": platform.platform(),
                      "source_bytes": len(source.encode()), "iterations": len(samples),
                      "median_ms": statistics.median(samples), "max_ms": max(samples),
                      "peak_traced_bytes": peak, "scope": "synthetic offline AST review"}))


if __name__ == "__main__":
    main()
