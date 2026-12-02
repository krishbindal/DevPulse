"""Measure local HTTP handling, not real upstream or production latency."""
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import statistics
import threading
import time
from unittest.mock import patch
from devpulse.server import DevPulseServer, Handler


def main():
    report = {'full_name': 'fixture/repo', 'scanned_at': 'synthetic'}
    for key in ('languages','inventory','ci','npm_dependencies','python_dependencies',
                'pyproject_dependencies','npm_lockfile','pipfile_lock','advisories','static_python',
                'practices','recommendations'):
        report[key] = {'status': 'ok'}
    with DevPulseServer(('127.0.0.1', 0), Handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        def request(expected):
            start = time.perf_counter()
            conn = http.client.HTTPConnection('127.0.0.1', server.server_port, timeout=3)
            try:
                conn.request('GET', '/api/scan?repo=fixture/repo')
                response = conn.getresponse()
                body = json.loads(response.read())
                if response.status != 200 or response.getheader('X-DevPulse-Cache') != expected or body != report:
                    raise RuntimeError('Unexpected HTTP benchmark response')
                return (time.perf_counter() - start) * 1000
            finally:
                conn.close()
        try:
            with patch('devpulse.server.scan', return_value=report) as scanner:
                miss = request('MISS')
                hits = [request('HIT') for _ in range(50)]
                with ThreadPoolExecutor(max_workers=4) as pool:
                    concurrent = list(pool.map(lambda _: request('HIT'), range(40)))
                if scanner.call_count != 1:
                    raise RuntimeError('Cache did not isolate upstream calls')
            print(json.dumps({'scope':'loopback HTTP with mocked upstream', 'cold_ms':miss,
                              'hit_median_ms':statistics.median(hits), 'hit_max_ms':max(hits),
                              'hits':len(hits), 'concurrent_hits':len(concurrent),
                              'concurrent_workers':4, 'concurrent_median_ms':statistics.median(concurrent),
                              'concurrent_max_ms':max(concurrent), 'upstream_calls':1}))
        finally:
            server.shutdown()
            thread.join(3)


if __name__ == '__main__':
    main()
