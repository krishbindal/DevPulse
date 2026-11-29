import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from devpulse.local_provider import ollama_provider


class LocalHTTPTests(unittest.TestCase):
    def test_slow_body_exceeds_total_deadline(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                body = json.dumps({"done": True, "response": "[0]"}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    for byte in body:
                        self.wfile.write(bytes([byte]))
                        self.wfile.flush()
                        time.sleep(0.05)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                start = time.monotonic()
                with self.assertRaises(TimeoutError):
                    ollama_provider("model", port=server.server_port, timeout=0.4)("catalog")
                self.assertLess(time.monotonic() - start, 1.5)
            finally:
                server.shutdown()
                worker.join()
