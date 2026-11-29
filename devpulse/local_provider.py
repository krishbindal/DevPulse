"""Explicit local Ollama adapter; never follows redirects or uses proxies."""
import http.client
import json
import re
import socket
import threading
import time

from .explanation_provider import MAX_REQUEST_BYTES
from .explanations import MAX_RESPONSE_BYTES

MAX_ENVELOPE_BYTES = 32768


def ollama_provider(model, *, port=11434, timeout=5):
    """Return a trusted callable for a local model; no connection until called.

    Timeout bounds both socket inactivity and the HTTP exchange.
    The local service must be trusted. No remote host configuration is accepted.
    """
    if not isinstance(model, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}", model):
        raise ValueError("Invalid model name")
    if type(port) is not int or not 1 <= port <= 65535:
        raise ValueError("Invalid port")
    if type(timeout) not in (int, float) or not 0 < timeout <= 30:
        raise ValueError("Invalid timeout")

    def provider(payload):
        if not isinstance(payload, str) or len(payload.encode("utf-8")) > MAX_REQUEST_BYTES:
            raise ValueError("Invalid payload")
        body = json.dumps({"model": model, "prompt": payload, "stream": False,
                           "options": {"num_predict": 128}}, ensure_ascii=True)
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        deadline = time.monotonic() + timeout
        expired = threading.Event()
        connection.connect()
        sock = connection.sock

        def interrupt():
            expired.set()
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

        timer = threading.Timer(max(0, deadline - time.monotonic()), interrupt)
        timer.daemon = True
        timer.start()
        try:
            connection.request("POST", "/api/generate", body=body,
                               headers={"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError("Local provider returned non-success status")
            raw = response.read(MAX_ENVELOPE_BYTES + 1)
            if len(raw) > MAX_ENVELOPE_BYTES:
                raise ValueError("Local provider envelope too large")
            envelope = json.loads(raw)
            if not isinstance(envelope, dict) or envelope.get("done") is not True:
                raise ValueError("Incomplete provider response")
            result = envelope.get("response")
            if not isinstance(result, str) or len(result.encode("utf-8")) > MAX_RESPONSE_BYTES:
                raise ValueError("Invalid provider response")
            if expired.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("Local provider deadline exceeded")
            return result
        except Exception as exc:
            if expired.is_set() or time.monotonic() >= deadline:
                raise TimeoutError("Local provider deadline exceeded") from exc
            raise
        finally:
            timer.cancel()
            connection.close()

    return provider
