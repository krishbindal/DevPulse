import socket
import unittest
from unittest.mock import patch

from devpulse.server import DevPulseServer, Handler


class ConnectionLimitsTests(unittest.TestCase):
    def test_capacity_rejects_without_starting_thread(self):
        with DevPulseServer(("127.0.0.1", 0), Handler) as server:
            for _ in range(server.max_connections):
                self.assertTrue(server._connections.acquire(blocking=False))
            with patch.object(server, "shutdown_request") as close:
                server.process_request(None, None)
                close.assert_called_once_with(None)

    def test_accepted_socket_has_timeout(self):
        with DevPulseServer(("127.0.0.1", 0), Handler) as server:
            with socket.create_connection(server.server_address, timeout=2):
                request, _ = server.get_request()
                with request:
                    self.assertEqual(request.gettimeout(), server.connection_timeout)

    def test_thread_start_failure_releases_capacity(self):
        with DevPulseServer(("127.0.0.1", 0), Handler) as server:
            with patch("socketserver.ThreadingMixIn.process_request", side_effect=RuntimeError):
                with self.assertRaises(RuntimeError):
                    server.process_request(None, None)
            for _ in range(server.max_connections):
                self.assertTrue(server._connections.acquire(blocking=False))
            self.assertFalse(server._connections.acquire(blocking=False))
