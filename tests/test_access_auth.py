import base64
import http.client
import threading
import unittest
from unittest.mock import patch
from devpulse.server import DevPulseServer, Handler


class AccessAuthTests(unittest.TestCase):
    def test_access_gate(self):
        with DevPulseServer(('127.0.0.1',0),Handler) as server:
            server.access_password = 'fixture-password-123456789'
            token = 'Basic ' + base64.b64encode(('devpulse:'+server.access_password).encode()).decode()
            thread = threading.Thread(target=server.serve_forever,daemon=True)
            thread.start()
            try:
                with patch('devpulse.server.scan',return_value={'full_name':'a/b'}) as scan:
                    for path, auth, status in [('/',None,401),('/assets/dashboard.js',None,401),
                        ('/api/scan?repo=a/b',None,401),('/api/scan?repo=a/b','Basic invalid',401),
                        ('/health',None,200),('/',token,200),('/api/scan?repo=a/b',token,200)]:
                        conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                        try:
                            conn.request('GET',path,headers={'Authorization':auth} if auth else {})
                            response=conn.getresponse()
                            response.read()
                            self.assertEqual(response.status,status)
                            if status==401:
                                self.assertTrue(response.getheader('WWW-Authenticate').startswith('Basic '))
                        finally:
                            conn.close()
                    conn=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                    try:
                        conn.request('GET','/',headers={'Host':'untrusted.example'})
                        response=conn.getresponse()
                        response.read()
                        self.assertEqual(response.status,403)
                        self.assertIsNone(response.getheader('WWW-Authenticate'))
                    finally:
                        conn.close()
                    scan.assert_called_once()
            finally:
                server.shutdown()
                thread.join(3)
