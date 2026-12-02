import argparse
import base64
import hmac
import os
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit, parse_qs
from .scanner import scan, ScanError, parse_repository
from .scan_gate import ScanGate, cacheable
from .explanation_provider import explain
from .local_provider import ollama_provider

PAGE = Path(__file__).with_name('index.html').read_bytes()
ASSETS = {'/assets/dashboard.css':(Path(__file__).with_name('dashboard.css').read_bytes(),'text/css; charset=utf-8'),
          '/assets/dashboard.js':(Path(__file__).with_name('dashboard.js').read_bytes(),'text/javascript; charset=utf-8')}
class DevPulseServer(ThreadingHTTPServer):
    # Bound handler threads independently of upstream scan limits.
    max_connections = 16
    connection_timeout = 10

    def __init__(self, address, handler):
        self._connections = threading.BoundedSemaphore(self.max_connections)
        self.scan_gate=ScanGate()
        self.ai_provider=None
        self.access_password=None
        self.ai_slot=threading.BoundedSemaphore(1)
        super().__init__(address,handler)

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(self.connection_timeout)
        return request, address

    def process_request(self, request, client_address):
        if not self._connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._connections.release()

class Handler(BaseHTTPRequestHandler):
    def reply(self, status, body, content_type, *, extra_headers=None):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control','no-store')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('X-Frame-Options','DENY')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy', "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        for name,value in (extra_headers or {}).items():
            self.send_header(name,value)
        self.end_headers()
        self.wfile.write(body)
    def json_reply(self, status, obj, *, extra_headers=None):
        self.reply(status, json.dumps(obj).encode(), 'application/json; charset=utf-8', extra_headers=extra_headers)
    def do_GET(self):
        try:
            url = urlsplit(self.path)
            if not self.path.startswith('/') or url.scheme or url.netloc or url.fragment:
                raise ValueError('Invalid request target')
        except ValueError:
            return self.json_reply(400, {'error':'Invalid request target'})
        if self.server.server_address[0] == '127.0.0.1' and (url.path == '/api/scan' or self.server.access_password is not None):
            port = self.server.server_port
            allowed = (f'127.0.0.1:{port}', f'localhost:{port}')
            if port == 80:
                allowed += ('127.0.0.1', 'localhost')
            hosts = self.headers.get_all('Host', [])
            if len(hosts) != 1 or hosts[0].lower() not in allowed:
                return self.json_reply(403, {'error':'Untrusted local Host header'})
        if self.server.access_password is not None and url.path != '/health':
            expected = 'Basic ' + base64.b64encode(('devpulse:' + self.server.access_password).encode()).decode('ascii')
            headers = self.headers.get_all('Authorization', [])
            if len(headers) != 1 or not hmac.compare_digest(headers[0].encode('utf-8'), expected.encode('ascii')):
                return self.json_reply(401, {'error':'Authentication required'},
                                       extra_headers={'WWW-Authenticate':'Basic realm="DevPulse", charset="UTF-8"'})
        if url.path == '/':
            return self.reply(200, PAGE, 'text/html; charset=utf-8')
        if url.path in ASSETS:
            body,content_type=ASSETS[url.path]
            return self.reply(200,body,content_type)
        if url.path == '/health':
            return self.json_reply(200, {'status':'ok'})
        if url.path != '/api/scan':
            return self.json_reply(404, {'error':'Not found'})
        # Browser metadata is defense in depth, not authentication.
        # Preserve clients that do not send Fetch Metadata headers.
        sites = self.headers.get_all('Sec-Fetch-Site', [])
        if sites and sites != ['same-origin'] and sites != ['none']:
            return self.json_reply(403, {'error':'Cross-origin scan requests are not allowed'})
        if len(url.query) > 2048:
            return self.json_reply(400, {'error':'Query too long'})
        try:
            if re.search(r'%(?![0-9A-Fa-f]{2})', url.query):
                raise ValueError('Invalid percent encoding')
            params = parse_qs(url.query, keep_blank_values=True, max_num_fields=8, strict_parsing=True, errors='strict')
            if set(params) - {'repo', 'advisories', 'static', 'ai', 'mode'}:
                raise ValueError('Unknown scan parameter')
            if len(params.get('repo',[]))!=1 or any(flag in params and params[flag] not in (['0'],['1']) for flag in ('advisories','static','ai')):
                raise ValueError('Supply one repository and optional advisory/static/AI flags of 0 or 1.')
            owner,repo=parse_repository(params['repo'][0])
            value=owner.lower()+'/'+repo.lower()
            advisory=params.get('advisories')==['1']
            static=params.get('static')==['1']
            ai=params.get('ai')==['1']
            mode=params.get('mode',['quick'])
            if mode not in (['quick'],['deep'],['full']):
                raise ValueError('Invalid scan mode.')
            budget={'quick':5,'deep':50,'full':200}[mode[0]]
            if budget!=5 and (not static or self.server.server_address[0]!='127.0.0.1'):
                raise ValueError('Expanded scans require static review and a loopback listener.')
            if ai:
                expected=f'127.0.0.1:{self.server.server_port}'
                if (self.server.server_address[0] != '127.0.0.1'
                        or self.headers.get_all('Host') != [expected]
                        or sites != ['same-origin']):
                    return self.json_reply(403, {'error':'Local same-origin AI requests only'})
            key=(value,advisory,static,ai) if ai else (value,advisory,static)
            if budget!=5:
                key=key+(budget,)
            gate=self.server.scan_gate
            state,cached=gate.begin(key)
            if state=='hit':
                return self.reply(200,cached,'application/json; charset=utf-8',extra_headers={'X-DevPulse-Cache':'HIT'})
            if state in ('busy','limited'):
                return self.json_reply(429,{'error':'Scan capacity reached. Retry shortly.'},
                                       extra_headers={'Retry-After':'5' if state=='busy' else '60'})
            payload=None
            try:
                options={'include_advisories':True} if advisory else {}
                if static:
                    options['include_static']=True
                if budget!=5:
                    options['source_limit']=budget
                github_fetch=getattr(self.server,'github_fetch',None)
                if github_fetch is not None:
                    options['fetch']=github_fetch
                report=scan(value,include_languages=True,include_inventory=True,include_ci=True,include_dependencies=True,**options)
                if ai:
                    provider=self.server.ai_provider
                    acquired=provider is not None and self.server.ai_slot.acquire(blocking=False)
                    try:
                        report['explanations']=explain(report,provider,enabled=acquired)
                    finally:
                        if acquired:
                            self.server.ai_slot.release()
                encoded=json.dumps(report).encode()
                if not ai and cacheable(report):
                    payload=encoded
            finally:
                gate.finish(key,payload)
            self.reply(200,encoded,'application/json; charset=utf-8',extra_headers={'X-DevPulse-Cache':'MISS'})
        except ValueError as exc:
            self.json_reply(400, {'error':str(exc)})
        except ScanError as exc:
            self.json_reply(502, {'error':str(exc)})

def parse_args(argv=None):
    parser=argparse.ArgumentParser(description='DevPulse local development server')
    parser.add_argument('--host',choices=('127.0.0.1','0.0.0.0'),default='127.0.0.1',
                        help='Use 0.0.0.0 only inside a local container or isolated network.')
    parser.add_argument('--port',type=int,default=8000)
    parser.add_argument('--ollama-model')
    parser.add_argument('--ollama-port',type=int,default=11434)
    args=parser.parse_args(argv)
    if args.ollama_model is not None:
        if args.host != '127.0.0.1':
            parser.error('Ollama requires a loopback listener')
        try:
            ollama_provider(args.ollama_model,port=args.ollama_port)
        except ValueError as exc:
            parser.error(str(exc))
    if not 1<=args.port<=65535:
        parser.error('port must be between 1 and 65535')
    return args

def main():
    from .github_auth import authenticated_fetch
    args=parse_args()
    token = os.environ.get('DEVPULSE_GITHUB_TOKEN')
    try:
        github_fetch = authenticated_fetch(token) if token is not None else None
    except ValueError as exc:
        raise SystemExit(str(exc)) from None
    if github_fetch is not None and args.host != '127.0.0.1':
        raise SystemExit('GitHub authentication requires loopback.')
    password = os.environ.get('DEVPULSE_ACCESS_PASSWORD')
    if password is not None and (len(password) < 24 or len(password) > 256 or not password.isascii() or not password.isprintable()):
        raise SystemExit('DEVPULSE_ACCESS_PASSWORD must contain 24–256 printable ASCII characters.')
    if args.host=='0.0.0.0':
        print('Warning: local prototype; do not expose this listener publicly.',flush=True)
    with DevPulseServer((args.host,args.port),Handler) as server:
        server.access_password = password
        server.github_fetch = github_fetch
        if args.ollama_model is not None:
            server.ai_provider=ollama_provider(args.ollama_model,port=args.ollama_port)
        print(f'DevPulse: http://{args.host}:{args.port}',flush=True)
        server.serve_forever()

if __name__ == '__main__':
    main()
