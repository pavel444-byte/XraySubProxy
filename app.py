#!/usr/bin/env python3
"""Local subscription gateway dashboard. Xray-core handles all client traffic."""
import argparse
import json
import re
import shutil
import signal
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from gateway import MAX_BYTES, ImportErrorSafe
from service import Service
from sharing import Feed, FEED_PORT, WS_PORT
from ipaddress import IPv4Address
from dashboard_auth import DashboardAuth, LOGIN_HTML

ASSETS = {'/' + name: ((Path(__file__).parent / 'cloud' / name).read_bytes(), mime)
          for name, mime in [('style.css', 'text/css'), ('orbit.svg', 'image/svg+xml')]}
INDEX = Path(__file__).with_name('index.html').read_bytes()


class Panel(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send_data(self, code, data, mime='application/json', cookie=None):
        self.send_response(code)
        for key, value in {
            'Content-Type': mime, 'Content-Length': str(len(data)), 'Cache-Control': 'no-store',
            'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer',
            'Content-Security-Policy': "default-src 'none'; script-src 'unsafe-inline'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
        }.items():
            self.send_header(key, value)
        if cookie is not None:
            self.send_header('Set-Cookie', cookie)
        self.end_headers()
        self.wfile.write(data)

    def respond(self, code, value, cookie=None):
        self.send_data(code, json.dumps(value).encode(), cookie=cookie)

    def authorized(self, require_origin=False):
        ip, port = self.connection.getsockname()
        # Docker DNAT preserves the browser's IPv4 Host, not the socket's IP.
        if self.server.server_address[0] == '0.0.0.0':
            try:
                ip = str(IPv4Address(self.headers.get('Host', '').partition(':')[0]))
            except ValueError:
                return False
        host = ip if port == 80 else f'{ip}:{port}'
        origin = self.headers.get('Origin')
        return (self.headers.get('Host') == host
                and (origin == f'http://{host}' or (origin is None and not require_origin))
                and self.headers.get('Sec-Fetch-Site') in (None, 'same-origin', 'none'))

    def do_GET(self):
        if not self.authorized():
            return self.respond(403, {'error': 'Invalid dashboard host or origin'})
        if self.path in ASSETS:
            return self.send_data(200, *ASSETS[self.path])
        authenticated = self.server.auth.authenticated(self.headers.get('Cookie'))
        if self.path == '/':
            return self.send_data(200, INDEX if authenticated else LOGIN_HTML, 'text/html; charset=utf-8')
        if not authenticated:
            return self.respond(401, {'error': 'Dashboard sign-in required'})
        if self.path == '/api/session':
            return self.respond(200, {'ok': True})
        if self.path == '/api/credentials':
            with self.server.gateway.lock:
                return self.respond(200, {'password': self.server.gateway.gateway.password})
        if self.path == '/api/activity':
            return self.respond(200, self.server.gateway.gateway.activity.snapshot())
        if self.path == '/api/status':
            with self.server.gateway.lock:
                return self.respond(200, self.server.gateway.status())
        return self.respond(404, {'error': 'Not found'})

    def do_POST(self):
        if not self.authorized(require_origin=True):
            return self.respond(403, {'error': 'Invalid dashboard host or origin'})
        if self.path == '/api/login':
            try:
                size = int(self.headers.get('Content-Length', '0'))
                if not 0 < size <= 2048 or self.headers.get('Content-Type') != 'application/json':
                    return self.respond(400, {'error': 'Invalid sign-in request'})
                data = json.loads(self.rfile.read(size))
                if not isinstance(data, dict) or not isinstance(data.get('password'), str):
                    raise ValueError
            except (ValueError, UnicodeError):
                return self.respond(400, {'error': 'Invalid sign-in request'})
            code, token = self.server.auth.login(data['password'])
            if code != 200:
                return self.respond(code, {'error': 'Too many attempts. Wait one minute.' if code == 429 else 'Sign-in failed'})
            self.server.auth.logout(self.headers.get('Cookie'))
            return self.respond(200, {'ok': True}, cookie=self.server.auth.cookie(token))
        if not self.server.auth.authenticated(self.headers.get('Cookie')):
            return self.respond(401, {'error': 'Dashboard sign-in required'})
        if self.path == '/api/logout':
            self.server.auth.logout(self.headers.get('Cookie'))
            return self.respond(200, {'ok': True}, cookie=self.server.auth.cookie())
        if self.path == '/api/refresh':
            try:
                return self.respond(200, self.server.gateway.refresh())
            except ImportErrorSafe as exc:
                return self.respond(400, {'error': str(exc)})
        if self.path not in ('/api/import', '/api/remove', '/api/profiles', '/api/settings', '/api/activity', '/api/share'):
            return self.respond(404, {'error': 'Not found'})
        try:
            size = int(self.headers.get('Content-Length', '0'))
            limit = 32768 if self.path in ('/api/settings', '/api/import') else 4096
            if self.path == '/api/profiles':
                limit = 2 * MAX_BYTES + 4096  # Account for JSON escaping. Check decoded bytes in Service.
            if not 0 < size <= limit or self.headers.get('Content-Type') != 'application/json':
                return self.respond(400, {'error': 'Invalid request'})
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError
            if self.path == '/api/share':
                return self.respond(200, self.server.gateway.share(data['command'], data.get('node')))
            if self.path == '/api/settings':
                return self.respond(200, self.server.gateway.configure(data))
            if self.path == '/api/activity':
                activity = self.server.gateway.gateway.activity
                activity.manage(data['command'])
                return self.respond(200, activity.snapshot())
            if self.path == '/api/profiles':
                result = self.server.gateway.import_profiles(data['profiles'], allow_plain=data.get('allow_plain', False))
                return self.respond(200, result)
            if self.path == '/api/remove':
                return self.respond(200, self.server.gateway.remove(data['subscription']))
            if 'urls' in data:
                if 'url' in data:
                    raise ValueError
                result = self.server.gateway.import_urls(data['urls'], allow_plain=data.get('allow_plain', False),
                                                         register_device=data.get('register_device', False))
                return self.respond(200, result)
            url = data['url']
            if not isinstance(url, str):
                raise ValueError('invalid URL')
            result = self.server.gateway.import_url(url.strip(), allow_plain=data.get('allow_plain', False),
                                                    register_device=data.get('register_device', False))
        except (ValueError, KeyError, RecursionError) as exc:
            return self.respond(400, {'error': str(exc) if isinstance(exc, ImportErrorSafe) else 'Invalid request'})
        return self.respond(200, result)

    def do_CONNECT(self):
        self.respond(405, {'error': 'Not a forward proxy'})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option, purpose in [('--bind', 'SOCKS'), ('--share-bind', 'feed and WebSocket'),
                            ('--dashboard-bind', 'dashboard')]:
        parser.add_argument(option, type=IPv4Address, default='127.0.0.1',
                            help=f'{purpose} IPv4 address (default 127.0.0.1, all interfaces 0.0.0.0)')
    parser.add_argument('--subnet', help=argparse.SUPPRESS)  # Compatibility with older commands.
    parser.add_argument('--port', type=int, default=50870, help='Local dashboard port')
    parser.add_argument('--base-port', type=int, default=11080, help='First location SOCKS port')
    parser.add_argument('--xray', default='xray', help='Path to official Xray-core binary')
    parser.add_argument('--state-dir', default='~/.local/share/xraysubproxy', help='Private directory for saved subscription and credentials')
    parser.add_argument('--refresh-minutes', type=int, default=30, help='Automatic subscription refresh interval')
    parser.add_argument('--share-domain', help='Dedicated HTTPS hostname behind Caddy')
    args = parser.parse_args()
    if args.share_domain:
        if len(args.share_domain) > 253 or not re.fullmatch(
                r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}', args.share_domain):
            parser.error('Use a lowercase sharing hostname without scheme, path or port')
        if any(port == args.port or args.base_port <= port < args.base_port + 48 for port in (FEED_PORT, WS_PORT)):
            parser.error('Sharing requires reserved ports 50871 and 50872')
    if not (0 <= args.port <= 65535 and 1024 <= args.base_port <= 65535 - 48):
        parser.error('Invalid dashboard or SOCKS port range')
    if not 5 <= args.refresh_minutes <= 1440:
        parser.error('Refresh interval must be 5-1440 minutes')
    binary = shutil.which(args.xray)
    if not binary:
        parser.error('Xray-core binary not found; install it from https://github.com/XTLS/Xray-core/releases')
    try:
        gateway = Service(str(args.bind), args.base_port, binary, args.state_dir, args.refresh_minutes,
                          args.share_domain, str(args.share_bind))
        auth = DashboardAuth(args.state_dir)
        gateway.restore()
    except (ValueError, OSError, ImportErrorSafe) as exc:
        parser.error(str(exc))
    server = ThreadingHTTPServer((str(args.dashboard_bind), args.port), Panel)
    server.gateway = gateway
    server.auth = auth
    if args.share_domain:
        feed = ThreadingHTTPServer((str(args.share_bind), FEED_PORT), Feed)
        feed.gateway = gateway
        threading.Thread(target=feed.serve_forever, daemon=True).start()
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    threading.Thread(target=server.serve_forever, daemon=True).start()
    threading.Thread(target=gateway.run_refresh_loop, args=(stop,), daemon=True).start()
    print(f'Dashboard: http://{args.dashboard_bind}:{server.server_port}/', flush=True)
    print(f'Local dashboard password file: {auth.path}', flush=True)
    try:
        stop.wait()
    finally:
        server.shutdown()
        server.server_close()
        if args.share_domain:
            feed.shutdown()
            feed.server_close()
        gateway.stop()


if __name__ == '__main__':
    main()
