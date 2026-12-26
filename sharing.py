"""Optional subscription feed. TLS terminates at a dedicated reverse proxy."""
import base64
import hashlib
import hmac
import http.client
import json
import secrets
import ssl
import uuid
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, quote

FEED_PORT = 50871
WS_PORT = 50872
WS_PATH = '/connect'


def derive(key, purpose):
    return hmac.digest(key.encode(), purpose.encode(), 'sha256')


def feed_path(key):
    return '/sub/' + derive(key, 'subscription').hex()


def profiles(nodes, key):
    return [{'email': f'exit-{i}@gateway.local',
             'id': str(uuid.UUID(bytes=derive(key, 'exit:' + node.id)[:16], version=4))}
            for i, node in enumerate(nodes)]


def inbound(nodes, key, bind='127.0.0.1'):
    return {'tag': 'shared', 'listen': bind, 'port': WS_PORT, 'protocol': 'vless',
            'settings': {'decryption': 'none', 'users': profiles(nodes, key)},
            'streamSettings': {'network': 'ws', 'wsSettings': {'path': WS_PATH}}}


def _locations(nodes, key):
    for i, (node, profile) in enumerate(zip(nodes, profiles(nodes, key)), 1):
        yield node.id, f'{i:02} · {node.label}', profile['id']


def links(nodes, key, domain):
    # WebSocket upgrades use HTTP/1.1 even when the front end also offers HTTP/2.
    return {node_id: f'vless://{user}@{domain}:443?encryption=none&security=tls'
            f'&sni={domain}&alpn=http%2F1.1&type=ws&host={domain}'
            f'&path={quote(WS_PATH, safe="")}#{quote(label, safe="")}'
            for node_id, label, user in _locations(nodes, key)}


def subscription(nodes, key, domain, fmt='base64'):
    if fmt in ('base64', 'plain'):
        data = '\n'.join(links(nodes, key, domain).values()).encode()
        return base64.b64encode(data) if fmt == 'base64' else data
    locations = list(_locations(nodes, key))
    names = [label for _, label, _ in locations]
    if fmt == 'mihomo':
        proxies = [{'name': label, 'type': 'vless', 'server': domain, 'port': 443,
                    'uuid': user, 'network': 'ws', 'tls': True, 'servername': domain,
                    'alpn': ['http/1.1'], 'udp': True,
                    'ws-opts': {'path': WS_PATH, 'headers': {'Host': domain}}}
                   for _, label, user in locations]
        config = {'mixed-port': 7890, 'allow-lan': False, 'mode': 'rule', 'proxies': proxies,
                  'proxy-groups': [{'name': 'Gateway', 'type': 'select', 'proxies': names}],
                  'rules': ['MATCH,Gateway']}
    elif fmt == 'sing-box':
        outbounds = [{'type': 'vless', 'tag': label, 'server': domain, 'server_port': 443,
                      'uuid': user, 'tls': {'enabled': True, 'server_name': domain, 'alpn': ['http/1.1']},
                      'transport': {'type': 'ws', 'path': WS_PATH, 'headers': {'Host': domain}}}
                     for _, label, user in locations]
        config = {'inbounds': [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': 2080}],
                  'outbounds': [{'type': 'selector', 'tag': 'Gateway', 'outbounds': names}, *outbounds],
                  'route': {'final': 'Gateway'}}
    else:
        raise ValueError('Unsupported feed format')
    return json.dumps(config, ensure_ascii=False).encode()


def _probe_path(key):
    # Separate from the subscription credential. This path only answers HEAD.
    return '/sub/' + derive(key, 'route-check').hex()


def _check_route(domain, path, websocket=False):
    conn = http.client.HTTPSConnection(domain, timeout=5)
    try:
        if websocket:
            nonce = base64.b64encode(secrets.token_bytes(16)).decode()
            conn.request('GET', path, headers={'Upgrade': 'websocket', 'Connection': 'Upgrade',
                                               'Sec-WebSocket-Version': '13', 'Sec-WebSocket-Key': nonce})
        else:
            conn.request('HEAD', path)
        response = conn.getresponse()
        if websocket and response.status == 101:
            # RFC 6455 section 4.2.2
            accept = hashlib.sha1((nonce + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()
            connection = response.getheader('Connection', '').lower().split(',')
            if (response.getheader('Upgrade', '').lower() == 'websocket'
                    and 'upgrade' in (token.strip() for token in connection)
                    and response.getheader('Sec-WebSocket-Accept') == base64.b64encode(accept).decode()):
                return 'WebSocket upgrade succeeded (101).'
            return 'Invalid WebSocket upgrade. Check the reverse proxy headers.'
        if not websocket and response.status == 204 and response.getheader('X-Subscription-Check') == 'ok':
            return 'Subscription route reached this gateway (204).'
        if response.status == 403:
            return 'HTTP 403. The proxy denied access from the gateway. Client access may differ.'
        if response.status == 407:
            return 'HTTP 407. Check for a location port such as 11080 or an authenticated forward proxy.'
        return f'HTTP {response.status}. Check the forwarding port, path and proxy settings.'
    except ssl.SSLCertVerificationError:
        return 'Certificate verification failed. Check the certificate and sharing domain.'
    except (OSError, http.client.HTTPException):
        return 'Could not reach the HTTPS host from the gateway. Check DNS, TLS and network access.'
    finally:
        conn.close()


def check_routes(domain, key):
    return {'feed': _check_route(domain, _probe_path(key)),
            'websocket': _check_route(domain, WS_PATH, websocket=True)}


class Feed(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        service = self.server.gateway
        path, _, query = self.path.partition('?')
        with service.lock:
            key = service.share_key
            if not key:
                return self.send_error(404)
            if self.command == 'HEAD' and hmac.compare_digest(path.encode(), _probe_path(key).encode()):
                self.send_response(204)
                self.send_header('X-Subscription-Check', 'ok')
                self.send_header('Cache-Control', 'no-store')
                self.end_headers()
                return
            if not hmac.compare_digest(path.encode(), feed_path(key).encode()):
                return self.send_error(404)
            try:
                fmt = parse_qs(query, max_num_fields=32).get('format', ['base64'])[0]
                payload = subscription(service.gateway.nodes, key, service.domain, fmt)
            except ValueError:
                return self.send_error(400, 'Invalid subscription format')
        mime = 'application/json' if fmt in ('mihomo', 'sing-box') else 'text/plain'
        self.send_response(200)
        self.send_header('Content-Type', mime + '; charset=utf-8')
        self.send_header('Profile-Title', 'XraySubProxy')
        self.send_header('Cache-Control', 'private, no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        if self.command != 'HEAD':
            self.wfile.write(payload)
