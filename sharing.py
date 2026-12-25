"""Optional subscription feed. TLS terminates at a dedicated reverse proxy."""
import base64
import hmac
import uuid
from http.server import BaseHTTPRequestHandler
from urllib.parse import quote

FEED_PORT = 50871
WS_PORT = 50872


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
            'streamSettings': {'network': 'ws', 'wsSettings': {'path': '/connect'}}}


def subscription(nodes, key, domain):
    links = []
    for i, (node, profile) in enumerate(zip(nodes, profiles(nodes, key)), 1):
        label = quote(f'{i:02} · {node.label}', safe='')
        links.append(f"vless://{profile['id']}@{domain}:443?encryption=none&security=tls"
                     f'&sni={domain}&type=ws&host={domain}&path=%2Fconnect#{label}')
    return base64.b64encode('\n'.join(links).encode())


class Feed(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        service = self.server.gateway
        with service.lock:
            key = service.share_key
            if not key or not hmac.compare_digest(self.path.encode(), feed_path(key).encode()):
                return self.send_error(404)
            payload = subscription(service.gateway.nodes, key, service.domain)
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain; charset=utf-8')
        self.send_header('Cache-Control', 'private, no-store')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
