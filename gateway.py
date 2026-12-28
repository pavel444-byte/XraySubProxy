"""HTTPS subscription importer and shared, authenticated Xray SOCKS gateway."""
import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.parse
from collections import Counter, deque
from dataclasses import dataclass

import sharing
import xray_profiles

MAX_BYTES = 2 * 1024 * 1024
MAX_NODES = 48
# Some providers select their subscription format by the client's product token.
HAPP_AGENT = 'Happ/4.8.17 (compatible; XraySubProxy/1)'
PLACEHOLDER = 'provider placeholder'


class ImportErrorSafe(ValueError):
    """Error suitable for display without revealing subscription credentials."""


class NoLocations(ImportErrorSafe):
    """An HTTP 200 response without a usable subscription in the requested format."""


class ProviderPlaceholder(NoLocations):
    """A provider notice represented as a dummy server."""


class UnsupportedProfile(ValueError):
    """Static rejection reason. Never include a provider value in this message."""


def _base64(value):
    return base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)


# Private LANs, carrier/VPN networks and synthetic DNS used by TUN clients.
_PRIVATE_FEEDS = tuple(map(ipaddress.ip_network, (
    '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10',
    '198.18.0.0/15', 'fc00::/7',
)))
_SYNTHETIC_V4 = ipaddress.IPv4Network('240.0.0.0/4')


def _synthetic_answer(hostname, ip):
    # Some VPNs map DNS names into Class E and route those IPs inside the tunnel.
    # Only accept mappings for names, never numeric URLs or limited broadcast.
    if ip not in _SYNTHETIC_V4 or ip in (_SYNTHETIC_V4.network_address, _SYNTHETIC_V4.broadcast_address):
        return False
    try:
        socket.inet_aton(hostname.rstrip('.'))  # Includes legacy numeric IPv4 forms.
    except OSError:
        return ':' not in hostname
    return False


def _subscription_addresses(hostname, port, allow_private):
    public, synthetic, private = set(), set(), set()
    for info in socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM):
        ip = ipaddress.ip_address(info[4][0])
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if _synthetic_answer(hostname, ip):
            synthetic.add(str(ip))
        elif ip.is_global and not ip.is_multicast:
            public.add(str(ip))
        elif allow_private and any(ip in network for network in _PRIVATE_FEEDS):
            private.add(str(ip))
    addresses = sorted(public) + sorted(synthetic) or sorted(private)
    if not addresses:
        if not allow_private:
            raise ImportErrorSafe('Subscription redirect resolved only to blocked addresses. Check the provider link.')
        raise ImportErrorSafe('DNS returned no permitted subscription address. Check for a DNS filter on the gateway.')
    return addresses[:8]


class PinnedHTTPS(http.client.HTTPSConnection):
    def __init__(self, hostname, ip, timeout, port=443):
        super().__init__(hostname, port=port, timeout=timeout, context=ssl.create_default_context())
        self.ip = ip

    def connect(self):
        raw = socket.create_connection((self.ip, self.port), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def fetch_subscription(url, *, happ=False, device_key=None):
    try:
        original = urllib.parse.urlsplit(url)
        origin = (original.hostname, original.port or 443)
        for _ in range(5):
            parsed = urllib.parse.urlsplit(url)
            if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
                    or parsed.port == 0 or len(url) > 4096):
                raise ImportErrorSafe('Paste a full HTTPS subscription URL including its private path.')
            # A registration belongs to the original HTTPS host and port. A CDN
            # redirect must never receive this identifier or a new device slot.
            same_origin = (parsed.hostname, parsed.port or 443) == origin
            device_id = None
            if device_key and same_origin:
                scope = f'{origin[0]}:{origin[1]}'.encode()
                device_id = hmac.digest(device_key, scope, 'sha256').hex()[:32]
            body, redirect = _fetch_once(parsed, parsed.hostname == original.hostname, happ, device_id,
                                         redirected_device=bool(device_key and not same_origin))
            if redirect is None:
                return body
            url = urllib.parse.urljoin(url, redirect)
        raise ImportErrorSafe('Too many subscription redirects.')
    except ImportErrorSafe:
        raise
    except socket.gaierror as exc:
        raise ImportErrorSafe('Subscription DNS lookup failed. Check the hostname and gateway DNS.') from exc
    except (OSError, UnicodeError, ValueError) as exc:
        raise ImportErrorSafe('Could not securely fetch the subscription.') from exc


def _check_device_headers(response, device_id, redirected_device):
    # Subscription panels can return a 200 with a dummy VLESS link on refusal.
    def enabled(name):
        return (response.getheader(name) or '').strip().lower() in ('true', '1')

    missing = enabled('x-hwid-not-supported')
    limited = enabled('x-hwid-limit')
    if enabled('x-hwid-max-devices-reached') or (limited and not missing):
        raise ImportErrorSafe('The provider device limit is full. Free a slot in your provider account and retry.')
    if missing:
        if redirected_device:
            raise ImportErrorSafe('The provider redirected to a different host or port that requires a device ID. '
                                  'Use the direct subscription URL for that server.')
        if device_id:
            raise ImportErrorSafe('The provider rejected the gateway device ID. Check the registered device '
                                  'in your provider account.')
        raise ImportErrorSafe('The provider requires a device ID. Select Register this gateway and import again. '
                              'This may use one device slot.')


def _fetch_once(parsed, allow_private, happ=False, device_id=None, *, redirected_device=False):
    port = parsed.port or 443
    target = parsed.path or '/'
    if parsed.query:
        target += '?' + parsed.query
    target = urllib.parse.quote(target, safe="/?:@!$&'()*+,;=-._~%[]")
    headers = {'Accept': 'application/json, text/plain, */*', 'Accept-Encoding': 'identity',
               'User-Agent': HAPP_AGENT if happ else 'XraySubProxy/1'}
    if device_id:
        headers.update({'X-HWID': device_id, 'X-Device-OS': platform.system(), 'X-Device-Model': 'XraySubProxy'})
    error = 'Cannot connect to the subscription server. Check the gateway network or VPN.'
    for address in _subscription_addresses(parsed.hostname, port, allow_private):
        conn = PinnedHTTPS(parsed.hostname, address, 8, port)
        try:
            conn.request('GET', target, headers=headers)
            response = conn.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                location = response.getheader('Location')
                if not location:
                    raise ImportErrorSafe('Subscription redirect has no destination.')
                return None, location
            _check_device_headers(response, device_id, redirected_device)
            if response.status != 200:
                raise ImportErrorSafe(f'Subscription returned HTTP {response.status}. Check the full link and token.')
            if int(response.getheader('Content-Length', '0')) > MAX_BYTES:
                raise ImportErrorSafe('Subscription exceeds 2 MiB.')
            body = response.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ImportErrorSafe('Subscription exceeds 2 MiB.')
            return body.decode('utf-8-sig'), None
        except ssl.SSLCertVerificationError:
            error = 'Subscription TLS certificate verification failed. Check the hostname and gateway clock.'
        except (OSError, http.client.HTTPException):
            continue
        finally:
            conn.close()
    raise ImportErrorSafe(error)


def _query(parsed):
    return {k.lower(): v[-1] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}


def _reality_settings(query):
    if not query.get('pbk'):
        raise UnsupportedProfile('missing REALITY public key')
    try:
        key = _base64(query['pbk'])
        if len(key) != 32:
            raise ValueError
    except ValueError as exc:
        raise UnsupportedProfile('invalid REALITY public key') from exc
    short_id = query.get('sid', '')
    if not re.fullmatch(r'(?:[0-9a-fA-F]{2}){0,8}', short_id):
        raise UnsupportedProfile('invalid REALITY short ID')
    reality = {'serverName': query.get('sni', ''), 'fingerprint': query.get('fp') or 'chrome',
               'publicKey': base64.urlsafe_b64encode(key).decode().rstrip('='), 'shortId': short_id}
    if query.get('spx'):
        if not query['spx'].startswith('/'):
            raise UnsupportedProfile('invalid REALITY spider path')
        reality['spiderX'] = query['spx']
    if query.get('pqv'):
        if not re.fullmatch(r'[\w-]{2603}', query['pqv'], re.ASCII):
            raise UnsupportedProfile('invalid REALITY verification key')
        reality['mldsa65Verify'] = query['pqv']
    return reality


def _stream(query):
    network = (query.get('type') or 'tcp').lower()
    network = {'raw': 'tcp', 'websocket': 'ws', 'splithttp': 'xhttp'}.get(network, network)
    if network not in ('tcp', 'ws', 'grpc', 'xhttp', 'httpupgrade'):
        raise UnsupportedProfile('unsupported transport')
    security = query.get('security', 'none').lower()
    if security not in ('none', 'tls', 'reality'):
        raise UnsupportedProfile('unsupported security')
    stream = {'network': network, 'security': security}
    if network == 'ws':
        stream['wsSettings'] = {'path': query.get('path') or '/', 'headers': {'Host': query['host']}} if query.get('host') else {'path': query.get('path') or '/'}
    if network == 'xhttp':
        if query.get('mode') and query['mode'] not in ('auto', 'stream-one', 'stream-up', 'packet-up'):
            raise UnsupportedProfile('unsupported XHTTP mode')
        stream['xhttpSettings'] = {k: query[k] for k in ('path', 'host', 'mode') if query.get(k)}
    if network == 'httpupgrade':
        stream['httpupgradeSettings'] = {k: query[k] for k in ('path', 'host') if query.get(k)}
    if network == 'grpc':
        grpc = {'serviceName': query.get('servicename', '')}
        if query.get('authority'):
            grpc['authority'] = query['authority']
        if query.get('mode') == 'multi':
            grpc['multiMode'] = True
        stream['grpcSettings'] = grpc
    if security == 'tls':
        tls = {'serverName': query.get('sni') or query.get('server_name') or ''}
        if query.get('alpn'):
            tls['alpn'] = [item.strip() for item in query['alpn'].split(',') if item.strip()]
        if query.get('fp'):
            tls['fingerprint'] = query['fp']
        stream['tlsSettings'] = tls
    if security == 'reality':
        if network not in ('tcp', 'grpc', 'xhttp'):
            raise UnsupportedProfile('REALITY requires TCP, gRPC or XHTTP')
        stream['realitySettings'] = _reality_settings(query)
    if query.get('allowinsecure', '0').lower() not in ('0', 'false', ''):
        raise UnsupportedProfile('TLS verification disabled by allowInsecure')
    return stream


@dataclass
class Node:
    id: str
    label: str
    protocol: str
    outbound: dict
    subscription: str = "primary"
    routes: list | None = None

    def summary(self, port):
        result = {'id': self.id, 'subscription': self.subscription, 'label': self.label, 'protocol': self.protocol, 'port': port}
        if self.protocol == 'vless':
            stream = self.outbound['streamSettings']
            security = stream['security']
            if security == 'none' and self.outbound['settings']['encryption'] != 'none':
                security = 'vless-encryption'
            result.update(network=stream['network'], security=security)
        return result


def _vless_node(profile, original=None, *, allow_plain=False):
    host, port, user, options = profile.host, profile.port, profile.user, profile.options
    # Some subscription panels send a notice as a dummy VLESS location.
    local = host in ('localhost', '127.0.0.1', '::1')
    dummy = user.replace('-', '') == '0' * 32 or (port == 1 and options.get('security') == 'none')
    if host in ('0.0.0.0', '::') or (local and dummy):
        raise UnsupportedProfile(PLACEHOLDER)
    if not host or len(host) > 253 or not port or not 1 <= port <= 65535 or not user:
        raise UnsupportedProfile('invalid VLESS endpoint')
    # Xray accepts UUIDs and short custom IDs. One invalid ID can break the whole config.
    if len(user.encode()) > 30 and not re.fullmatch(
            r'[a-fA-F0-9]{8}(?:-?[a-fA-F0-9]{4}){3}-?[a-fA-F0-9]{12}', user):
        raise UnsupportedProfile('invalid VLESS ID')
    # Xray's standard single-key VLESS Encryption profiles use an unpadded
    # Base64url X25519 or ML-KEM-768 public key. Xray handles the protocol.
    encryption = options.get('encryption') or 'none'
    if encryption != 'none' and not re.fullmatch(
            r'mlkem768x25519plus\.(native|xorpub|random)\.[01]rtt\.(?:[\w-]{43}|[\w-]{1579})',
            encryption, re.ASCII):
        raise UnsupportedProfile('unsupported VLESS encryption')
    settings = {'address': host, 'port': port, 'id': user, 'encryption': encryption}
    if options.get('flow'):
        if options['flow'] not in ('xtls-rprx-vision', 'xtls-rprx-vision-udp443'):
            raise UnsupportedProfile('unsupported VLESS flow')
        settings['flow'] = options['flow']
    stream = _stream(options)
    if stream['security'] == 'none' and encryption == 'none' and not allow_plain:
        raise UnsupportedProfile('unencrypted VLESS. Only select Allow unencrypted VLESS on a trusted network')
    label = ''.join(c for c in profile.label if c.isprintable())[:80] or host
    outbound = {'protocol': 'vless', 'settings': settings, 'streamSettings': stream}
    # Preserve existing URI-based IDs and make JSON IDs insensitive to formatting.
    identity = original or json.dumps([label, outbound], sort_keys=True)
    return Node(hashlib.sha256(identity.encode()).hexdigest()[:12], label, 'vless', outbound)


def parse_link(link, *, allow_plain=False):
    parsed = urllib.parse.urlsplit(link.strip())
    proto = parsed.scheme.lower()
    if proto not in ('vless', 'vmess', 'trojan', 'ss'):
        raise ValueError('unsupported protocol')
    if proto == 'vmess':
        data = json.loads(_base64(link.strip()[8:]).decode())
        host, port = data['add'], int(data['port'])
        query = {'type': data.get('net') or 'tcp', 'security': 'tls' if data.get('tls') == 'tls' else 'none',
                 'sni': data.get('sni', ''), 'host': data.get('host', ''), 'path': data.get('path', '/'),
                 'servicename': data.get('path', '') if data.get('net') == 'grpc' else ''}
        secret = data['id']
        label = data.get('ps') or host
        if int(data.get('aid') or 0):
            raise ValueError('legacy VMess alterId unsupported')
        settings = {'address': host, 'port': port, 'id': secret, 'security': data.get('scy') or 'auto'}
    elif proto == 'ss':
        raw = parsed.netloc
        if '@' not in raw:
            raw = _base64(raw).decode()
        auth, destination = raw.rsplit('@', 1)
        if ':' not in auth:
            auth = _base64(auth).decode()
        method, secret = auth.split(':', 1)
        loc = urllib.parse.urlsplit('ss://' + destination)
        host, port = loc.hostname, loc.port
        if method not in ('aes-128-gcm', 'aes-256-gcm', 'chacha20-poly1305', '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm'):
            raise ValueError('unsupported cipher')
        if parsed.query:
            raise ValueError('plugins not supported')
        label = urllib.parse.unquote(parsed.fragment) or host
        settings = {'address': host, 'port': port, 'method': method, 'password': secret}
        query = {}
    else:
        host, port = parsed.hostname, parsed.port
        secret = urllib.parse.unquote(parsed.username or '')
        query = _query(parsed)
        label = urllib.parse.unquote(parsed.fragment) or host
        if proto == 'vless':
            profile = xray_profiles.Vless(host, port, secret, label, xray_profiles.uri_options(query))
            return _vless_node(profile, link.strip(), allow_plain=allow_plain)
        settings = {'address': host, 'port': port, 'password': secret}
    if not host or not port or not 1 <= port <= 65535 or not secret or len(host) > 253 or len(secret) > 1024:
        raise ValueError('invalid endpoint')
    stream = _stream(query)
    if proto == 'trojan' and stream['security'] == 'none':
        stream = _stream({**query, 'security': 'tls'})
    if proto == 'ss' and stream['network'] != 'tcp':
        raise ValueError('unsupported shadowsocks transport')
    label = ''.join(c for c in label if c.isprintable())[:80] or host
    return Node(hashlib.sha256(link.strip().encode()).hexdigest()[:12], label, proto,
                {'protocol': 'shadowsocks' if proto == 'ss' else proto, 'settings': settings, 'streamSettings': stream})


def _subscription_entries(text):
    text = text.strip().lstrip('\ufeff').strip()
    if not text:
        raise NoLocations('Subscription is empty.')
    if text.startswith('#'):
        text = '\n'.join(line for line in text.splitlines() if not line.lstrip().startswith('#')).strip()
    if not text.startswith(('{', '[', '<')) and '://' not in text:
        try:
            text = _base64(''.join(text.split())).decode('utf-8-sig').strip()
        except (ValueError, UnicodeError) as exc:
            raise NoLocations('Expected an Xray JSON subscription or a list of proxy links.') from exc
    if text.lower().startswith(('<html', '<!doctype html')):
        raise NoLocations('The link returned a web page. Copy the full subscription URL for your Xray client.')
    if text.startswith(('{', '[')):
        try:
            yield from xray_profiles.entries(text)
        except (ValueError, RecursionError) as exc:
            raise ImportErrorSafe('The subscription contains invalid or incomplete JSON.') from exc
    else:
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith('#'):
                yield line


def parse_subscription(text, *, allow_plain=False):
    nodes, seen = [], set()
    count = 0
    reasons = Counter()
    for count, entry in enumerate(_subscription_entries(text), 1):
        if count > 500:
            raise ImportErrorSafe('Subscription contains too many entries.')
        if entry is None:
            reasons['missing or invalid VLESS outbound in JSON'] += 1
            continue
        try:
            node = (parse_link(entry, allow_plain=allow_plain) if isinstance(entry, str)
                    else _vless_node(entry, allow_plain=allow_plain))
        except UnsupportedProfile as exc:
            reasons[str(exc)] += 1
            continue
        except (ValueError, KeyError, TypeError, IndexError, OverflowError):
            reasons['malformed or unsupported link'] += 1
            continue
        if node.id not in seen:
            nodes.append(node)
            seen.add(node.id)
            if len(nodes) > MAX_NODES:
                raise ImportErrorSafe(f'Subscription has more than {MAX_NODES} supported servers.')
    if not nodes:
        if reasons[PLACEHOLDER]:
            raise ProviderPlaceholder('The provider returned a placeholder instead of server addresses.')
        detail = ', '.join(f'{total} × {reason}' for reason, total in reasons.most_common(3))
        raise NoLocations('No supported locations found. ' + (detail or 'The subscription has no entries.'))
    return nodes, count - len(nodes)


PRIVATE_RANGES = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
                  '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '224.0.0.0/3',
                  '::/96', 'fc00::/7', 'fe80::/10', 'ff00::/8']


def validate_routes(routes):
    if not isinstance(routes, list) or len(routes) > 100:
        raise ImportErrorSafe('Use up to 100 routing rules.')
    result = []
    for rule in routes:
        if not isinstance(rule, dict) or rule.get('action') not in ('proxy', 'direct', 'block'):
            raise ImportErrorSafe('Choose Proxy, Direct or Block.')
        target = rule.get('target')
        if not isinstance(target, str) or '%' in target or not 1 <= len(target) <= 253:
            raise ImportErrorSafe('Enter a domain, IP or CIDR.')
        target = target.strip().lower().rstrip('.')
        try:
            network = ipaddress.ip_network(target)
            target = str(network) if '/' in target else str(network.network_address)
        except ValueError:
            if not re.fullmatch(r'(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}', target):
                raise ImportErrorSafe('Enter a domain, IP or CIDR without a URL scheme or port.')
        if any(item['target'] == target for item in result):
            raise ImportErrorSafe('Each destination can appear only once.')
        result.append({'target': target, 'action': rule['action']})
    return result


def build_config(nodes, bind, base_port, password, routes=(), share_key=None, share_bind='127.0.0.1'):
    inbounds, outbounds, rules = [], [], []

    def add_rule(index, outbound, **match):
        rule = {'type': 'field', **match, 'outboundTag': outbound}
        rules.append({**rule, 'inboundTag': [f'location-{index}']})
        if share_key:
            rules.append({**rule, 'inboundTag': ['shared'], 'user': [f'exit-{index}@gateway.local']})

    for i, node in enumerate(nodes):
        tag = f'location-{i}'
        for route in (routes if node.routes is None else node.routes):
            target, action = route['target'], route['action']
            try:
                ipaddress.ip_network(target)
                match = {'ip': [target]}
            except ValueError:
                match = {'domain': ['domain:' + target]}
            add_rule(i, tag if action == 'proxy' else action, **match)
        inbounds.append({'tag': tag, 'listen': bind, 'port': base_port + i, 'protocol': 'socks',
                         'settings': {'auth': 'password', 'users': [{'user': 'proxy', 'pass': password}], 'udp': False}})
        outbounds.append({'tag': tag, **node.outbound})
        add_rule(i, tag)
    if share_key:
        inbounds.append(sharing.inbound(nodes, share_key, share_bind))
        rules.append({'type': 'field', 'inboundTag': ['shared'], 'outboundTag': 'block'})
    if routes or share_key or any(node.routes for node in nodes):
        outbounds.extend([{'tag': 'block', 'protocol': 'blackhole'},
                          {'tag': 'direct', 'protocol': 'freedom', 'settings': {'firewall': [
                              {'action': 'block', 'ip': PRIVATE_RANGES, 'delay': 0}]}}])
    return {'log': {'loglevel': 'warning', 'error': 'none'}, 'inbounds': inbounds, 'outbounds': outbounds,
            'routing': {'domainStrategy': 'AsIs', 'rules': rules}}


class Activity:
    accepted = re.compile(rb' from \S+ accepted tcp:(\[[0-9a-fA-F:]+\]|[a-zA-Z0-9.-]{1,253}):(\d{1,5}) '
                          rb'\[(?:location-(\d+)|(shared)) (?:->|>>) (direct|block|location-\d+)\]')

    def __init__(self, base_port):
        self.base_port = base_port
        self.enabled = False
        self.events = deque(maxlen=200)
        self.lock = threading.Lock()

    def manage(self, command):
        with self.lock:
            if command in ('start', 'stop'):
                self.enabled = command == 'start'
            elif command != 'clear':
                raise ImportErrorSafe('Invalid capture command.')
            self.events.clear()

    def consume(self, stream):
        with stream:
            for line in stream:
                if not self.enabled:
                    continue
                match = self.accepted.search(line)
                if match:
                    host, port, index, shared, tag = match.groups()
                    with self.lock:
                        if self.enabled:
                            self.events.appendleft(dict(time=int(time.time()), host=host.decode().strip('[]'),
                                                        port=int(port), listener='HTTPS' if shared else self.base_port + int(index),
                                                        action='proxy' if tag.startswith(b'location-') else tag.decode(),
                                                        exit_port=self.base_port + int(tag[9:]) if tag.startswith(b'location-') else None))

    def snapshot(self):
        with self.lock:
            return dict(enabled=self.enabled, events=list(self.events))


class Gateway:
    def __init__(self, bind, base_port, xray, share_bind='127.0.0.1'):
        self.share_bind = share_bind
        self.bind, self.base_port, self.xray = bind, base_port, xray
        self.password = os.urandom(24).hex()
        self.share_key = None
        self.activity = Activity(base_port)
        self.routes = []
        self.nodes = []
        self.skipped = 0
        self.process = None
        self.config_path = None
        self.lock = threading.Lock()

    def replace(self, text, routes=None, share_key=None, *, allow_plain=False, additional=()):
        routes = self.routes if routes is None else routes
        nodes, skipped = parse_subscription(text, allow_plain=allow_plain)
        for source in additional:
            extra, ignored = parse_subscription(source.text, allow_plain=source.options.allow_plain)
            if len(nodes) + len(extra) > MAX_NODES:
                raise ImportErrorSafe(f'Use at most {MAX_NODES} locations across all subscriptions.')
            for node in extra:
                # The same upstream can belong to two different sharing policies.
                node.id = source.id + '-' + node.id
                node.subscription = source.id
                node.routes = source.routes
            nodes.extend(extra)
            skipped += ignored
        config = build_config(nodes, self.bind, self.base_port, self.password, routes, share_key, self.share_bind)
        with self.lock:
            # Stop the previous listener before binding the same ports. Restore it on failure.
            old_nodes, old_skipped = self.nodes, self.skipped
            self._stop()
            try:
                self._start(config)
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                if old_nodes:
                    try:
                        self._start(build_config(old_nodes, self.bind, self.base_port, self.password, self.routes, self.share_key, self.share_bind))
                    except (OSError, subprocess.SubprocessError, RuntimeError):
                        pass
                raise ImportErrorSafe('Xray could not start. Check the binary and available ports.') from exc
            self.share_key = share_key
            self.nodes, self.skipped, self.routes = nodes, skipped, routes
            return self.status()

    def _start(self, config):
        fd, path = tempfile.mkstemp(prefix='xraysubproxy-', suffix='.json')
        self.config_path = path
        try:
            with os.fdopen(fd, 'w') as file:
                json.dump(config, file)
            check = subprocess.run([self.xray, 'run', '-test', '-config', path], capture_output=True, timeout=10)
            if check.returncode:
                raise RuntimeError('invalid config')
            self.process = subprocess.Popen([self.xray, 'run', '-config', path], stdout=subprocess.PIPE,
                                            stderr=subprocess.DEVNULL)
            threading.Thread(target=self.activity.consume, args=(self.process.stdout,), daemon=True).start()
            time.sleep(0.25)
            if self.process.poll() is not None:
                raise RuntimeError('xray exited')
        except BaseException:
            self._stop()
            raise

    def _stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()
            self.process = None
        if self.config_path:
            os.unlink(self.config_path)
            self.config_path = None

    def stop(self):
        with self.lock:
            self._stop()

    def status(self):
        return {'running': self.process is not None and self.process.poll() is None,
                'bind': self.bind, 'base_port': self.base_port, 'username': 'proxy',
                'skipped': self.skipped, 'nodes': [n.summary(self.base_port + i) for i, n in enumerate(self.nodes)]}
