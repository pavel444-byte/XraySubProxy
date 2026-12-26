"""Read VLESS endpoints from Xray/Happ subscriptions, never executable configs."""
import json
from dataclasses import dataclass


@dataclass
class Vless:
    host: str
    port: int
    user: str
    label: str
    options: dict


def _text(obj, key, default=''):
    value = obj.get(key)
    if value is None:
        return default
    if not isinstance(value, str) or any(c in value for c in '\r\n\0'):
        raise ValueError('Invalid VLESS field')
    return value


def uri_options(query):
    """Normalize VLESS link dialects without guessing security from the port."""
    opts = query.copy()
    for key, aliases in {
        'type': ('network',), 'sni': ('servername', 'server_name'), 'fp': ('fingerprint',),
        'pbk': ('publickey', 'public_key'), 'sid': ('shortid', 'short_id'),
        'spx': ('spiderx', 'spider_x'), 'pqv': ('mldsa65verify',),
        'servicename': ('service_name',),
    }.items():
        if not opts.get(key):
            for alias in aliases:
                if opts.get(alias):
                    opts[key] = opts[alias]
                    break
    security = (opts.get('security') or opts.get('tls') or '').strip().lower()
    if security in ('1', 'true', 'on'):
        security = 'tls'
    elif security in ('0', 'false', 'off'):
        security = 'none'
    elif not security:
        if opts.get('pbk') or opts.get('reality', '').lower() in ('true', '1'):
            security = 'reality'
        elif opts.get('sni') or opts.get('alpn'):
            security = 'tls'
    if security == 'reality' and not opts.get('pbk'):
        opts['pbk'] = opts.get('password', '')
    opts['security'] = security or 'none'
    return opts


def _options(stream):
    # Map only fields supported by the URI importer. Keep provider routing,
    # listeners, local file paths, certificate files and socket options out.
    network = _text(stream, 'network', 'tcp').lower()
    security = _text(stream, 'security').strip().lower()
    if not security:
        if stream.get('realitySettings'):
            security = 'reality'
        elif isinstance(stream.get('tlsSettings'), dict):
            security = 'tls'
        else:
            security = 'none'
    opts = {'type': network, 'security': security}
    if security == 'tls':
        tls = stream.get('tlsSettings') or {}
        alpn = tls.get('alpn') or []
        if isinstance(alpn, list):
            alpn = ','.join(alpn)
        if not isinstance(alpn, str):
            raise ValueError('Invalid ALPN')
        opts.update(sni=_text(tls, 'serverName') or _text(tls, 'sni'), fp=_text(tls, 'fingerprint'), alpn=alpn,
                    allowinsecure=str(tls.get('allowInsecure', False)).lower())
    elif security == 'reality':
        reality = stream.get('realitySettings') or {}
        opts.update(sni=_text(reality, 'serverName') or _text(reality, 'sni'),
                    fp=_text(reality, 'fingerprint') or 'chrome',
                    pbk=_text(reality, 'publicKey') or _text(reality, 'password'),
                    sid=_text(reality, 'shortId'), spx=_text(reality, 'spiderX'),
                    pqv=_text(reality, 'mldsa65Verify'))
    if network in ('websocket', 'ws'):
        ws = stream.get('wsSettings') or {}
        headers = ws.get('headers') or {}
        opts.update(type='ws', path=_text(ws, 'path'),
                    host=_text(ws, 'host') or _text(headers, 'Host') or _text(headers, 'host'))
    elif network == 'grpc':
        grpc = stream.get('grpcSettings') or {}
        opts.update(servicename=_text(grpc, 'serviceName'), authority=_text(grpc, 'authority'),
                    mode='multi' if grpc.get('multiMode') is True else 'gun')
    elif network in ('xhttp', 'splithttp'):
        http = stream.get('xhttpSettings') or stream.get('splithttpSettings') or {}
        opts.update(type='xhttp', path=_text(http, 'path'), host=_text(http, 'host'), mode=_text(http, 'mode'))
    elif network == 'httpupgrade':
        http = stream.get('httpupgradeSettings') or stream.get('httpUpgradeSettings') or {}
        opts.update(path=_text(http, 'path'), host=_text(http, 'host'))
    return opts


def _list(value):
    return value if isinstance(value, list) else [value]


def _outbound(out, title):
    settings = out.get('settings') or {}
    for server in _list(settings.get('vnext', settings)):
        if not isinstance(server, dict):
            yield None
            continue
        for user in _list(server.get('users', server)):
            try:
                host = _text(server, 'address')
                port = server.get('port')
                if isinstance(port, str) and port.isdecimal():
                    port = int(port)
                if type(port) is not int:
                    raise ValueError('Invalid VLESS port')
                opts = _options(out.get('streamSettings') or {})
                opts.update(encryption=_text(user, 'encryption') or 'none', flow=_text(user, 'flow'))
                label = title or _text(out, 'remarks') or _text(out, 'tag') or host
                yield Vless(host, port, _text(user, 'id'), label, opts)
            except (AttributeError, TypeError, ValueError):
                yield None


def _entries(item):
    if isinstance(item, str):
        yield item
        return
    if not isinstance(item, dict):
        yield None
        return
    title = next((item[k] for k in ('remarks', 'remark', 'name', 'title')
                  if isinstance(item.get(k), str) and item[k]), '')
    # A profile usually also includes direct, DNS and block helpers.
    found = False
    for out in _list(item.get('outbounds', item)):
        if not isinstance(out, dict) or str(out.get('protocol')).lower() != 'vless':
            continue
        found = True
        if not isinstance(out.get('settings'), dict):
            yield None
            continue
        yield from _outbound(out, title)
    if not found:
        yield None


def entries(text):
    """Accept a config, an array of configs, or successive JSON documents."""
    decoder = json.JSONDecoder()
    offset = 0
    while offset < len(text):
        obj, offset = decoder.raw_decode(text, offset)
        if isinstance(obj, dict) and 'outbounds' not in obj and 'protocol' not in obj:
            for field in ('configs', 'profiles', 'data'):
                if isinstance(obj.get(field), (dict, list)):
                    obj = obj[field]
                    break
        for item in _list(obj):
            yield from _entries(item)
        while offset < len(text) and text[offset].isspace():
            offset += 1
