"""Exercise the VPN client feed without a provider, DNS or external network."""
import base64
import http.client
import json
import tempfile
import threading
import unittest
from contextlib import closing
from unittest.mock import patch
from urllib.parse import urlsplit

import gateway
import service
import sharing
from http.server import ThreadingHTTPServer


class SharingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.service = service.Service('127.0.0.1', 11080, 'unused', tmp.name, domain='vpn.test')
        self.service.text = ('vless://upstream-secret@provider.test:443?security=tls#Paris\n'
                             'trojan://other-secret@another.test:443?security=tls#Tokyo')
        self.service.gateway.nodes, _ = gateway.parse_subscription(self.service.text)
        self.service.share_key = 'fixture'
        self.path = urlsplit(self.service.share('copy')['url']).path
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), sharing.Feed)
        self.server.gateway = self.service
        self.addCleanup(self.server.server_close)
        threading.Thread(target=self.server.serve_forever, kwargs={'poll_interval': .02}, daemon=True).start()
        self.addCleanup(self.server.shutdown)

    def fetch(self, path, method='GET'):
        with closing(http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=2)) as conn:
            conn.request(method, path)
            r = conn.getresponse()
            data = r.read()
            for secret in (b'upstream-secret', b'other-secret', b'provider.test', b'another.test'):
                self.assertNotIn(secret, data)
            return r.status, r.headers, data

    def test_client_formats_share_the_same_credentials_and_transport(self):
        code, headers, data = self.fetch(self.path)
        self.assertEqual(code, 200)
        self.assertIn('no-store', headers['Cache-Control'])
        code, head, body = self.fetch(self.path, 'HEAD')
        self.assertEqual((code, int(head['Content-Length']), body), (200, len(data), b''))
        plain = base64.b64decode(data, validate=True)
        self.assertEqual(self.fetch(self.path + '?format=plain')[2], plain)
        self.assertEqual(self.fetch(self.path + '?client=mobile')[2], data)
        self.assertEqual(self.fetch(self.path + '?format=unknown')[0], 400)
        profiles = gateway.parse_subscription(plain.decode())[0]
        self.assertEqual(len(profiles), 2)
        mihomo = json.loads(self.fetch(self.path + '?format=mihomo')[2])
        sing = json.loads(self.fetch(self.path + '?format=sing-box')[2])
        self.assertFalse(mihomo['allow-lan'])
        self.assertEqual(sing['inbounds'][0]['listen'], '127.0.0.1')
        for i, profile in enumerate(profiles):
            node = self.service.gateway.nodes[i]
            uri = self.service.share('profile', node.id)['url']
            self.assertEqual(uri, plain.decode().splitlines()[i])
            server = urlsplit(uri)
            self.assertEqual((server.hostname, server.port), ('vpn.test', 443))
            self.assertNotIn('secret', uri)
            stream = profile.outbound['streamSettings']
            self.assertEqual(stream['wsSettings']['path'], '/connect')
            self.assertEqual(stream['tlsSettings']['alpn'], ['http/1.1'])
            proxy, outbound = mihomo['proxies'][i], sing['outbounds'][i+1]
            for entry in (proxy, outbound):
                self.assertEqual((entry['server'], entry['uuid']), ('vpn.test', server.username))
            self.assertEqual(proxy['ws-opts']['path'], '/connect')
            self.assertEqual(outbound['transport']['path'], '/connect')
            self.assertTrue(proxy['tls'] and outbound['tls']['enabled'])
            self.assertNotIn(server.username, json.dumps(self.service.status()))

    def test_probe_cannot_download_profiles_and_old_links_expire(self):
        probe = sharing._probe_path(self.service.share_key)
        self.assertEqual(self.fetch(probe, 'HEAD')[0], 204)
        self.assertEqual(self.fetch(probe)[0], 404)
        self.service.share_key = 'replaced'
        for suffix in ('', '?format=plain', '?format=mihomo', '?format=sing-box'):
            self.assertEqual(self.fetch(self.path + suffix)[0], 404)
        self.assertEqual(self.fetch(probe, 'HEAD')[0], 404)
        self.service.share_key = None
        for command in ('profile', 'check', 'copy'):
            with self.assertRaises(gateway.ImportErrorSafe):
                self.service.share(command, self.service.gateway.nodes[0].id)

    def test_wrong_proxy_ports(self):
        with patch('sharing.http.client.HTTPSConnection') as tls:
            conn = tls.return_value
            conn.getresponse.return_value.status = 407
            self.assertIn('407', self.service.share('check')['feed'])
            self.assertNotIn(self.path, str(conn.request.call_args_list))
            conn.getresponse.return_value.status = 404
            self.assertIn('404', self.service.share('check')['websocket'])
            self.assertEqual(conn.request.call_args.args, ('GET', '/connect'))
            self.assertEqual(conn.request.call_args.kwargs['headers']['Upgrade'], 'websocket')

    def test_upgrade_requires_a_valid_websocket_accept(self):
        with patch('sharing.http.client.HTTPSConnection') as tls, patch(
                'sharing.secrets.token_bytes', return_value=b'the sample nonce'):
            response = tls.return_value.getresponse.return_value
            response.status = 101
            headers = {'Upgrade': 'websocket', 'Connection': 'Upgrade', 'Sec-WebSocket-Accept': 'incorrect'}
            response.getheader.side_effect = headers.get
            self.assertIn('Invalid', self.service.share('check')['websocket'])
            headers['Sec-WebSocket-Accept'] = 's3pPLMBiTxaQ9kYGzzhZRbK+xOo='
            self.assertIn('101', self.service.share('check')['websocket'])
