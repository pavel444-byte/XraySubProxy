"""Offline gateway regression tests. Optional live Xray test: XRAY_BIN=/path/to/xray."""
import base64
import concurrent.futures
import http.client
import json
import os
import socket
import threading
import tempfile
import unittest
import uuid
from unittest.mock import patch

import app
import gateway
import service

VLESS = f'vless://{uuid.uuid4()}@example.com:443?security=tls&type=ws&host=example.com&path=%2Fws#France'
TROJAN = 'trojan://provider-secret@example.org:443?security=tls&type=grpc&serviceName=service#London'
VMESS = 'vmess://' + base64.b64encode(json.dumps({'add': 'example.net', 'port': '443', 'id': str(uuid.uuid4()), 'aid': 0, 'ps': 'US', 'tls': 'tls'}).encode()).decode()
SS = 'ss://' + base64.urlsafe_b64encode(b'aes-256-gcm:secret@example.com:8443').decode().rstrip('=') + '#Tokyo'


class ParserTests(unittest.TestCase):
    def test_plain_and_base64(self):
        text = '\n'.join((VLESS, VMESS, TROJAN, SS, 'unsupported://example', VLESS))
        for subscription in (text, base64.b64encode(text.encode()).decode()):
            nodes, skipped = gateway.parse_subscription(subscription)
            self.assertEqual([n.protocol for n in nodes], ['vless', 'vmess', 'trojan', 'ss'])
            self.assertEqual(skipped, 2)
            config = gateway.build_config(nodes, '192.168.1.10', 11080, 'login-secret')
            self.assertEqual([i['port'] for i in config['inbounds']], [11080, 11081, 11082, 11083])
            self.assertEqual([r['outboundTag'] for r in config['routing']['rules']], [f'location-{i}' for i in range(4)])
            self.assertEqual(config['outbounds'][3]['protocol'], 'shadowsocks')
            self.assertNotIn('provider-secret', json.dumps([n.label for n in nodes]))

    def test_reality_and_insecure_nodes(self):
        key = 'ySF_Qbsjcnk0NfddzTz8QyVrLT4nAZc9awh7IbKUagY'
        reality = VLESS.split('?')[0] + f'?security=reality&pbk={key}&sni=example.com&sid=abcd#Reality'
        self.assertEqual(gateway.parse_link(reality).outbound['streamSettings']['realitySettings']['publicKey'], key)
        for link in (VLESS.split('?')[0], VLESS.replace('#France', '&allowInsecure=1#France'), 'trojan://secret@host:443?type=quic'):
            with self.subTest(link=link), self.assertRaises(ValueError):
                gateway.parse_link(link)

    def test_public_host_only_and_no_redirect(self):
        for url in ('http://example.com/sub', 'https://127.0.0.1/sub', 'https://localhost/sub',
                    'https://example.com:444/sub', 'https://user:pass@example.com/sub'):
            with self.subTest(url=url), self.assertRaises(gateway.ImportErrorSafe):
                gateway.fetch_subscription(url)
        with patch('gateway.socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('10.0.0.1', 443))]):
            with self.assertRaises(gateway.ImportErrorSafe):
                gateway.fetch_subscription('https://provider.example/sub')
        with patch('gateway.socket.getaddrinfo', return_value=[(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('1.1.1.1', 443))]):
            with patch('gateway.PinnedHTTPS') as conn:
                conn.return_value.getresponse.return_value.status = 302
                with self.assertRaisesRegex(gateway.ImportErrorSafe, 'Redirects are not followed'):
                    gateway.fetch_subscription('https://provider.example/sub')
                self.assertEqual(conn.call_args.args[:2], ('provider.example', '1.1.1.1'))


    def test_public_address_fallback_without_redirects(self):
        addresses = [(socket.AF_INET6, socket.SOCK_STREAM, 0, '', ('2001:4860:4860::8888', 443, 0, 0)),
                     (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('8.8.8.8', 443))]
        with patch('gateway.socket.getaddrinfo', return_value=addresses):
            with patch('gateway.PinnedHTTPS') as conn:
                first, second = conn.side_effect = [unittest.mock.MagicMock(), unittest.mock.MagicMock()]
                first.request.side_effect = OSError('IPv6 unreachable')
                second.getresponse.return_value.status = 200
                second.getresponse.return_value.getheader.return_value = '4'
                second.getresponse.return_value.read.return_value = b'test'
                self.assertEqual(gateway.fetch_subscription('https://provider.example/sub'), 'test')
                self.assertEqual([call.args[1] for call in conn.call_args_list],
                                 ['2001:4860:4860::8888', '8.8.8.8'])
                self.assertEqual(second.request.call_args.kwargs['headers']['Accept-Encoding'], 'identity')
                first.close.assert_called_once()
                second.close.assert_called_once()



class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.server = app.ThreadingHTTPServer(('127.0.0.1', 0), app.Panel)
        self.server.gateway = service.Service('127.0.0.1', 11080, '/not/used', self.temp.name)
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def get(self, path, method='GET', headers=None, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers=headers or {})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_local_panel_and_privacy(self):
        code, body = self.get('/')
        self.assertEqual(code, 200)
        self.assertIn(b'One subscription.', body)
        self.assertNotIn(self.server.gateway.gateway.password.encode(), self.get('/api/status')[1])
        self.assertEqual(json.loads(self.get('/api/credentials')[1])['password'], self.server.gateway.gateway.password)
        self.assertEqual(self.get('/api/status', headers={'Host': 'evil.example'})[0], 403)
        self.assertEqual(self.get('/api/credentials', headers={'Origin': 'https://evil.example'})[0], 403)
        self.assertEqual(self.get('/api/import', method='POST', body='{}', headers={'Content-Type': 'application/json'})[0], 403)
        self.assertEqual(self.get('http://example.org/', method='CONNECT')[0], 405)


class PersistenceTests(unittest.TestCase):
    def test_restore_without_network_and_stable_password(self):
        with tempfile.TemporaryDirectory() as directory:
            first = service.Service('127.0.0.1', 11080, 'xray', directory)
            with patch.object(first.gateway, 'replace'):
                with patch('service.fetch_subscription', return_value=VLESS):
                    first.import_url('https://provider.example/sub?token=sensitive')
            password = first.gateway.password
            second = service.Service('127.0.0.1', 11080, 'xray', directory)
            self.assertEqual(second.gateway.password, password)
            self.assertEqual(second.text, VLESS)
            self.assertNotIn('sensitive', json.dumps(second.status()))
            with patch.object(second.gateway, 'replace') as restore:
                second.restore()
                restore.assert_called_once_with(VLESS)
            self.assertEqual(os.stat(second.store.path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(directory).st_mode & 0o777, 0o700)

    def test_refresh_failure_preserves_state_and_does_not_leak_url(self):
        with tempfile.TemporaryDirectory() as directory:
            instance = service.Service('127.0.0.1', 11080, 'xray', directory)
            with patch.object(instance.gateway, 'replace'):
                with patch('service.fetch_subscription', return_value=VLESS):
                    instance.import_url('https://provider.example/sub?token=sensitive')
            with patch('service.fetch_subscription', side_effect=gateway.ImportErrorSafe('Fetch failed')):
                with self.assertRaises(gateway.ImportErrorSafe):
                    instance.refresh()
            self.assertEqual(instance.text, VLESS)
            self.assertEqual(instance.last_error, 'Fetch failed')
            self.assertNotIn('sensitive', json.dumps(instance.status()))

    def test_refuse_insecure_state_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            os.chmod(directory, 0o755)
            with self.assertRaises(ValueError):
                service.StateStore(directory)


@unittest.skipUnless(os.getenv('XRAY_BIN'), 'Set XRAY_BIN to test real Xray-core SOCKS listeners')
class XrayTests(unittest.TestCase):
    def test_shared_location_concurrent_auth(self):
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1', 0))
            port = reserved.getsockname()[1]
        if port >= 65534:
            self.skipTest('No adjacent ports available')
        instance = gateway.Gateway('127.0.0.1', port, os.environ['XRAY_BIN'])
        try:
            instance.replace(VLESS + '\n' + TROJAN)
            def auth(i):
                with socket.create_connection(('127.0.0.1', port + i % 2), timeout=4) as sock:
                    sock.sendall(b'\x05\x01\x02')
                    method = sock.recv(2)
                    user, password = b'proxy', instance.password.encode()
                    sock.sendall(b'\x01' + bytes([len(user)]) + user + bytes([len(password)]) + password)
                    return method, sock.recv(2)
            with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                results = list(pool.map(auth, range(32)))
            self.assertTrue(all(a == b'\x05\x02' and b == b'\x01\x00' for a, b in results))
        finally:
            instance.stop()
        self.assertFalse(os.path.exists(instance.config_path or '/nonexistent'))


if __name__ == '__main__':
    unittest.main()
