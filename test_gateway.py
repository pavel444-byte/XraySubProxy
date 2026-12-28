"""Offline gateway regression tests. Optional live Xray test: XRAY_BIN=/path/to/xray."""
import base64
import concurrent.futures
from contextlib import closing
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
    def test_independent_wildcard_listeners(self):
        nodes, _ = gateway.parse_subscription(VLESS)
        for socks, share in [('0.0.0.0', '127.0.0.1'), ('192.168.1.10', '0.0.0.0')]:
            config = gateway.build_config(nodes, socks, 11080, 'password',
                                          share_key='test', share_bind=share)
            self.assertEqual([item['listen'] for item in config['inbounds']], [socks, share])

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

    def test_invalid_subscription_destinations(self):
        for url in ('http://example.com/sub', 'https://127.0.0.1/sub', 'https://localhost/sub',
                    'https://example.com:0/sub', 'https://user:pass@example.com/sub',
                    'https://169.254.169.254/sub', 'https://[::ffff:127.0.0.1]/sub'):
            with self.subTest(url=url), self.assertRaises(gateway.ImportErrorSafe):
                gateway.fetch_subscription(url)

    def test_mixed_dns_prefers_public_addresses(self):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, 0, '', (ip, 443))
                   for ip in ('127.0.0.1', '10.0.0.1', '8.8.8.8', '169.254.169.254')]
        with patch('gateway.socket.getaddrinfo', return_value=answers):
            self.assertEqual(gateway._subscription_addresses('provider.example', 443, True), ['8.8.8.8'])
            answers.insert(0, (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('240.0.0.19', 443)))
            self.assertEqual(gateway._subscription_addresses('provider.example', 443, True),
                             ['8.8.8.8', '240.0.0.19'])

    def test_synthetic_dns_keeps_hostname_and_private_path_on_redirect(self):
        answers = [[(socket.AF_INET, socket.SOCK_STREAM, 0, '', ('240.0.0.19', 443))],
                   [(socket.AF_INET6, socket.SOCK_STREAM, 0, '', ('::ffff:240.0.0.20', 443, 0, 0))]]
        with patch('gateway.socket.getaddrinfo', side_effect=answers), patch('gateway.PinnedHTTPS') as conn:
            first, second = unittest.mock.MagicMock(), unittest.mock.MagicMock()
            conn.return_value.getresponse.side_effect = [first, second]
            first.status = 302
            first.getheader.return_value = 'https://cdn.test/list/abc%2Fdef?key=123'
            second.status, second.getheader.return_value = 200, '0'
            second.read.return_value = base64.b64encode(VLESS.encode())
            text = gateway.fetch_subscription('https://feed.test/sub/abc%2Fdef?token=x+y%3D')
            self.assertEqual(gateway.parse_subscription(text)[0][0].label, 'France')
            self.assertEqual([c.args[:2] for c in conn.call_args_list],
                             [('feed.test', '240.0.0.19'), ('cdn.test', '240.0.0.20')])
            self.assertEqual([c.args[1] for c in conn.return_value.request.call_args_list],
                             ['/sub/abc%2Fdef?token=x+y%3D', '/list/abc%2Fdef?key=123'])

    def test_synthetic_dns_rejects_numeric_urls_and_unusable_answers(self):
        for host, ip in [('240.0.0.19', '240.0.0.19'), ('0xf0000013', '240.0.0.19'),
                         ('feed.test', '255.255.255.255'), ('feed.test', '0.0.0.0'),
                         ('feed.test', '127.0.0.1'), ('feed.test', '169.254.169.254'),
                         ('feed.test', '224.0.0.1')]:
            answer = (socket.AF_INET, socket.SOCK_STREAM, 0, '', (ip, 443))
            with (self.subTest(host=host, ip=ip), patch('gateway.socket.getaddrinfo', return_value=[answer]),
                  patch('gateway.PinnedHTTPS') as conn):
                with self.assertRaises(gateway.ImportErrorSafe):
                    gateway.fetch_subscription(f'https://{host}/sub')
                conn.assert_not_called()

    def test_full_private_feed_and_refresh(self):
        answers = [[(socket.AF_INET, socket.SOCK_STREAM, 0, '', (ip, 8443))]
                   for ip in ('198.18.1.2', '240.0.0.19')]
        url = 'https://feed.test:8443/sub/abc%2Fdef?token=a+b%3D&v=1#label'
        with tempfile.TemporaryDirectory() as directory, patch(
                'gateway.socket.getaddrinfo', side_effect=answers), patch('gateway.PinnedHTTPS') as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = '0'
            response.read.return_value = ('#profile-title: example\n' + VLESS + '\n' +
                VLESS.replace('type=ws', 'type=raw').replace('France', 'Japan')).encode()
            for method in ('import', 'refresh'):
                instance = service.Service('127.0.0.1', 11080, 'xray', directory)
                with patch.object(instance.gateway, 'replace'):
                    if method == 'import':
                        instance.import_url(url)
                    else:
                        instance.refresh()
                self.assertEqual(len(gateway.parse_subscription(instance.text)[0]), 2)
                self.assertEqual(instance.url, url)
                self.assertNotIn('abc%2Fdef', json.dumps(instance.status()))
            self.assertEqual([c.args for c in conn.call_args_list],
                             [('feed.test', '198.18.1.2', 8, 8443), ('feed.test', '240.0.0.19', 8, 8443)])
            for call in conn.return_value.request.call_args_list:
                self.assertEqual(call.args, ('GET', '/sub/abc%2Fdef?token=a+b%3D&v=1'))

    def test_redirects_revalidate_destinations(self):
        answer = (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('10.0.0.2', 443))
        for target in ('http://feed.test/sub', 'https://internal.test/sub', '/loop'):
            with patch('gateway.socket.getaddrinfo', return_value=[answer]), patch('gateway.PinnedHTTPS') as conn:
                response = conn.return_value.getresponse.return_value
                response.status = 302
                response.getheader.return_value = target
                with self.assertRaises(gateway.ImportErrorSafe):
                    gateway.fetch_subscription('https://feed.test/sub')
                self.assertEqual(conn.call_count, 5 if target == '/loop' else 1)

    def test_relative_redirect_and_xhttp_path(self):
        answer = (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('10.0.0.2', 443))
        with patch('gateway.socket.getaddrinfo', return_value=[answer]), patch('gateway.PinnedHTTPS') as conn:
            first, second = unittest.mock.MagicMock(), unittest.mock.MagicMock()
            conn.return_value.getresponse.side_effect = [first, second]
            first.status, first.getheader.return_value = 307, '/full?token=abc'
            second.status, second.getheader.return_value = 200, '0'
            second.read.return_value = base64.b64encode(VLESS.replace('type=ws', 'type=xhttp').encode())
            nodes, _ = gateway.parse_subscription(gateway.fetch_subscription('https://feed.test/sub'))
            self.assertEqual(conn.return_value.request.call_args.args[1], '/full?token=abc')
            self.assertEqual(nodes[0].outbound['streamSettings']['xhttpSettings']['path'], '/ws')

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
        self.server.auth = app.DashboardAuth(self.temp.name)
        code, token = self.server.auth.login(self.server.auth.path.read_text().strip())
        self.assertEqual(code, 200)
        self.cookie = 'xraysubproxy_admin=' + token
        self.worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.worker.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.temp.cleanup()

    def get(self, path, method='GET', headers=None, body=None):
        conn = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers={'Cookie': self.cookie, **(headers or {})})
            response = conn.getresponse()
            return response.status, response.read()
        finally:
            conn.close()

    def test_batch_import_and_scoped_settings(self):
        headers = {'Origin': f'http://127.0.0.1:{self.server.server_port}', 'Content-Type': 'application/json'}

        def post(path, data, expected=200):
            status, body = self.get('/api/' + path, 'POST', headers, json.dumps(data))
            self.assertEqual(status, expected)
            return json.loads(body)

        urls = ['https://one.example/private-token', 'https://two.example/private-token']
        rules = [{'action': 'block', 'target': 'example.org'}]
        post('import', {'urls': ['http://one.example']}, 400)
        with patch('service.fetch_subscription', return_value=VLESS), patch('gateway.Gateway._start'):
            for invalid in ([], urls[0], [None], urls * 2):
                post('import', {'urls': invalid}, 400)
            status = post('import', {'urls': urls})
            self.assertNotIn('private-token', json.dumps(status))
            first, second = status['subscriptions']
            self.assertEqual([node['subscription'] for node in status['nodes']], [first['id'], second['id']])
            self.assertEqual(len({n['id'] for n in status['nodes']}), 2)
            post('settings', {'subscription': second['id'], 'routes': rules})
            status = post('import', {'url': 'https://new.example'})
            self.assertEqual([s['routes'] for s in status['subscriptions']], [[], rules])
            post('import', {'urls': [urls[1]]}, 400)
            status = post('remove', {'subscription': second['id']})
            self.assertEqual(len(status['nodes']), 1)
            post('settings', {'subscription': second['id'], 'routes': rules}, 400)

    def test_management(self):
        def post(path, data):
            headers = {'Origin': f'http://127.0.0.1:{self.server.server_port}', 'Content-Type': 'application/json'}
            return self.get('/api/' + path, 'POST', headers, json.dumps(data))[0]

        for path in ('/orbit.svg', '/style.css'):
            self.assertEqual(self.get(path)[0], 200)
        for invalid in (4, 1441, True, '30', None):
            self.assertEqual(post('settings', {'minutes': invalid}), 400)
        for invalid in ('https://host.org', 'regexp:.*', 'bad', '10.1.2.3/8', 'fe80::1%test'):
            self.assertEqual(post('settings', {'routes': [{'action': 'direct', 'target': invalid}]}), 400)
        self.assertEqual(post('settings', {'routes': [{'action': 'block', 'target': 'Example.Org'}]}), 200)
        self.assertEqual(post('settings', {'minutes': 10}), 200)
        restored = service.Service('127.0.0.1', 11080, 'xray', self.temp.name)
        self.assertEqual(restored.interval, 10)
        self.assertEqual(restored.routes, [{'action': 'block', 'target': 'example.org'}])
        self.assertEqual(post('activity', {'command': 'start'}), 200)
        self.assertTrue(json.loads(self.get('/api/activity')[1])['enabled'])
        self.assertEqual(post('activity', {'command': 'stop'}), 200)
        self.assertFalse(json.loads(self.get('/api/activity')[1])['enabled'])

    def test_plain_vless_requires_explicit_boolean_per_import(self):
        data = {'url': 'https://provider.example/sub'}
        headers = {'Origin': f'http://127.0.0.1:{self.server.server_port}', 'Content-Type': 'application/json'}
        with patch('service.fetch_subscription', return_value=VLESS.replace('security=tls', 'security=none')), \
                patch.object(self.server.gateway.gateway, '_start'):
            for flag in (None, 'false', 1, False, True, False):
                with self.subTest(flag=flag):
                    payload = {**data, 'allow_plain': flag} if flag is not None else data
                    status, body = self.get('/api/import', 'POST', headers, json.dumps(payload))
                    self.assertEqual(status, 200 if flag is True else 400)
                    if status == 200:
                        self.assertEqual(json.loads(body)['nodes'][0]['security'], 'none')

    def test_local_panel_and_privacy(self):
        code, body = self.get('/')
        self.assertEqual(code, 200)
        self.assertIn(b'Gateway console', body)
        self.assertNotIn(self.server.gateway.gateway.password.encode(), self.get('/api/status')[1])
        self.assertEqual(json.loads(self.get('/api/credentials')[1])['password'], self.server.gateway.gateway.password)
        self.assertEqual(self.get('/api/status', headers={'Host': 'evil.example'})[0], 403)
        self.assertEqual(self.get('/api/credentials', headers={'Origin': 'https://evil.example'})[0], 403)
        self.assertEqual(self.get('/api/import', method='POST', body='{}', headers={'Content-Type': 'application/json'})[0], 403)
        self.assertEqual(self.get('http://example.org/', method='CONNECT')[0], 405)


class PersistenceTests(unittest.TestCase):
    def test_legacy_upgrade_and_scoped_routes_after_restart(self):
        with tempfile.TemporaryDirectory() as directory, patch('gateway.Gateway._start') as start:
            def load():
                return service.Service('127.0.0.1', 11080, 'unused', directory, domain='vpn.example.org')

            block = [{'target': 'example.org', 'action': 'block'}]
            direct = [{'target': 'example.org', 'action': 'direct'}]
            service.StateStore(directory).write(dict(text=VLESS, url='https://one.example', routes=block))
            instance = load()
            with patch('service.fetch_subscription', return_value=VLESS):
                result = instance.import_urls(['https://two.example'])
            second = result['subscriptions'][1]['id']
            instance.configure({'subscription': second, 'routes': direct})
            instance.share('enable')
            restored = load()
            restored.restore()
            config = start.call_args.args[0]
            self.assertEqual([n['port'] for n in restored.status()['nodes']], [11080, 11081])
            self.assertEqual(len({u['id'] for u in config['inbounds'][-1]['settings']['users']}), 2)
            decisions = [(r['inboundTag'], r.get('user'), r['outboundTag'])
                         for r in config['routing']['rules'] if 'domain' in r]
            self.assertEqual(decisions, [
                (['location-0'], None, 'block'), (['shared'], ['exit-0@gateway.local'], 'block'),
                (['location-1'], None, 'direct'), (['shared'], ['exit-1@gateway.local'], 'direct')])
            with patch('service.fetch_subscription', side_effect=[gateway.ImportErrorSafe('offline'), TROJAN]):
                result = restored.refresh()
            self.assertIn('Subscription 1: offline', result['refresh_error'])
            self.assertEqual([n['protocol'] for n in result['nodes']], ['vless', 'trojan'])
            self.assertEqual([s['routes'] for s in result['subscriptions']], [block, direct])

    def test_batch_failure_and_combined_limit_are_atomic(self):
        with tempfile.TemporaryDirectory() as directory, patch('gateway.Gateway._start') as start:
            instance = service.Service('127.0.0.1', 11080, 'unused', directory)
            with patch('service.fetch_subscription', return_value=VLESS):
                instance.import_url('https://one.example')
            before = instance.store.read()
            with patch('service.fetch_subscription', side_effect=[TROJAN, gateway.ImportErrorSafe('offline')]):
                with self.assertRaisesRegex(gateway.ImportErrorSafe, 'Link 2'):
                    instance.import_urls(['https://two.example', 'https://three.example'])
            with patch('service.fetch_subscription', return_value=VLESS + '\n' + TROJAN), patch('gateway.MAX_NODES', 2):
                with self.assertRaisesRegex(gateway.ImportErrorSafe, 'across all'):
                    instance.import_urls(['https://two.example'])
            self.assertEqual(instance.store.read(), before)
            self.assertEqual(len(instance.status()['nodes']), 1)
            start.assert_called_once()

    def test_scheduled_refresh(self):
        with tempfile.TemporaryDirectory() as directory:
            instance = service.Service('127.0.0.1', 11080, 'xray', directory)
            instance.url = 'https://provider.example'
            instance.next_refresh = 1
            stop = threading.Event()
            with patch.object(stop, 'wait', side_effect=[False, False, True]), patch.object(
                    instance.gateway, 'replace'), patch('service.fetch_subscription', return_value=VLESS) as fetch:
                instance.run_refresh_loop(stop)
                fetch.assert_called_once_with(instance.url, happ=False, device_key=None)
                self.assertEqual(instance.next_refresh, instance.updated_at + 1800)

    def test_bounded_activity(self):
        import io
        activity = gateway.Activity(11080)
        line = b' from tcp:192.168.0.1:456 accepted tcp:example.org:443 [location-0 -> block] email: proxy\n'
        activity.consume(io.BytesIO(line))
        self.assertFalse(activity.events)
        activity.manage('start')
        activity.consume(io.BytesIO(line * 201))
        self.assertEqual(len(activity.events), 200)
        self.assertNotIn('192.168', json.dumps(activity.snapshot()))
        activity.manage('stop')
        self.assertFalse(activity.events)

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
                restore.assert_called_once_with(VLESS, [], None, allow_plain=False)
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
    def test_shared_profiles_route_to_distinct_locations(self):
        import time
        from urllib.parse import urlsplit
        import sharing
        with tempfile.TemporaryDirectory() as directory, socket.socket() as reserved:
            reserved.bind(('127.0.0.1', 0))
            ws_port = reserved.getsockname()[1]
            reserved.close()
            with socket.socket() as socks:
                socks.bind(('127.0.0.1', 0))
                base_port = socks.getsockname()[1]
            with socket.socket() as client_sock:
                client_sock.bind(('127.0.0.1', 0))
                client_port = client_sock.getsockname()[1]
            instance = service.Service('127.0.0.1', base_port, os.environ['XRAY_BIN'], directory,
                                       domain='vpn.example.org')
            with patch.object(sharing, 'WS_PORT', ws_port), patch('service.fetch_subscription', side_effect=[VLESS, TROJAN]):
                try:
                    result = instance.import_urls(['https://provider.example/sub', 'https://two.example/sub'])
                    instance.configure({'subscription': result['subscriptions'][1]['id'],
                                        'routes': [{'target': 'policy.test', 'action': 'block'}]})
                    instance.share('enable')
                    url = instance.share('copy')['url']
                    feed = app.ThreadingHTTPServer(('127.0.0.1', 0), sharing.Feed)
                    feed.gateway = instance
                    thread = threading.Thread(target=feed.serve_forever, daemon=True)
                    thread.start()

                    def get(path):
                        with closing(http.client.HTTPConnection('127.0.0.1', feed.server_port, timeout=3)) as conn:
                            conn.request('GET', path)
                            response = conn.getresponse()
                            return response.status, response.read()

                    try:
                        status, body = get(urlsplit(url).path)
                        self.assertEqual(status, 200)
                        links = base64.b64decode(body).decode().splitlines()
                        self.assertEqual(len(links), 2)
                        parsed = [gateway.parse_link(link) for link in links]
                        self.assertTrue(all(node.outbound['settings']['address'] == 'vpn.example.org' for node in parsed))
                        self.assertNotIn('provider-secret', json.dumps(instance.status()))
                        self.assertNotIn(url, json.dumps(instance.status()))
                        self.assertEqual(get('/api/credentials')[0], 404)
                        self.assertEqual(get('/sub/invalid')[0], 404)

                        instance.stop()
                        instance.restore()
                        self.assertEqual(instance.share('copy')['url'], url)
                        instance.gateway.activity.manage('start')

                        def attempt(profile, expected, denied=False):
                            client = gateway.Gateway('127.0.0.1', client_port, os.environ['XRAY_BIN'])
                            config = gateway.build_config([profile], '127.0.0.1', client_port, client.password)
                            config['outbounds'][0]['settings'].update(address='127.0.0.1', port=ws_port)
                            config['outbounds'][0]['streamSettings'] = {'network': 'ws', 'wsSettings': {'path': '/connect'}}
                            try:
                                client._start(config)
                                with socket.create_connection(('127.0.0.1', client_port), timeout=3) as sock:
                                    sock.sendall(b'\x05\x01\x02')
                                    self.assertEqual(sock.recv(2), b'\x05\x02')
                                    sock.sendall(b'\x01\x05proxy\x30' + client.password.encode())
                                    self.assertEqual(sock.recv(2), b'\x01\x00')
                                    data = expected.encode()
                                    sock.sendall(b'\x05\x01\x00\x03' + bytes([len(data)]) + data + b'\x01\xbb')
                                    sock.recv(10)
                                    sock.sendall(b'fixture')
                                    for _ in range(100 if not denied else 20):
                                        if any(event['host'] == expected for event in instance.gateway.activity.snapshot()["events"]):
                                            return True
                                        time.sleep(.02)
                                    return False
                            finally:
                                client.stop()

                        for i, profile in enumerate(parsed):
                            expected = f'fixture-{i}.test'
                            config = gateway.build_config(instance.gateway.nodes, '127.0.0.1', base_port,
                                                          instance.gateway.password, share_key=instance.share_key)
                            self.assertIn({'type': 'field', 'inboundTag': ['shared'], 'user': [f'exit-{i}@gateway.local'],
                                           'outboundTag': f'location-{i}'}, config['routing']['rules'])
                            self.assertTrue(attempt(profile, expected))
                            event = instance.gateway.activity.snapshot()['events'][0]
                            self.assertEqual((event['listener'], event['exit_port']), ('HTTPS', base_port + i))
                        for profile, action in zip(parsed, ('proxy', 'block')):
                            instance.gateway.activity.manage('clear')
                            self.assertTrue(attempt(profile, 'policy.test'))
                            self.assertEqual(instance.gateway.activity.snapshot()['events'][0]['action'], action)
                        instance.share('rotate')
                        self.assertEqual(get(urlsplit(url).path)[0], 404)
                        self.assertFalse(attempt(parsed[0], 'old-profile.test', denied=True))
                        rotated = instance.share('copy')['url']
                        self.assertEqual(get(urlsplit(rotated).path)[0], 200)
                        instance.share('revoke')
                        self.assertEqual(get(urlsplit(rotated).path)[0], 404)
                    finally:
                        feed.shutdown()
                        feed.server_close()
                finally:
                    instance.stop()
    def test_decisions(self):
        import time
        with socket.socket() as reserved:
            reserved.bind(('127.0.0.1', 0))
            port = reserved.getsockname()[1]
        instance = gateway.Gateway('127.0.0.1', port, os.environ['XRAY_BIN'])
        self.addCleanup(instance.stop)
        routes = gateway.validate_routes([{'target': 'keep.example.org', 'action': 'proxy'},
                                          {'target': 'example.org', 'action': 'block'},
                                          {'target': '127.0.0.0/8', 'action': 'direct'}])
        instance.activity.manage('start')
        instance.replace(VLESS.replace('example.com:443', '127.0.0.1:1'), routes)
        for host, action in [('keep.example.org', 'proxy'), ('test.example.org', 'block'),
                             ('127.0.0.1', 'direct'), ('fallback.test', 'proxy')]:
            with socket.create_connection(('127.0.0.1', port), timeout=3) as sock:
                sock.sendall(b'\x05\x01\x02')
                self.assertEqual(sock.recv(2), b'\x05\x02')
                sock.sendall(b'\x01\x05proxy\x30' + instance.password.encode())
                self.assertEqual(sock.recv(2), b'\x01\x00')
                target = b'\x01' + socket.inet_aton(host) if host == '127.0.0.1' else (
                    b'\x03' + bytes([len(host)]) + host.encode())
                sock.sendall(b'\x05\x01\x00' + target + b'\x01\xbb')
                for _ in range(100):
                    events = instance.activity.snapshot()['events']
                    if events and events[0]['host'] == host:
                        break
                    time.sleep(.02)
                self.assertTrue(events, host)
                self.assertEqual((events[0]['host'], events[0]['action']), (host, action))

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
