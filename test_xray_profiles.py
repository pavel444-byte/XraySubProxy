"""Offline imports for VLESS profiles served as Xray JSON."""
import base64
import copy
import hashlib
import json
import os
import socket
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import gateway
import service


USER = '1c521257-0a3c-4158-a05d-c72737503915'
KEY = 'ySF_Qbsjcnk0NfddzTz8QyVrLT4nAZc9awh7IbKUagY'
LINK = f'vless://{USER}@edge.test:443?'
ENCRYPTION = 'mlkem768x25519plus.native.0rtt.' + KEY
PLACEHOLDER = 'vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443?security=none#Notice'
GRPC = {
    'remarks': '🇫🇷 Франция',
    'outbounds': [
        {'tag': 'proxy', 'protocol': 'vless',
         'settings': {'vnext': [{'address': 'grpc.test', 'port': '443',
                                 'users': [{'id': USER, 'encryption': 'none'}]}]},
         'streamSettings': {'network': 'grpc', 'security': 'tls',
                            'tlsSettings': {'serverName': 'sni.test', 'alpn': ['h2'],
                                            'fingerprint': 'chrome', 'allowInsecure': False},
                            'grpcSettings': {'serviceName': 'rpc', 'authority': 'front.test', 'multiMode': True}}},
        {'protocol': 'freedom'}, {'protocol': 'blackhole'}
    ]
}
WS = {
    'remarks': '🇳🇱 [Мост] Нидерланды',
    'outbounds': [
        {'protocol': 'vless', 'settings': {'id': USER, 'address': 'ws.test', 'port': 8443},
         'streamSettings': {'network': 'ws', 'security': 'tls',
                            'tlsSettings': {'serverName': 'ws.test', 'alpn': 'http/1.1'},
                            'wsSettings': {'headers': {'Host': 'cdn.test'}, 'path': '/private%2Fpath?ed=1024'}}}
    ]
}


class JsonProfileTests(unittest.TestCase):
    def test_reality_json_and_link_aliases(self):
        profile = copy.deepcopy(GRPC)
        out = profile['outbounds'][0]
        out['streamSettings'] = {'network': 'raw', 'realitySettings': {
            'password': KEY, 'serverName': 'sni.test', 'shortId': 'abcd', 'spiderX': '/test',
            'fingerprint': 'firefox'}}
        out['settings']['vnext'][0]['users'][0]['flow'] = 'xtls-rprx-vision'
        node = gateway.parse_subscription(json.dumps(profile))[0][0]
        stream = node.outbound['streamSettings']
        self.assertEqual(stream, {'network': 'tcp', 'security': 'reality', 'realitySettings': {
            'publicKey': KEY, 'serverName': 'sni.test', 'shortId': 'abcd', 'spiderX': '/test',
            'fingerprint': 'firefox'}})
        self.assertEqual(node.outbound['settings']['flow'], 'xtls-rprx-vision')
        for options in (f'security=REALITY&pbk={KEY}&sni=sni.test&sid=abcd&spx=%2Ftest&fp=firefox',
                        f'publicKey={KEY}%3D&serverName=sni.test&shortId=abcd&spiderX=%2Ftest&fingerprint=firefox',
                        f'tls=reality&password={KEY}&server_name=sni.test&short_id=abcd&spx=/test&fp=firefox'):
            self.assertEqual(gateway.parse_link(LINK + options).outbound['streamSettings'], stream)

    def test_tls_hints_without_explicit_security(self):
        profile = copy.deepcopy(WS)
        stream = profile['outbounds'][0]['streamSettings']
        del stream['security']
        self.assertEqual(gateway.parse_subscription(json.dumps(profile)), gateway.parse_subscription(json.dumps(WS)))
        for flag in ('tls=1', 'tls=true', 'tls=tls', 'security=TLS', ''):
            node = gateway.parse_link(LINK + flag + '&network=websocket&serverName=ws.test&path=%2Fup')
            self.assertEqual(node.outbound['streamSettings'], {
                'network': 'ws', 'security': 'tls', 'tlsSettings': {'serverName': 'ws.test'},
                'wsSettings': {'path': '/up'}})
        stream['security'] = 'none'
        with self.assertRaisesRegex(gateway.NoLocations, 'Allow unencrypted VLESS'):
            gateway.parse_subscription(json.dumps(profile))
        node = gateway.parse_subscription(json.dumps(profile), allow_plain=True)[0][0]
        self.assertEqual(node.outbound['streamSettings']['security'], 'none')

    def test_invalid_reality_and_unknown_modes_are_never_downgraded(self):
        bad = ['security=reality', 'security=reality&pbk=secret', f'pbk={KEY}&sid=a',
               f'pbk={KEY}&type=ws', f'pbk={KEY}&spx=bad', f'pbk={KEY}&pqv=invalid',
               'type=xhttp&mode=unknown', 'security=bad', 'encryption=invalid', 'tls=true&allowInsecure=1']
        links = [LINK + query for query in bad] + [PLACEHOLDER]
        with self.assertRaises(gateway.NoLocations) as error:
            gateway.parse_subscription('\n'.join(links), allow_plain=True)
        for secret in ('secret', KEY, USER, 'edge.test'):
            self.assertNotIn(secret, str(error.exception))
        nodes, skipped = gateway.parse_subscription('\n'.join(links + [LINK + 'tls=true']), allow_plain=True)
        self.assertEqual((len(nodes), skipped), (1, len(links)))

    def test_vless_encryption_and_http_upgrade(self):
        profile = copy.deepcopy(WS['outbounds'][0])
        profile['settings']['encryption'] = ENCRYPTION
        profile['streamSettings'] = {'network': 'httpupgrade',
                                     'httpupgradeSettings': {'path': '/a', 'host': 'front.test'}}
        node = gateway.parse_subscription(json.dumps(profile))[0][0]
        self.assertEqual(node.outbound['settings']['encryption'], ENCRYPTION)
        stream = gateway.parse_link(LINK + 'type=httpupgrade&path=/a&host=front.test&encryption=' + ENCRYPTION)
        self.assertEqual(node.outbound['streamSettings'], stream.outbound['streamSettings'])
        self.assertEqual(node.summary(11080)['security'], 'vless-encryption')
        self.assertNotIn(KEY, json.dumps(node.summary(11080)))

    def test_happ_array_plain_base64_and_successive_documents(self):
        raw = json.dumps([GRPC, WS], ensure_ascii=False)
        expected = gateway.parse_subscription(raw)
        self.assertEqual(expected[1], 0)
        grpc, ws = expected[0]
        self.assertEqual([grpc.label, ws.label], [GRPC['remarks'], WS['remarks']])
        self.assertEqual(grpc.outbound['settings'], {'id': USER, 'address': 'grpc.test',
                                                      'port': 443, 'encryption': 'none'})
        self.assertEqual(grpc.outbound['streamSettings'], GRPC['outbounds'][0]['streamSettings'] | {
            'tlsSettings': {'serverName': 'sni.test', 'fingerprint': 'chrome', 'alpn': ['h2']}})
        self.assertEqual(ws.outbound['streamSettings']['wsSettings'], WS['outbounds'][0]['streamSettings']['wsSettings'])
        for variant in (base64.b64encode(raw.encode()).decode(),
                        base64.urlsafe_b64encode(raw.encode()).decode().rstrip('='),
                        json.dumps([GRPC, WS], sort_keys=True, indent=2),
                        json.dumps({'configs': [GRPC, WS]}),
                        json.dumps(GRPC) + '\n' + json.dumps(WS)):
            self.assertEqual(gateway.parse_subscription(variant), expected)

    def test_multiple_endpoints_and_users(self):
        out = copy.deepcopy(GRPC['outbounds'][0])
        servers = out['settings']['vnext']
        servers[0]['users'].extend([{}, {'id': 'second'}])
        servers.append({'address': 'another.test', 'port': 443, 'users': [{'id': 'third'}]})
        uri = 'vless://short@other.test:443?security=tls#Other'
        nodes, skipped = gateway.parse_subscription(json.dumps([out, uri, WS, WS]))
        self.assertEqual(skipped, 2)
        self.assertEqual([n.outbound['settings']['id'] for n in nodes], [USER, 'second', 'third', 'short', USER])
        self.assertEqual(nodes[3].id, hashlib.sha256(uri.encode()).hexdigest()[:12])

    def test_untrusted_configuration_is_not_merged(self):
        profile = copy.deepcopy(WS)
        profile.update(inbounds=[{'listen': '0.0.0.0'}], log={'access': '/secret'}, routing={'rules': ['secret']})
        out = profile['outbounds'][0]
        out['settings']['reverse'] = {'tag': 'secret'}
        out['streamSettings']['sockopt'] = {'dialerProxy': 'secret'}
        out['streamSettings']['tlsSettings']['masterKeyLog'] = '/secret'
        out['streamSettings']['tlsSettings']['certificates'] = [{'certificateFile': '/secret'}]
        self.assertEqual(gateway.parse_subscription(json.dumps(profile)), gateway.parse_subscription(json.dumps(WS)))

    def test_insecure_and_invalid_entries_do_not_break_good_ones(self):
        invalid = [{'settings': 'invalid', 'protocol': 'vless'}, None, {'protocol': 'freedom'}]
        for field, value in [('security', 'none'), ('network', 'unknown'), ('tlsSettings', {'allowInsecure': True}),
                             ('wsSettings', {'path': ['not a string']})]:
            out = copy.deepcopy(WS['outbounds'][0])
            out['streamSettings'][field] = value
            invalid.append(out)
        with self.assertRaises(gateway.ImportErrorSafe):
            gateway.parse_subscription(json.dumps(invalid))
        nodes, skipped = gateway.parse_subscription(json.dumps(invalid + [GRPC]))
        self.assertEqual(skipped, len(invalid))
        self.assertEqual([n.label for n in nodes], [GRPC['remarks']])

    def test_rejection_reasons_exclude_subscription_values(self):
        profile = copy.deepcopy(WS)
        profile['outbounds'][0]['streamSettings']['tlsSettings']['allowInsecure'] = True
        with self.assertRaisesRegex(gateway.ImportErrorSafe, 'allowInsecure') as error:
            gateway.parse_subscription(json.dumps(profile))
        for secret in (USER, 'private%2Fpath', 'ws.test', WS['remarks']):
            self.assertNotIn(secret, str(error.exception))

    def test_location_limit_applies_to_json(self):
        profiles = [dict(WS, remarks=f'City {i}') for i in range(gateway.MAX_NODES + 1)]
        with self.assertRaisesRegex(gateway.ImportErrorSafe, str(gateway.MAX_NODES)):
            gateway.parse_subscription(json.dumps(profiles))

    def test_malformed_document_preserves_last_config_and_hides_secrets(self):
        with tempfile.TemporaryDirectory() as directory:
            instance = service.Service('127.0.0.1', 11080, 'unused', directory)
            text = json.dumps([GRPC, WS])
            with patch.object(instance.gateway, '_start'), patch('service.fetch_subscription',
                    side_effect=[text, text + '{"token":"private-token"']):
                instance.import_url('https://provider.test/private-token')
                with self.assertRaisesRegex(gateway.ImportErrorSafe, 'JSON'):
                    instance.refresh()
            self.assertEqual(instance.text, text)
            self.assertEqual(len(instance.gateway.nodes), 2)
            for secret in (USER, 'private-token', 'private%2Fpath', 'grpc.test'):
                self.assertNotIn(secret, json.dumps(instance.status()))

    @unittest.skipUnless(os.getenv('XRAY_BIN'), 'Set XRAY_BIN to validate with Xray-core')
    def test_converted_config_accepted_by_xray(self):
        variants = [LINK + f'security=reality&pbk={KEY}&sni=sni.test&sid=abcd&flow=xtls-rprx-vision',
                    LINK + f'type=splithttp&pbk={KEY}&mode=stream-one&spx=%2F',
                    LINK + f'type=grpc&pbk={KEY}&serviceName=service',
                    LINK + 'type=httpupgrade&tls=1&path=%2Fup',
                    LINK + 'encryption=' + ENCRYPTION, LINK + 'security=none']
        nodes, skipped = gateway.parse_subscription(json.dumps([GRPC, WS, *variants]), allow_plain=True)
        self.assertEqual(skipped, 0)
        cfg = gateway.build_config(nodes, '127.0.0.1', 11080, 'dummy')
        with tempfile.NamedTemporaryFile('w', suffix='.json') as file:
            json.dump(cfg, file)
            file.flush()
            result = subprocess.run([os.environ['XRAY_BIN'], 'run', '-test', '-config', file.name],
                                    timeout=10, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class FormatNegotiationTests(unittest.TestCase):
    def test_one_plain_link_then_multiple_encrypted_locations(self):
        with tempfile.TemporaryDirectory() as directory, patch('gateway.Gateway._start') as start, \
                patch('service.fetch_subscription', side_effect=[LINK + 'security=none', json.dumps([GRPC, WS])]):
            svc = service.Service('127.0.0.1', 11080, 'unused', directory)
            result = svc.import_url('https://feed.test/sub')
            self.assertEqual([n['security'] for n in result['nodes']], ['tls', 'tls'])
            self.assertFalse(svc.options.allow_plain)
            self.assertTrue(svc.options.happ)
            start.assert_called_once()

    def test_no_format_retry_after_fetch_failure(self):
        with tempfile.TemporaryDirectory() as directory, \
                patch('service.fetch_subscription', side_effect=gateway.ImportErrorSafe('HTTP 403')) as fetch:
            svc = service.Service('127.0.0.1', 11080, 'unused', directory)
            with self.assertRaisesRegex(gateway.ImportErrorSafe, 'HTTP 403'):
                svc.import_url('https://feed.test/sub')
            fetch.assert_called_once()

    def test_placeholder_then_happ_json_remembers_format_and_private_url(self):
        url = 'https://feed.test:8443/sub/private%2Fpath?token=a+b%3D'
        answer = (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('240.0.0.19', 8443))
        raw = json.dumps([GRPC, WS]).encode()
        with tempfile.TemporaryDirectory() as directory, patch('gateway.Gateway._start'), \
                patch('gateway.socket.getaddrinfo', return_value=[answer]), patch('gateway.PinnedHTTPS') as conn:
            response = conn.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = '0'
            response.read.side_effect = [base64.b64encode(PLACEHOLDER.encode()), raw, raw]
            svc = service.Service('127.0.0.1', 11080, 'unused', directory)
            status = svc.import_url(url)
            self.assertEqual([n['network'] for n in status['nodes']], ['grpc', 'ws'])
            self.assertEqual(svc.text, raw.decode())
            self.assertNotIn('private%2Fpath', json.dumps(status))
            restored = service.Service('127.0.0.1', 11080, 'unused', directory)
            restored.refresh()
            calls = conn.return_value.request.call_args_list
            self.assertEqual([c.kwargs['headers']['User-Agent'] for c in calls],
                             ['XraySubProxy/1', gateway.HAPP_AGENT, gateway.HAPP_AGENT])
            for call in calls:
                self.assertEqual(call.args, ('GET', '/sub/private%2Fpath?token=a+b%3D'))

    def test_two_placeholders_preserve_working_subscription(self):
        with tempfile.TemporaryDirectory() as directory, patch('gateway.Gateway._start'), \
                patch('service.fetch_subscription', side_effect=[json.dumps(WS), PLACEHOLDER, PLACEHOLDER]) as fetch:
            svc = service.Service('127.0.0.1', 11080, 'unused', directory)
            before = svc.import_url('https://provider.test/sub')
            with self.assertRaisesRegex(gateway.NoLocations, 'placeholder'):
                svc.refresh()
            self.assertEqual(fetch.call_count, 3)
            self.assertEqual(svc.status()['nodes'], before['nodes'])
            self.assertEqual(svc.store.read()['text'], json.dumps(WS))

    def test_allow_plain_persists_for_refresh_and_resets_on_replacement(self):
        plain = LINK + 'security=none'
        with tempfile.TemporaryDirectory() as directory, patch('gateway.Gateway._start'), \
                patch('service.fetch_subscription', return_value=plain) as fetch:
            svc = service.Service('127.0.0.1', 11080, 'unused', directory, domain='vpn.test')
            svc.import_url('https://provider.test/sub', allow_plain=True)
            svc.share('enable')
            restored = service.Service('127.0.0.1', 11080, 'unused', directory, domain='vpn.test')
            restored.restore()
            self.assertEqual(restored.refresh()['nodes'][0]['security'], 'none')
            fetch.return_value = plain + '\n' + LINK + 'security=tls'
            self.assertEqual(len(restored.refresh()['nodes']), 2)
            status = restored.import_url('https://another.test/sub')
            self.assertEqual([n['security'] for n in status['nodes']], ['tls'])
            self.assertFalse(restored.store.read()['allow_plain'])


if __name__ == '__main__':
    unittest.main()
