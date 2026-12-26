"""Offline imports for VLESS profiles served as Xray JSON."""
import base64
import copy
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import gateway
import service


USER = '1c521257-0a3c-4158-a05d-c72737503915'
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
        nodes, _ = gateway.parse_subscription(json.dumps([GRPC, WS]))
        cfg = gateway.build_config(nodes, '127.0.0.1', 11080, 'dummy')
        with tempfile.NamedTemporaryFile('w', suffix='.json') as file:
            json.dump(cfg, file)
            file.flush()
            result = subprocess.run([os.environ['XRAY_BIN'], 'run', '-test', '-config', file.name],
                                    timeout=10, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == '__main__':
    unittest.main()
