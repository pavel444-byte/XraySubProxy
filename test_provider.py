"""Provider device registration and offline profile imports."""
import base64
import http.client
import json
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import gateway
import service

URL = 'https://feed.test/sub/private-path'
LINK = 'vless://test-credential@node.test:443?security=tls&type=ws#Example'
NOTICE = 'vless://00000000-0000-0000-0000-000000000000@127.0.0.1:443#private-notice'


def response(text=LINK, status=200, **headers):
    reply = MagicMock(status=status)
    fields = http.client.HTTPMessage()
    for name, value in headers.items():
        fields[name] = value
    reply.getheader.side_effect = fields.get
    reply.read.return_value = text.encode()
    return reply


class ProviderTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name)
        answer = (socket.AF_INET, socket.SOCK_STREAM, 0, '', ('240.0.0.19', 443))
        self.mock('gateway.socket.getaddrinfo', return_value=[answer])
        self.mock('gateway.Gateway._start')
        self.conn = self.mock('gateway.PinnedHTTPS').return_value
        self.service = self.new_service()

    def mock(self, target, **kwargs):
        patcher = patch(target, **kwargs)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def new_service(self):
        return service.Service('127.0.0.1', 11080, 'unused', self.path, domain='gateway.test')

    def requests(self):
        return [call.kwargs['headers'] for call in self.conn.request.call_args_list]

    def test_device_not_required_by_default(self):
        self.conn.getresponse.return_value = response(**{'X-Hwid-Active': 'true'})
        status = self.service.import_url(URL)
        self.assertFalse(status['register_device'])
        self.assertNotIn('X-HWID', self.requests()[0])
        self.assertFalse((self.path / 'gateway-device-key').exists())
        with self.assertRaises(gateway.ImportErrorSafe):
            self.service.import_url(URL, register_device='false')
        self.assertEqual(len(self.requests()), 1)

    def test_missing_and_full_device_headers_override_placeholder(self):
        missing = response(NOTICE, **{'X-HWID-Not-Supported': 'true', 'X-HWID-Limit': 'true'})
        full = response(NOTICE, **{'x-hwid-max-devices-reached': '1', 'x-hwid-limit': 'true'})
        self.conn.getresponse.side_effect = [response(), missing, full]
        before = self.service.import_url(URL)
        with self.assertRaisesRegex(gateway.ImportErrorSafe, 'Register this gateway'):
            self.service.refresh()
        with self.assertRaisesRegex(gateway.ImportErrorSafe, 'device limit is full'):
            self.service.import_url(URL, register_device=True)
        self.assertEqual(len(self.requests()), 3)
        missing.read.assert_not_called()
        full.read.assert_not_called()
        self.assertEqual(before['nodes'], self.service.status()['nodes'])
        self.assertFalse(self.service.store.read()['register_device'])
        self.assertNotIn('private-notice', json.dumps(self.service.status()))

    def test_failed_registration_format_retry_refresh_and_restart_keep_one_id(self):
        self.conn.getresponse.side_effect = [response(status=503), response(NOTICE), response(), response()]
        with self.assertRaisesRegex(gateway.ImportErrorSafe, '503'):
            self.service.import_url(URL, register_device=True)
        service2 = self.new_service()
        status = service2.import_url(URL, register_device=True)
        self.assertTrue(status['register_device'])
        reloaded = self.new_service()
        reloaded.restore()
        reloaded.refresh()
        headers = self.requests()
        self.assertEqual(len(headers), 4)
        device_id = headers[0]['X-HWID']
        self.assertRegex(device_id, r'^[a-f0-9]{32}$')
        for request in headers:
            self.assertEqual(request['X-HWID'], device_id)
            self.assertEqual(request['X-Device-Model'], 'XraySubProxy')
        self.assertEqual(headers[-1]['User-Agent'], gateway.HAPP_AGENT)
        self.assertEqual((self.path / 'gateway-device-key').stat().st_mode & 0o777, 0o600)
        for secret in (device_id, 'private-path', 'test-credential'):
            self.assertNotIn(secret, json.dumps(reloaded.status()))
        self.assertNotIn(device_id, json.dumps(reloaded.share('enable')))
        self.assertNotIn(device_id, reloaded.share('profile', status['nodes'][0]['id'])['url'])

    def test_device_id_scoped_to_original_host_and_port(self):
        self.conn.getresponse.side_effect = [
            response(status=302, Location='/new-path'),
            response(status=302, Location='https://feed.test:8443/other'),
            response(status=302, Location='https://cdn.test/end'), response(), response(), response()]
        self.service.import_url(URL, register_device=True)
        self.service.import_url('https://cdn.test/feed', register_device=True)
        self.service.import_url('https://feed.test/rotated-token', register_device=True)
        first, relative, port, cdn, next_provider, rotated = self.requests()
        self.assertEqual(first['X-HWID'], relative['X-HWID'])
        self.assertEqual(first['X-HWID'], rotated['X-HWID'])
        self.assertNotEqual(first['X-HWID'], next_provider['X-HWID'])
        for headers in (port, cdn):
            self.assertFalse({'X-HWID', 'X-Device-OS', 'X-Device-Model'} & headers.keys())

    def test_invalid_device_key_never_silently_registers_another_device(self):
        path = self.path / 'gateway-device-key'
        path.write_bytes(b'broken')
        path.chmod(0o600)
        with self.assertRaisesRegex(gateway.ImportErrorSafe, 'device key'):
            self.service.import_url(URL, register_device=True)
        self.conn.request.assert_not_called()

    def test_manual_import_survives_restart_and_disables_remote_refresh(self):
        self.conn.getresponse.return_value = response()
        self.service.import_url(URL, register_device=True)
        self.service.share('enable')
        shared = self.service.share('copy')
        previous = self.service.store.read()
        for text in ('[{"bad":"private-token"', 'a' * (gateway.MAX_BYTES + 1), NOTICE):
            with self.assertRaises(gateway.ImportErrorSafe):
                self.service.import_profiles(text)
            self.assertEqual(previous, self.service.store.read())
        status = self.service.import_profiles(base64.b64encode(LINK.encode()).decode())
        self.assertTrue(status['manual'] and status['subscription_saved'])
        self.assertFalse(status['register_device'])
        self.assertIsNone(status['next_refresh'])
        self.assertIsNone(self.service.store.read()['url'])
        restored = self.new_service()
        restored.restore()
        self.assertEqual(restored.share('copy'), shared)
        self.assertEqual(restored.status()['nodes'], status['nodes'])
        self.assertIsNone(restored.configure({'minutes': 10})['next_refresh'])
        with self.assertRaises(gateway.ImportErrorSafe):
            restored.refresh()
        self.assertEqual(len(self.requests()), 1)
        self.assertIsNotNone(restored.import_url(URL)['next_refresh'])
        self.assertNotIn('X-HWID', self.requests()[-1])


if __name__ == '__main__':
    unittest.main()
