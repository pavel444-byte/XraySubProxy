"""Dashboard-auth tests only: loopback HTTP and a dummy service; no upstream calls."""
import http.client
import importlib
import json
import os
import stat
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard_auth import DashboardAuth, COOKIE, TTL, WINDOW, LIMIT

# Import the existing HTTP panel with mock data-plane modules.
# The fixture never imports or runs a real gateway or provider integration.
class FakeGateway:
    def __init__(self):
        self.lock = threading.Lock()
        self.gateway = types.SimpleNamespace(password="synthetic-credential",
            activity=types.SimpleNamespace(snapshot=lambda:{"enabled":False,"events":[]}))
        self.calls = 0
    def status(self):
        self.calls += 1
        return {"status":"fixture"}
    def refresh(self):
        self.calls += 1
        return {"ok":True}

def load_panel():
    modules = {
      'gateway':types.SimpleNamespace(MAX_BYTES=2 * 1024 * 1024,ImportErrorSafe=type('ImportErrorSafe',(ValueError,),{})),
      'service':types.SimpleNamespace(Service=lambda *_: (_ for _ in ()).throw(AssertionError('Service must not start'))),
      'sharing':types.SimpleNamespace(Feed=object,FEED_PORT=50871,WS_PORT=50872),
      'lan_preview':types.SimpleNamespace(validate_bind=lambda *_: None),
    }
    spec = importlib.util.spec_from_file_location("auth_test_panel",Path(__file__).with_name("app.py"))
    module = importlib.util.module_from_spec(spec)
    with patch.dict(sys.modules,modules):
        spec.loader.exec_module(module)
    return module

class AuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.auth = DashboardAuth(self.temp.name)
        self.secret = self.auth.path.read_text().strip()

    def test_password_file_permissions_and_restart(self):
        self.assertEqual(stat.S_IMODE(self.auth.path.stat().st_mode),0o600)
        self.assertGreaterEqual(len(self.secret),32)
        code,token = self.auth.login(self.secret)
        self.assertEqual(code,200)
        self.assertTrue(self.auth.authenticated(f'{COOKIE}={token}'))
        new = DashboardAuth(self.temp.name)
        self.assertEqual(new.path.read_text().strip(),self.secret)
        self.assertFalse(new.authenticated(f'{COOKIE}={token}'))

    def test_reject_insecure_password_file(self):
        self.auth.path.chmod(0o644)
        with self.assertRaises(ValueError):
            DashboardAuth(self.temp.name)

    def test_throttle_and_expiry(self):
        with patch('dashboard_auth.time.monotonic',return_value=100):
            code,token=self.auth.login(self.secret)
            self.assertEqual(code,200)
            for _ in range(LIMIT):
                self.assertEqual(self.auth.login('wrong')[0],401)
            self.assertEqual(self.auth.login(self.secret)[0],429)
        with patch('dashboard_auth.time.monotonic',return_value=100+WINDOW+1):
            self.assertEqual(self.auth.login(self.secret)[0],200)
        with patch('dashboard_auth.time.monotonic',return_value=100+TTL+1):
            self.assertFalse(self.auth.authenticated(f'{COOKIE}={token}'))

class PanelTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.panel=load_panel()
        self.server=self.panel.ThreadingHTTPServer(('127.0.0.1',0),self.panel.Panel)
        self.server.auth=DashboardAuth(self.temp.name)
        self.server.gateway=FakeGateway()
        self.origin=f'http://127.0.0.1:{self.server.server_port}'
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self,path,method='GET',headers=None,body=None):
        conn=http.client.HTTPConnection('127.0.0.1',self.server.server_port,timeout=3)
        try:
            conn.request(method,path,body=body,headers=headers or {})
            response=conn.getresponse()
            return response.status,response.read(),dict(response.getheaders())
        finally:
            conn.close()

    def post(self,path,value,cookie=None,origin=None):
        headers={'Content-Type':'application/json','Origin':origin or self.origin}
        if cookie:headers['Cookie']=cookie
        return self.request(path,'POST',headers,json.dumps(value))

    def test_published_dashboard(self):
        self.server.server_address = ('0.0.0.0', self.server.server_port)
        host = f'192.168.0.120:{self.server.server_port}'
        headers = {'Host': host, 'Origin': f'http://{host}'}
        self.assertEqual(self.request('/', headers=headers)[0], 200)
        for invalid in ('evil.example', '192.168.0.120:1'):
            self.assertEqual(self.request('/', headers={'Host': invalid})[0], 403)
        headers['Origin'] = 'http://192.168.0.121'
        self.assertEqual(self.request('/', headers=headers)[0], 403)

    def sign_in(self):
        code,body,headers=self.post('/api/login',{'password':self.server.auth.path.read_text().strip()})
        self.assertEqual(code,200)
        self.assertIn('HttpOnly',headers['Set-Cookie'])
        self.assertIn('SameSite=Strict',headers['Set-Cookie'])
        self.assertNotIn(self.server.auth.path.read_text().strip().encode(),body)
        return headers['Set-Cookie'].split(';')[0]

    def test_requires_login_and_never_calls_service_unauthenticated(self):
        self.assertIn(b'Sign in',self.request('/')[1])
        for endpoint in ('/api/status','/api/credentials','/api/activity'):
            self.assertEqual(self.request(endpoint)[0],401)
        self.assertEqual(self.post('/api/refresh',{})[0],401)
        self.assertEqual(self.post('/api/profiles',{'profiles':'private'})[0],401)
        self.assertEqual(self.server.gateway.calls,0)
        self.assertEqual(self.request('/api/credentials',headers={'Host':'evil.example'})[0],403)
        self.assertEqual(self.post('/api/login',{'password':'wrong'},origin='https://evil.example')[0],403)

    def test_login_logout_and_session_reuse(self):
        cookie=self.sign_in()
        self.assertEqual(self.request('/',headers={'Cookie':cookie})[0],200)
        self.assertEqual(self.request('/',headers={'Cookie':cookie})[1], self.panel.INDEX)
        self.assertEqual(self.request('/api/status',headers={'Cookie':cookie})[0],200)
        self.assertEqual(self.request('/api/credentials',headers={'Cookie':cookie})[0],200)
        self.assertEqual(self.post('/api/logout',{},cookie)[0],200)
        self.assertEqual(self.request('/api/credentials',headers={'Cookie':cookie})[0],401)
        self.assertEqual(self.request('/api/status',headers={'Cookie':f'{COOKIE}=invented'})[0],401)

    def test_session_with_unrelated_cookies(self):
        cookie = self.sign_in()
        self.assertEqual(self.request('/api/session')[0], 401)
        for other in ('a=' + 'x'*2500 + '; b=' + 'y'*2500, 'app[key]=value'):
            for header in (f'{other}; {cookie}', f'{cookie}; {other}'):
                headers = {'Cookie': header}
                self.assertEqual(self.request('/api/session', headers=headers)[0], 200)
                self.assertEqual(self.request('/', headers=headers)[1], self.panel.INDEX)
        self.assertEqual(self.post('/api/logout', {}, header)[0], 200)
        self.assertEqual(self.request('/api/session', headers=headers)[0], 401)

    def test_login_rejects_invalid_requests(self):
        self.assertEqual(self.post('/api/login',{'password':123})[0],400)
        self.assertEqual(self.post('/api/login',{'password':'wrong'})[0],401)
        self.assertEqual(self.request('/api/login','POST',{'Content-Type':'application/json'},'{}')[0],403)

if __name__=='__main__':
    unittest.main(verbosity=2)
