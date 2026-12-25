#!/usr/bin/env python3
"""Regression tests with actual local HTTP connections; no external targets."""
import concurrent.futures
import http.client
import ipaddress
import json
import socket
import threading
import unittest
from unittest.mock import patch
import lab_app as app
import lan_preview as lan

class LanTests(unittest.TestCase):
    def test_valid_private_hosts(self):
        for addr, subnet in (("192.168.42.9","192.168.42.0/24"),("10.0.9.5","10.0.9.0/24"),("172.16.9.5","172.16.9.0/28")):
            self.assertEqual(str(lan.validate_bind(addr,subnet)[0]), addr)

    def test_reject_public_broad_and_invalid(self):
        for addr, subnet in (("0.0.0.0","0.0.0.0/0"),("8.8.8.8","8.8.8.0/24"),("192.168.1.1","192.168.0.0/16"),("192.168.2.1","192.168.1.0/24"),("192.168.1.0","192.168.1.0/24"),("192.168.1.255","192.168.1.0/24"),("127.0.0.1","127.0.0.0/24")):
            with self.subTest(addr=addr,subnet=subnet):
                with self.assertRaises(ValueError):
                    lan.validate_bind(addr,subnet)

    def setUp(self):
        # Exercise the same HTTP handlers using loopback in an isolated test.
        self.backend = lan.BoundedServer(("127.0.0.1", 0), app.Target)
        self.viewer = lan.BoundedServer(("127.0.0.1", 0), lan.LanPanel)
        self.viewer.lan_subnet = ipaddress.ip_network("127.0.0.0/24")
        self.viewer.backend_port = self.backend.server_port
        with app.lock:
            app.metrics.update(requests=0,success=0,errors=0,last_ms=None)
        for server in (self.backend,self.viewer):
            threading.Thread(target=server.serve_forever,daemon=True).start()

    def tearDown(self):
        for server in (self.viewer,self.backend):
            server.shutdown()
            server.server_close()

    def request(self, path, method="GET", headers=None):
        conn=http.client.HTTPConnection("127.0.0.1",self.viewer.server_port,timeout=4)
        try:
            conn.request(method,path,headers=headers or {})
            r=conn.getresponse()
            return r.status,r.read()
        finally:
            conn.close()

    def test_page_and_status(self):
        code,body=self.request("/")
        self.assertEqual(code,200)
        self.assertIn("Temporary panel".encode(),body)
        self.assertEqual(json.loads(self.request("/api/status")[1])["requests"],0)

    def test_concurrent_traffic(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results=list(pool.map(lambda _:self.request("/api/probe"),range(128)))
        self.assertTrue(all(code==200 and json.loads(body)["source"]=="fixture-backend" for code,body in results))
        result=json.loads(self.request("/api/status")[1])
        self.assertEqual((result["requests"],result["success"],result["errors"]),(128,128,0))

    def test_reject_arbitrary_routes_and_methods(self):
        for path,method,headers in [
            ("/api/probe?target=example.invalid","GET",{}),
            ("http://example.invalid/","GET",{}),
            ("/","CONNECT",{}),
            ("/api/probe","POST",{}),
            ("/api/probe","GET",{"Host":"example.invalid"}),
            ("/api/probe","GET",{"Origin":"https://example.invalid"}),
            ("/unknown","GET",{}),
        ]:
            with self.subTest(path=path,method=method,headers=headers):
                self.assertGreaterEqual(self.request(path,method,headers)[0],400)
        self.assertEqual(json.loads(self.request("/api/status")[1])["requests"],0)

    def test_reject_outside_subnet(self):
        self.viewer.lan_subnet=ipaddress.ip_network("192.168.1.0/24")
        self.assertEqual(self.request("/api/status")[0],403)

    def test_backend_failure_counted(self):
        self.backend.shutdown()
        self.backend.server_close()
        self.assertEqual(self.request("/api/probe")[0],502)
        status=json.loads(self.request("/api/status")[1])
        self.assertEqual((status["requests"],status["success"],status["errors"]),(1,0,1))

if __name__=="__main__":
    unittest.main(verbosity=2)
