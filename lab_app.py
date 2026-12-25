#!/usr/bin/env python3
"""XraySubProxy laboratory: fixed loopback HTTP forwarding. Not a VPN client."""
import argparse, http.client, json, signal, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

INDEX = Path(__file__).with_name("lab_index.html").read_bytes()
lock = threading.Lock()
metrics = {"requests": 0, "success": 0, "errors": 0, "last_ms": None}

class LocalHandler(BaseHTTPRequestHandler):
    server_version = "XraySubProxyLab/0.1"
    def log_message(self, *args):
        pass
    def send_bytes(self, code, data, mime="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
        self.end_headers()
        self.wfile.write(data)
    def send_json(self, code, value):
        self.send_bytes(code, json.dumps(value).encode())
    def local_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"
    def denied(self, code=403):
        self.send_json(code, {"error": "LOCAL_LAB_ONLY"})
    def do_CONNECT(self):
        self.denied()
    def do_POST(self):
        self.denied(405)

class Target(LocalHandler):
    def do_GET(self):
        if not self.local_host() or self.path != "/fixture":
            return self.denied()
        self.send_json(200, {"source": "fixture-backend", "message": "Hello from the local test service"})

class Panel(LocalHandler):
    def do_GET(self):
        if not self.local_host() or self.path not in {"/", "/api/status", "/api/probe"}:
            return self.denied()
        if self.headers.get("Origin") not in {None, f"http://127.0.0.1:{self.server.server_port}"}:
            return self.denied()
        if self.path == "/":
            return self.send_bytes(200, INDEX, "text/html; charset=utf-8")
        if self.path == "/api/status":
            with lock:
                value = dict(metrics)
            return self.send_json(200, {"mode": "LOOPBACK_LAB", **value})
        t = time.monotonic()
        conn = None
        ok = False
        result = {}
        try:
            # Destination is immutable and loopback-only. User input is never
            # forwarded or used as a hostname, port, method or path.
            conn = http.client.HTTPConnection("127.0.0.1", self.server.backend_port, timeout=1)
            conn.request("GET", "/fixture")
            response = conn.getresponse()
            body = response.read(4097)
            if response.status != 200 or len(body) > 4096:
                raise RuntimeError("fixture unavailable")
            result = json.loads(body)
            if result.get("source") != "fixture-backend":
                raise RuntimeError("fixture mismatch")
            ok = True
        except (OSError, ValueError, RuntimeError, http.client.HTTPException):
            result = {"error": "FIXTURE_UNAVAILABLE"}
        finally:
            if conn is not None:
                conn.close()
        ms = round((time.monotonic()-t)*1000, 2)
        with lock:
            metrics["requests"] += 1
            metrics["success" if ok else "errors"] += 1
            metrics["last_ms"] = ms
        self.send_json(200 if ok else 502, {**result, "via": "loopback-proxy", "latency_ms": ms})

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--seconds", type=int, default=1800)
    args = parser.parse_args()
    if not (0 <= args.port <= 65535 and 5 <= args.seconds <= 3600):
        parser.error("port 0-65535; duration 5-3600 seconds")
    backend = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Panel)
    server.backend_port = backend.server_port
    backend.daemon_threads = server.daemon_threads = True
    workers = [threading.Thread(target=s.serve_forever, daemon=True) for s in (backend, server)]
    for worker in workers:
        worker.start()
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}/", "backend_port": backend.server_port, "ttl_seconds": args.seconds}), flush=True)
    try:
        stop.wait(args.seconds)
    finally:
        for s in (server, backend):
            s.shutdown()
            s.server_close()

if __name__ == "__main__":
    main()
