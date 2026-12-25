#!/usr/bin/env python3
"""Temporary LAN viewer for the fixed synthetic HTTP lab (not a VPN)."""
import argparse
import ipaddress
import signal
import threading
from http.server import ThreadingHTTPServer
import lab_app as app

PRIVATE = tuple(ipaddress.ip_network(s) for s in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"
))

def validate_bind(bind, subnet):
    addr = ipaddress.IPv4Address(bind)
    net = ipaddress.IPv4Network(subnet, strict=True)
    if not any(net.subnet_of(p) for p in PRIVATE) or net.prefixlen < 24:
        raise ValueError("Use an explicit private LAN subnet /24 or narrower.")
    if addr not in net or addr in (net.network_address, net.broadcast_address):
        raise ValueError("Bind address must be a usable host in that subnet.")
    return addr, net

class LanPanel(app.Panel):
    def local_host(self):
        return (ipaddress.IPv4Address(self.client_address[0]) in self.server.lan_subnet
                and self.headers.get("Host") == f"{self.server.server_address[0]}:{self.server.server_port}")

    def setup(self):
        self.request.settimeout(3)
        super().setup()

    def do_GET(self):
        if self.headers.get("Origin") is not None:
            return self.denied()
        if self.path == "/" and self.local_host():
            html = app.INDEX.replace(
                "Loopback-only test for HTTP forwarding, not a VPN or subscription gateway. External destinations and LAN connections are unavailable.".encode(),
                "Temporary panel on a home network. The test service remains on loopback; Internet, VPN, subscriptions and external destinations are unavailable.".encode())
            return self.send_bytes(200, html, "text/html; charset=utf-8")
        return super().do_GET()

class BoundedServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 32

    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(16)
        super().__init__(*args)

    def process_request(self, request, client_address):
        if not self.slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

def create_servers(bind, subnet, port):
    address, network = validate_bind(bind, subnet)
    backend = BoundedServer(("127.0.0.1", 0), app.Target)
    try:
        viewer = BoundedServer((str(address), port), LanPanel)
    except BaseException:
        backend.server_close()
        raise
    viewer.lan_subnet = network
    viewer.backend_port = backend.server_port
    return backend, viewer

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", required=True, help="This computer's private IPv4")
    parser.add_argument("--subnet", required=True, help="Explicit private LAN subnet (/24 or narrower)")
    parser.add_argument("--port", type=int, default=50871)
    parser.add_argument("--seconds", type=int, default=1800)
    args = parser.parse_args()
    if not 0 <= args.port <= 65535 or not 5 <= args.seconds <= 3600:
        parser.error("Invalid port or lifetime (5-3600 seconds).")
    try:
        backend, viewer = create_servers(args.bind, args.subnet, args.port)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    for server in (backend, viewer):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"LAN preview: http://{args.bind}:{viewer.server_port}/ for {args.seconds} seconds", flush=True)
    try:
        stop.wait(args.seconds)
    finally:
        for server in (viewer, backend):
            server.shutdown()
            server.server_close()

if __name__ == "__main__":
    main()
