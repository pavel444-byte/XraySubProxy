"""Translate container environment settings into the local gateway CLI."""
import os

args = ['python', 'app.py', '--state-dir', '/data', '--port', os.getenv('DASHBOARD_PORT', '50870'),
        '--base-port', os.getenv('BASE_PORT', '11080'),
        '--refresh-minutes', os.getenv('REFRESH_MINUTES', '30')]
if os.getenv("SHARE_DOMAIN"):
    args += ["--share-domain", os.environ["SHARE_DOMAIN"]]
bind = os.getenv('GATEWAY_BIND', '127.0.0.1')
if bind != '127.0.0.1':
    args += ['--bind', bind, '--subnet', os.getenv('GATEWAY_SUBNET', '')]
os.execvp(args[0], args)
