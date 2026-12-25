"""Durable local state and background subscription refresh for the gateway."""
import json
import os
import secrets
import tempfile
import threading
import time
from pathlib import Path

from gateway import Gateway, ImportErrorSafe, fetch_subscription


class StateStore:
    def __init__(self, directory):
        self.directory = Path(directory).expanduser().resolve()
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        if self.directory.stat().st_mode & 0o077:
            raise ValueError('State directory must be private (chmod 700).')
        self.path = self.directory / 'state.json'
        if self.path.is_symlink():
            raise ValueError('State file must not be a symlink.')

    def read(self):
        if not self.path.exists():
            return None
        if self.path.stat().st_mode & 0o077:
            raise ValueError('State file must be private (chmod 600).')
        return json.loads(self.path.read_text())

    def write(self, value):
        fd, name = tempfile.mkstemp(prefix='.state-', dir=self.directory)
        try:
            with os.fdopen(fd, 'w') as output:
                json.dump(value, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(name, self.path)
        finally:
            if os.path.exists(name):
                os.unlink(name)


class Service:
    def __init__(self, bind, base_port, xray, state_dir):
        self.store = StateStore(state_dir)
        saved = self.store.read() or {}
        self.gateway = Gateway(bind, base_port, xray)
        self.gateway.password = saved.get('password') or secrets.token_hex(24)
        self.url = saved.get('url')
        self.text = saved.get('text')
        self.updated_at = saved.get('updated_at')
        self.lock = threading.Lock()
        self.last_error = None

    def restore(self):
        if self.text:
            self.gateway.replace(self.text)

    def status(self):
        result = self.gateway.status()
        result.update({'subscription_saved': bool(self.url), 'updated_at': self.updated_at,
                       'refresh_error': self.last_error})
        return result

    def import_url(self, url):
        text = fetch_subscription(url)
        with self.lock:
            if text != self.text or not self.gateway.process or self.gateway.process.poll() is not None:
                self.gateway.replace(text)
            self.url, self.text, self.updated_at, self.last_error = url, text, int(time.time()), None
            self.store.write({'url': url, 'text': text, 'password': self.gateway.password,
                              'updated_at': self.updated_at})
            return self.status()

    def refresh(self):
        with self.lock:
            if not self.url:
                raise ImportErrorSafe('Import a subscription first.')
            url = self.url
        try:
            return self.import_url(url)
        except (ImportErrorSafe, OSError) as exc:
            with self.lock:
                self.last_error = str(exc) if isinstance(exc, ImportErrorSafe) else 'State could not be saved.'
            raise

    def run_refresh_loop(self, stop, minutes):
        while not stop.wait(minutes * 60):
            if self.url:
                try:
                    self.refresh()
                except (ImportErrorSafe, OSError):
                    pass

    def stop(self):
        self.gateway.stop()
