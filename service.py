"""Durable local state and background subscription refresh for the gateway."""
import json
import os
import secrets
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from sharing import check_routes, feed_path, links
from gateway import Gateway, ImportErrorSafe, NoLocations, fetch_subscription, validate_routes


@dataclass(frozen=True)
class ImportOptions:
    allow_plain: bool = False
    happ: bool = False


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
    def __init__(self, bind, base_port, xray, state_dir, minutes=30, domain=None, share_bind='127.0.0.1'):
        self.store = StateStore(state_dir)
        saved = self.store.read() or {}
        self.gateway = Gateway(bind, base_port, xray, share_bind)
        self.gateway.password = saved.get('password') or secrets.token_hex(24)
        self.url = saved.get('url')
        self.text = saved.get('text')
        self.options = ImportOptions(saved.get('allow_plain') is True, saved.get('happ') is True)
        self.updated_at = saved.get('updated_at')
        self.lock = threading.RLock()
        self.update_lock = threading.Lock()
        self.routes = validate_routes(saved.get('routes', []))
        self.gateway.routes = self.routes
        self.domain = domain
        self.share_key = saved.get('share_key') if domain and domain == saved.get('domain') else None
        self.default_minutes = minutes
        self.interval = saved.get('interval')
        self.next_refresh = None
        self.last_error = None
        self.schedule()

    def schedule(self):
        minutes = self.interval or self.default_minutes
        if self.url:
            self.next_refresh = int(time.time()) + minutes * 60

    def restore(self):
        if self.text:
            self.gateway.replace(self.text, self.routes, self.share_key, allow_plain=self.options.allow_plain)

    def status(self):
        with self.lock:
            result = self.gateway.status()
            result.update(domain=self.domain, sharing=bool(self.share_key),
                          subscription_saved=bool(self.url), updated_at=self.updated_at,
                          refresh_error=self.last_error, routes=self.routes,
                          minutes=self.interval or self.default_minutes, next_refresh=self.next_refresh)
            return result

    def apply(self, url, text, updated_at, routes, interval, key, options=None):
        with self.lock:
            options = options or self.options
            changed = text and (text != self.text or routes != self.routes or key != self.share_key
                                or options.allow_plain != self.options.allow_plain
                                or not self.gateway.status()['running'])
            if changed:
                self.gateway.replace(text, routes, key, allow_plain=options.allow_plain)
            try:
                self.store.write(dict(url=url, text=text, updated_at=updated_at, routes=routes,
                                      interval=interval, domain=self.domain, share_key=key,
                                      allow_plain=options.allow_plain, happ=options.happ,
                                      password=self.gateway.password))
            except OSError as exc:
                if changed:
                    if self.text:
                        self.restore()
                    else:
                        self.gateway.stop()
                        self.gateway.nodes = []
                        self.gateway.routes = self.routes
                raise ImportErrorSafe('Could not save state. Check storage permissions and space.') from exc
            self.url, self.text, self.updated_at = url, text, updated_at
            self.routes, self.interval, self.share_key = routes, interval, key
            self.options = options

    def share(self, command, node_id=None):
        if command == 'check':
            # The HTTPS proxy calls back into Feed, which acquires this lock.
            with self.lock:
                if not self.domain or not self.share_key:
                    raise ImportErrorSafe('Enable sharing before checking routes.')
                domain, key = self.domain, self.share_key
            return check_routes(domain, key)
        with self.update_lock, self.lock:
            if not self.domain or not self.text:
                raise ImportErrorSafe('Configure a sharing domain and import a subscription first.')
            if command == 'profile' and self.share_key and isinstance(node_id, str):
                uri = links(self.gateway.nodes, self.share_key, self.domain).get(node_id)
                if not uri:
                    raise ImportErrorSafe('This location has changed. Refresh the dashboard.')
                return {'url': uri}
            if command == 'copy' and self.share_key:
                return {'url': 'https://' + self.domain + feed_path(self.share_key)}
            if command not in ('enable', 'rotate', 'revoke') or (command == 'enable') == bool(self.share_key):
                raise ImportErrorSafe('Invalid sharing command. Reload the dashboard.')
            key = None if command == 'revoke' else secrets.token_hex(32)
            self.apply(self.url, self.text, self.updated_at, self.routes, self.interval, key)
            return self.status()

    def configure(self, settings):
        with self.update_lock, self.lock:
            if not settings or settings.keys() - {'routes', 'minutes'}:
                raise ImportErrorSafe('Expected routes or refresh interval.')
            routes = validate_routes(settings['routes']) if 'routes' in settings else self.routes
            interval = settings.get('minutes', self.interval)
            if 'minutes' in settings and (type(interval) is not int or not 5 <= interval <= 1440):
                raise ImportErrorSafe('Choose a refresh interval of 5–1440 minutes.')
            reschedule = interval != self.interval
            self.apply(self.url, self.text, self.updated_at, routes, interval, self.share_key)
            if reschedule:
                self.schedule()
            return self.status()

    def import_url(self, url, *, allow_plain=False):
        if type(allow_plain) is not bool:
            raise ImportErrorSafe('Invalid unencrypted VLESS option.')
        with self.update_lock:
            return self._import(url, ImportOptions(allow_plain=allow_plain))

    def _import(self, url, options):
        # Only negotiate a different format after a successful HTTP response with
        # no usable locations. Do not retry authentication, network or Xray errors.
        for happ in (options.happ, not options.happ):
            text = fetch_subscription(url, happ=happ)
            with self.lock:
                try:
                    self.apply(url, text, int(time.time()), self.routes, self.interval, self.share_key,
                               ImportOptions(options.allow_plain, happ))
                except NoLocations:
                    if happ != options.happ:
                        raise
                    continue
                self.last_error = None
                self.schedule()
                return self.status()

    def refresh(self):
        with self.update_lock:
            if not self.url:
                raise ImportErrorSafe('Import a subscription first.')
            try:
                return self._import(self.url, self.options)
            except ImportErrorSafe as exc:
                with self.lock:
                    self.last_error = str(exc)
                    self.schedule()
                raise

    def run_refresh_loop(self, stop):
        while not stop.wait(1):
            if self.next_refresh and time.time() >= self.next_refresh:
                try:
                    self.refresh()
                except ImportErrorSafe:
                    pass

    def stop(self):
        with self.update_lock:
            self.gateway.stop()
