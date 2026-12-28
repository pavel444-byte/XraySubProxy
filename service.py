"""Durable local state and background subscription refresh for the gateway."""
import json
import os
import secrets
import stat
import tempfile
import threading
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path

from sharing import check_routes, feed_path, links
from gateway import (MAX_BYTES, MAX_NODES, parse_subscription, Gateway, ImportErrorSafe, NoLocations, ProviderPlaceholder,
                     fetch_subscription, validate_routes)


@dataclass(frozen=True)
class ImportOptions:
    allow_plain: bool = False
    happ: bool = False
    register_device: bool = False


@dataclass(frozen=True)
class Subscription:
    id: str
    url: str | None
    text: str | None
    updated_at: int | None
    routes: list
    options: ImportOptions

    @classmethod
    def load(cls, data):
        options = ImportOptions(data.get('allow_plain') is True, data.get('happ') is True,
                                data.get('register_device') is True)
        return cls(data.get('id', 'primary'), data.get('url'), data.get('text'), data.get('updated_at'),
                   validate_routes(data.get('routes', [])), options)

    def saved(self):
        return dict(id=self.id, url=self.url, text=self.text, updated_at=self.updated_at,
                    routes=self.routes, **asdict(self.options))

    def summary(self):
        return dict(id=self.id, updated_at=self.updated_at, routes=self.routes,
                    register_device=self.options.register_device)

    def config(self):
        return self.id, self.text, self.routes, self.options.allow_plain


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

    def device_key(self):
        # Persist before contacting the provider. A failed import can still
        # have registered a device, so retries must use the same identifier.
        path = self.directory / 'gateway-device-key'
        try:
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(fd, 'wb') as output:
                    output.write(secrets.token_bytes(32))
                    output.flush()
                    os.fsync(output.fileno())
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as source:
                info = os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
                    raise ImportErrorSafe('The gateway device key must be private and owned by the service user.')
                key = source.read(33)
            if len(key) != 32:
                raise ImportErrorSafe('Invalid gateway device key. Restore it from your data backup.')
            return key
        except OSError as exc:
            raise ImportErrorSafe('Cannot access the gateway device key. Check state directory permissions.') from exc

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
        self.sources = [Subscription.load(saved), *(Subscription.load(item) for item in saved.get('additional', []))]
        self.lock = threading.RLock()
        self.update_lock = threading.Lock()
        self.gateway.routes = self.routes
        self.domain = domain
        self.share_key = saved.get('share_key') if domain and domain == saved.get('domain') else None
        self.default_minutes = minutes
        self.interval = saved.get('interval')
        self.next_refresh = None
        self.last_error = None
        self.schedule()

    @property
    def url(self):
        return self.sources[0].url

    @url.setter
    def url(self, value):
        self.sources[0] = replace(self.sources[0], url=value)

    @property
    def text(self):
        return self.sources[0].text

    @text.setter
    def text(self, value):
        self.sources[0] = replace(self.sources[0], text=value)

    @property
    def routes(self):
        return self.sources[0].routes

    @property
    def options(self):
        return self.sources[0].options

    @property
    def updated_at(self):
        return self.sources[0].updated_at

    def schedule(self):
        minutes = self.interval or self.default_minutes
        self.next_refresh = int(time.time()) + minutes * 60 if self.url else None

    def restore(self):
        if self.text:
            self._activate(self.sources, self.share_key)

    def _activate(self, sources, key):
        first = sources[0]
        extra = {'additional': sources[1:]} if len(sources) > 1 else {}
        self.gateway.replace(first.text, first.routes, key, allow_plain=first.options.allow_plain, **extra)

    def status(self):
        with self.lock:
            result = self.gateway.status()
            result.update(subscriptions=[source.summary() for source in self.sources],
                          domain=self.domain, sharing=bool(self.share_key),
                          subscription_saved=bool(self.text), manual=bool(self.text and not self.url),
                          register_device=self.options.register_device, updated_at=self.updated_at,
                          refresh_error=self.last_error, routes=self.routes,
                          minutes=self.interval or self.default_minutes, next_refresh=self.next_refresh)
            return result

    def apply(self, sources, interval, key):
        with self.lock:
            changed = sources[0].text and (
                [s.config() for s in sources] != [s.config() for s in self.sources]
                or key != self.share_key or not self.gateway.status()['running'])
            if changed:
                self._activate(sources, key)
            try:
                self.store.write(dict(**sources[0].saved(), additional=[s.saved() for s in sources[1:]],
                                      interval=interval, domain=self.domain, share_key=key,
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
            self.sources, self.interval, self.share_key = sources, interval, key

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
            self.apply(self.sources, self.interval, key)
            return self.status()

    def _index(self, source_id):
        for i, source in enumerate(self.sources):
            if source.id == source_id:
                return i
        raise ImportErrorSafe('Unknown subscription. Reload the dashboard.')

    def configure(self, settings):
        with self.update_lock, self.lock:
            if not settings or settings.keys() - {'routes', 'minutes', 'subscription'} or (
                    'subscription' in settings and 'routes' not in settings):
                raise ImportErrorSafe('Expected routes or refresh interval.')
            sources = self.sources.copy()
            if 'routes' in settings:
                i = self._index(settings.get('subscription', 'primary'))
                sources[i] = replace(sources[i], routes=validate_routes(settings['routes']))
            interval = settings.get('minutes', self.interval)
            if 'minutes' in settings and (type(interval) is not int or not 5 <= interval <= 1440):
                raise ImportErrorSafe('Choose a refresh interval of 5–1440 minutes.')
            reschedule = interval != self.interval
            self.apply(sources, interval, self.share_key)
            if reschedule:
                self.schedule()
            return self.status()

    def remove(self, source_id):
        with self.update_lock, self.lock:
            i = self._index(source_id)
            if not i:
                raise ImportErrorSafe('Replace the primary subscription instead.')
            self.apply(self.sources[:i] + self.sources[i+1:], self.interval, self.share_key)
            return self.status()

    def import_url(self, url, **options):
        return self.import_urls([url], append=False, **options)

    def import_urls(self, urls, *, append=True, allow_plain=False, register_device=False):
        if type(allow_plain) is not bool or type(register_device) is not bool:
            raise ImportErrorSafe('Invalid subscription options.')
        if not isinstance(urls, list) or not urls or not all(isinstance(u, str) and u.strip() for u in urls):
            raise ImportErrorSafe('Enter one or more HTTPS subscription URLs.')
        urls = [u.strip() for u in urls]
        with self.update_lock:
            keep_primary = append and bool(self.url)
            existing = self.sources if keep_primary else self.sources[1:]
            if len(existing) + len(urls) > MAX_NODES:
                raise ImportErrorSafe(f'Use at most {MAX_NODES} subscriptions.')
            if len(set(urls)) != len(urls) or any(s.url in urls for s in existing):
                raise ImportErrorSafe('Each subscription URL can appear only once.')
            sources = self.sources.copy()
            options = ImportOptions(allow_plain=allow_plain, register_device=register_device)
            for i, url in enumerate(urls):
                primary = not keep_primary and i == 0
                source = sources[0] if primary else Subscription(secrets.token_hex(8), None, None, None, [], options)
                try:
                    imported = self._fetch(replace(source, url=url, options=options))
                except ImportErrorSafe as exc:
                    if len(urls) == 1:
                        raise
                    raise ImportErrorSafe(f'Link {i+1}: {exc}') from exc
                if primary:
                    sources[0] = imported
                else:
                    sources.append(imported)
            with self.lock:
                self.apply(sources, self.interval, self.share_key)
                self.last_error = None
                self.schedule()
                return self.status()

    def import_profiles(self, text, *, allow_plain=False):
        if not isinstance(text, str) or type(allow_plain) is not bool or not text.strip():
            raise ImportErrorSafe('Paste VLESS links or an exported Xray JSON profile.')
        if len(text.encode('utf-8')) > MAX_BYTES:
            raise ImportErrorSafe('Profiles exceed 2 MiB.')
        with self.update_lock, self.lock:
            if len(self.sources) > 1:
                raise ImportErrorSafe('Remove additional subscriptions before switching to manual profiles.')
            source = replace(self.sources[0], url=None, text=text, updated_at=int(time.time()),
                             options=ImportOptions(allow_plain=allow_plain))
            self.apply([source], self.interval, self.share_key)
            self.last_error = None
            self.schedule()
            return self.status()

    def _fetch(self, source):
        url, options = source.url, source.options
        # Only negotiate a different format after a successful HTTP response with
        # no usable locations. Do not retry authentication, network or Xray errors.
        device_key = self.store.device_key() if options.register_device else None
        for happ in (options.happ, not options.happ):
            text = fetch_subscription(url, happ=happ, device_key=device_key)
            try:
                parse_subscription(text, allow_plain=options.allow_plain)
            except NoLocations as exc:
                if happ == options.happ:
                    continue
                if isinstance(exc, ProviderPlaceholder):
                    action = ('Check the subscription and available devices in your provider account.'
                              if options.register_device else
                              'If your plan allows another device, select Register this gateway and retry.')
                    raise ProviderPlaceholder(f'{exc} {action} You can also import exported profiles.') from exc
                raise
            return replace(source, text=text, updated_at=int(time.time()), options=replace(options, happ=happ))

    def refresh(self):
        with self.update_lock:
            if not self.url:
                raise ImportErrorSafe('Import a subscription first.')
            sources, errors = [], []
            for i, source in enumerate(self.sources, 1):
                try:
                    sources.append(self._fetch(source))
                except ImportErrorSafe as exc:
                    sources.append(source)
                    errors.append(exc if len(self.sources) == 1 else ImportErrorSafe(f'Subscription {i}: {exc}'))
            with self.lock:
                try:
                    if len(errors) < len(sources):
                        self.apply(sources, self.interval, self.share_key)
                    self.last_error = ' '.join(map(str, errors)) or None
                    if len(errors) == len(sources):
                        raise errors[0] if len(errors) == 1 else ImportErrorSafe(self.last_error)
                except ImportErrorSafe as exc:
                    self.last_error = str(exc)
                    raise
                finally:
                    self.schedule()
                return self.status()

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
