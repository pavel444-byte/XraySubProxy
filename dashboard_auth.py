"""Independent local-only dashboard authentication."""
import hashlib
import hmac
import os
import secrets
import stat
import threading
import time
from collections import deque
from pathlib import Path

COOKIE = "xraysubproxy_admin"
TTL = 4 * 60 * 60
LIMIT = 5
WINDOW = 60
MAX_SESSIONS = 32

LOGIN_HTML = b"""<!doctype html><html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>XraySubProxy - Sign in</title><link rel="stylesheet" href="/style.css"></head>
<body><main><section><small>Gateway console</small><h1>Sign in</h1>
<p>Use the administrator password from your private local configuration file.</p>
<label for="password">Dashboard password</label>
<input id="password" type="password" autocomplete="current-password">
<button id="enter">Sign in</button><p id="message" role="status" aria-live="polite"></p>
</section></main><script>
const password=document.getElementById('password'), enter=document.getElementById('enter'),
message=document.getElementById('message');
async function login(){
 if(enter.disabled)return;
 enter.disabled=true;
 message.textContent='Signing in...';
 try{
  const response=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:password.value})});
  password.value='';
  if(response.ok){
   const session=await fetch('/api/session',{cache:'no-store'});
   if(session.ok){location.replace('/');return}
   message.textContent=session.status===401
    ? 'Password accepted, but the session cookie was missing or expired. Allow cookies for this site and try again.'
    : 'Could not verify the session. Please try again.';
   return;
  }
  const result=await response.json();message.textContent=result.error||'Sign-in failed';
 }catch{message.textContent='Dashboard unavailable'}
 finally{enter.disabled=false;password.focus()}
}
enter.addEventListener('click',login);
password.addEventListener('keydown',event=>{if(event.key==='Enter')login()});
</script></body></html>"""


class DashboardAuth:
    def __init__(self, state_dir):
        directory = Path(state_dir).expanduser()
        self.path = directory / "dashboard-admin-password"
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("Dashboard state directory must be private and owned by the service user.")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        try:
            fd = os.open(self.path, flags, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "w", encoding="ascii") as stream:
                stream.write(secrets.token_urlsafe(32) + "\n")
        fd = os.open(self.path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_uid != os.getuid():
                raise ValueError("Dashboard password file must be owned by the service user with mode 600.")
            raw = stream.read(257)
        if len(raw) > 256 or not 24 <= len(raw.rstrip(b"\r\n")) <= 128:
            raise ValueError("Dashboard password file must contain a 24-128 character secret.")
        self._secret_hash = hashlib.sha256(raw.rstrip(b"\r\n")).digest()
        self._lock = threading.Lock()
        self._failures = deque()
        self._sessions = {}

    def _clean(self, now):
        while self._failures and now - self._failures[0] >= WINDOW:
            self._failures.popleft()
        self._sessions = {token: expires for token, expires in self._sessions.items() if expires > now}

    def login(self, password):
        if not isinstance(password, str) or len(password) > 256:
            return 400, None
        try:
            supplied = hashlib.sha256(password.encode()).digest()
        except UnicodeError:
            return 400, None
        with self._lock:
            now = time.monotonic()
            self._clean(now)
            if len(self._failures) >= LIMIT:
                return 429, None
            if not hmac.compare_digest(supplied, self._secret_hash):
                self._failures.append(now)
                return 401, None
            self._failures.clear()
            if len(self._sessions) >= MAX_SESSIONS:
                self._sessions.pop(min(self._sessions, key=self._sessions.get))
            token = secrets.token_urlsafe(32)
            self._sessions[token] = now + TTL
            return 200, token

    @staticmethod
    def token(cookie_header):
        # Cookies are shared across ports. Other apps on this host can send
        # large values or names that Python's SimpleCookie rejects.
        for item in (cookie_header or '').split(';'):
            name, _, value = item.strip().partition('=')
            if name == COOKIE and len(value) == 43:  # token_urlsafe(32)
                return value
        return None

    def authenticated(self, cookie_header):
        token = self.token(cookie_header)
        with self._lock:
            self._clean(time.monotonic())
            return token is not None and token in self._sessions

    def logout(self, cookie_header):
        token = self.token(cookie_header)
        with self._lock:
            self._sessions.pop(token, None)

    @staticmethod
    def cookie(token=None):
        # Local HTTP or SSH-forwarded loopback only. Do not publish this HTTP listener.
        return f"{COOKIE}={token or ''}; Path=/; HttpOnly; SameSite=Strict; Max-Age={TTL if token else 0}"
