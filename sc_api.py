"""REST API tokens and signed webhook delivery for the S/C console.

Design notes:
- Tokens are shown once at creation; only a digest is stored.
- Scopes are explicit and checked per route, never inherited from the account.
- Webhooks sign the raw body so a receiver can verify without trusting TLS alone.
"""
import hashlib
import hmac
import json
import secrets
import threading
import time
import urllib.error
import urllib.request

SCOPES = ('devices:read', 'devices:write', 'accounts:read', 'accounts:write', 'admin')
EVENTS = ('device.enrolled', 'device.retired', 'device.renamed', 'grant.changed',
          'account.disabled', 'capacity.changed')
TOKEN_MAX_AGE = 365 * 24 * 3600


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def schema(db):
    db.execute('''CREATE TABLE IF NOT EXISTS sc_api_tokens(
        id INTEGER PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL,
        hash TEXT NOT NULL UNIQUE, scopes TEXT NOT NULL, created INTEGER NOT NULL,
        expires INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0,
        last_used INTEGER)''')
    db.execute('''CREATE TABLE IF NOT EXISTS sc_webhooks(
        id INTEGER PRIMARY KEY, owner TEXT NOT NULL, url TEXT NOT NULL,
        secret TEXT NOT NULL, events TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
        created INTEGER NOT NULL)''')
    db.execute('''CREATE TABLE IF NOT EXISTS sc_webhook_queue(
        id INTEGER PRIMARY KEY, hook INTEGER NOT NULL, event TEXT NOT NULL,
        payload TEXT NOT NULL, created INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0,
        next_try INTEGER NOT NULL, last_error TEXT)''')


def issue(db, owner, name, scopes, days=90, grantor=None):
    """Create a token. The plaintext is returned once and never stored.

    `grantor` is the scope set of the token signing this one. A token must never
    mint scopes it does not hold, or any devices:write token could promote
    itself to admin.
    """
    name = (name or '').strip()
    if not 1 <= len(name) <= 64:
        raise ValueError('invalid token name')
    wanted = set(scopes)
    if not wanted or not wanted <= set(SCOPES):
        raise ValueError('invalid scopes')
    if grantor is not None and not allows(grantor, None, wanted):
        raise PermissionError('cannot grant scopes beyond the calling token')
    if not 1 <= days <= TOKEN_MAX_AGE // 86400:
        raise ValueError('invalid lifetime')
    token = 'axis_' + secrets.token_urlsafe(32)
    now = int(time.time())
    db.execute('INSERT INTO sc_api_tokens(owner,name,hash,scopes,created,expires) VALUES(?,?,?,?,?,?)',
               (owner, name, digest(token), ' '.join(sorted(wanted)), now, now + days * 86400))
    return token


def verify(db, token):
    """Return (owner, scopes) for a live token, or None."""
    if not token or not token.startswith('axis_'):
        return None
    row = db.execute('SELECT id,owner,scopes,expires,revoked FROM sc_api_tokens WHERE hash=?',
                     (digest(token),)).fetchone()
    if not row or row['revoked'] or row['expires'] <= int(time.time()):
        return None
    db.execute('UPDATE sc_api_tokens SET last_used=? WHERE id=?', (int(time.time()), row['id']))
    return row['owner'], set(row['scopes'].split())


# 写权限蕴含对应的读权限：能改设备的人必然要能先读设备。
IMPLIED = {'devices:write': {'devices:read'},
           'accounts:write': {'accounts:read'}}


def grantable(scopes):
    """Scopes a token may hand out, including what its own scopes imply."""
    allowed = set(scopes)
    for scope in list(allowed):
        allowed |= IMPLIED.get(scope, set())
    return allowed


def allows(scopes, needed, wanted=None):
    """`admin` covers everything; otherwise the caller must hold what it grants."""
    if 'admin' in scopes:
        return True
    if wanted is not None:
        return set(wanted) <= grantable(scopes)
    return needed in scopes


def revoke(db, owner, token_id):
    if db.execute('UPDATE sc_api_tokens SET revoked=1 WHERE id=? AND owner=?',
                  (token_id, owner)).rowcount != 1:
        raise ValueError('unknown token')


def add_hook(db, owner, url, events, secret=None):
    if not re_url(url):
        raise ValueError('webhook url must be https')
    chosen = set(events)
    if not chosen or not chosen <= set(EVENTS):
        raise ValueError('unknown event')
    secret = secret or secrets.token_urlsafe(32)
    db.execute('INSERT INTO sc_webhooks(owner,url,secret,events,created) VALUES(?,?,?,?,?)',
               (owner, url, secret, ' '.join(sorted(chosen)), int(time.time())))
    return secret


def re_url(url):
    from urllib.parse import urlparse
    parsed = urlparse(url or '')
    return parsed.scheme == 'https' and bool(parsed.netloc) and len(url) <= 2048


def emit(db, owner, event, payload):
    """Queue an event for every active hook of this owner that subscribes to it."""
    if event not in EVENTS:
        raise ValueError('unknown event')
    now = int(time.time())
    body = json.dumps(payload, separators=(',', ':'), sort_keys=True)
    if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sc_webhooks'").fetchone() is None:
        # 没有接 Webhook 的部署不该因为缺少队列表而让业务写入失败
        return
    for row in db.execute('SELECT id,events FROM sc_webhooks WHERE owner=? AND active=1', (owner,)):
        if event in row['events'].split():
            db.execute('INSERT INTO sc_webhook_queue(hook,event,payload,created,next_try) VALUES(?,?,?,?,?)',
                       (row['id'], event, body, now, now))


class Delivery(threading.Thread):
    """Background sender. One attempt per tick, exponential backoff, bounded retries."""

    def __init__(self, store, interval=5, max_attempts=6):
        super().__init__(daemon=True)
        self.store = store
        self.interval = interval
        self.max_attempts = max_attempts
        self.stopped = threading.Event()

    def stop(self):
        self.stopped.set()

    def run(self):
        while not self.stopped.wait(self.interval):
            try:
                self.tick()
            except BaseException:
                continue

    def tick(self):
        now = int(time.time())
        with self.store.transaction() as db:
            rows = [dict(r) for r in db.execute(
                'SELECT q.id,q.hook,q.event,q.payload,q.attempts,h.url,h.secret '
                'FROM sc_webhook_queue q JOIN sc_webhooks h ON h.id=q.hook '
                'WHERE q.next_try<=? AND h.active=1 ORDER BY q.id LIMIT 8', (now,))]
        for row in rows:
            ok, error = self.send(row['url'], row['secret'], row['event'], row['payload'])
            with self.store.transaction() as db:
                if ok:
                    db.execute('DELETE FROM sc_webhook_queue WHERE id=?', (row['id'],))
                else:
                    attempts = row['attempts'] + 1
                    if attempts >= self.max_attempts:
                        db.execute('DELETE FROM sc_webhook_queue WHERE id=?', (row['id'],))
                    else:
                        db.execute('UPDATE sc_webhook_queue SET attempts=?,next_try=?,last_error=? WHERE id=?',
                                   (attempts, now + 60 * 2 ** attempts, error[:200], row['id']))

    @staticmethod
    def send(url, secret, event, payload):
        signature = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
        request = urllib.request.Request(url, payload.encode(), {
            'Content-Type': 'application/json',
            'X-Axis-Event': event,
            'X-Axis-Signature': 'sha256=' + signature,
            'User-Agent': 'axis-webhook/1',
        })
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return 200 <= response.status < 300, ''
        except urllib.error.HTTPError as error:
            return False, f'http {error.code}'
        except BaseException as error:
            return False, type(error).__name__
