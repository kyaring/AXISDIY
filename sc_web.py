"""HTTPS S/C console and bootstrap enrollment endpoint."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import ssl
import time
from urllib.parse import parse_qs

from control import Registry
from management import Handler, Server, digest, show


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)


class Accounts(Registry):
    def __init__(self, root):
        super().__init__(root)
        with self.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS sc_accounts(
                owner TEXT PRIMARY KEY REFERENCES sc_users(id), salt BLOB NOT NULL,
                verifier BLOB NOT NULL, role TEXT NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS sc_tokens(
                id INTEGER PRIMARY KEY, owner TEXT NOT NULL REFERENCES sc_accounts(owner),
                hash BLOB UNIQUE NOT NULL, expires INTEGER NOT NULL, consumed INTEGER,
                withdrawn INTEGER)""")

    def signup(self, owner, password, role='user'):
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', owner) or not 16 <= len(password) <= 256:
            raise ValueError
        salt = secrets.token_bytes(16)
        verifier = password_hash(password, salt)
        with self.transaction() as db:
            db.execute('INSERT INTO sc_users VALUES(?)', (owner,))
            db.execute('INSERT INTO sc_networks VALUES(?,?)', (owner, '10.78.0.0/16'))
            db.execute('INSERT INTO sc_accounts VALUES(?,?,?,?)', (owner, salt, verifier, role))

    def redeem(self, token, name, public_key):
        raw = base64.b64decode(public_key, validate=True)
        if len(raw) != 32:
            raise ValueError
        with self.transaction() as db:
            now = int(time.time())
            row = db.execute("""SELECT id,owner FROM sc_tokens WHERE hash=? AND expires>?
                AND consumed IS NULL AND withdrawn IS NULL""", (digest(token), now)).fetchone()
            if not row:
                raise PermissionError
            device = self.register(db, row['owner'], name, hashlib.sha256(raw).hexdigest())
            db.execute('UPDATE sc_tokens SET consumed=? WHERE id=?', (now, row['id']))
            return device


CREDENTIALS = ('<label>用户名<input name="user" required></label>'
               '<label>密码（至少16字符）<input name="password" type="password" required></label>')


class Console(Handler):
    def log_message(self, fmt, *args):
        pass  # Request targets and parser diagnostics may contain credentials.

    def json_page(self, status, value):
        data = json.dumps(value).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def current(self):
        from http.cookies import SimpleCookie, CookieError
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get('Cookie', ''))
        except CookieError:
            return
        key = cookie.get('__Host-axis')
        session = self.server.sessions.get(key.value) if key else None
        if session and session['expires'] > time.monotonic():
            return session

    def do_GET(self):
        if self.path in ('/', '/admin/login'):
            body = '<form method="post" action="/login">' + CREDENTIALS + '<button>登录</button></form>'
            if self.path == '/':
                body += '<form method="post" action="/signup">' + CREDENTIALS + '<button>注册</button></form>'
            return self.page(200, body)
        with self.server.store.transaction() as db:
            s = self.current()
            if not s:
                return self.page(401, '请登录')
            owner = s['user']
            if self.path in ('/admin', '/api/admin/users'):
                if db.execute('SELECT role FROM sc_accounts WHERE owner=?', (owner,)).fetchone()[0] != 'admin':
                    return self.page(403, '权限不足')
                users = [dict(r) for r in db.execute('SELECT owner,role FROM sc_accounts')]
                if self.path == '/api/admin/users':
                    return self.json_page(200, users)
                return self.page(200, show(users))
            if self.path == '/devices':
                body = show(self.server.store.devices(db, owner)) + self.form(s, 'tokens', '', '领取入网 token')
                for row in db.execute('SELECT id FROM sc_tokens WHERE owner=? AND expires>? AND consumed IS NULL AND withdrawn IS NULL', (owner, int(time.time()))):
                    body += self.form(s, 'withdraw', f'<input type="hidden" name="id" value="{row[0]}">', f'撤回 token {row[0]}')
                return self.page(200, body)
            match = re.fullmatch(r'/devices/([0-9]{1,18})', self.path)
            if match:
                try:
                    return self.page(200, show(self.server.store.device(db, owner, int(match[1]))))
                except PermissionError:
                    return self.page(404, '设备不存在')
            self.page(404, '页面不存在')

    def do_POST(self):
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384:
                raise ValueError
            body = self.rfile.read(size).decode()
            store = self.server.store
            if self.path == '/api/enroll':
                if self.headers.get_content_type() != 'application/json':
                    raise ValueError
                fields = json.loads(body)
                if not isinstance(fields, dict) or set(fields) != {'token', 'name', 'public_key'} or not all(isinstance(v,str) for v in fields.values()):
                    raise ValueError
                device = store.redeem(**fields)
                return self.json_page(201, device)
            if self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                raise ValueError
            form = parse_qs(body, strict_parsing=True, max_num_fields=6)
            if any(len(v) != 1 for v in form.values()):
                raise ValueError
            fields = {k:v[0] for k,v in form.items()}
            if self.path in ('/signup','/login'):
                origin = self.headers.get('Origin')
                if (origin and origin != 'https://' + self.headers.get('Host', '')) or self.headers.get('Sec-Fetch-Site') == 'cross-site':
                    raise PermissionError
                owner, password = fields['user'], fields['password']
                if self.path == '/signup':
                    store.signup(owner, password)
                with store.transaction() as db:
                    account = db.execute('SELECT * FROM sc_accounts WHERE owner=?', (owner,)).fetchone()
                if not account or not hmac.compare_digest(account['verifier'], password_hash(password, account['salt'])):
                    raise PermissionError
                _, headers = self.session(owner, True)
                return self.page(303, '', headers + [('Location', '/admin' if account['role']=='admin' else '/devices')])
            s = self.current()
            if not s or not hmac.compare_digest(fields.get('csrf','').encode(), s['csrf'].encode()):
                raise PermissionError
            owner = s['user']
            with store.transaction() as db:
                if self.path == '/tokens':
                    token = secrets.token_urlsafe(32)
                    db.execute('INSERT INTO sc_tokens(owner,hash,expires) VALUES(?,?,?)',
                               (owner,digest(token),int(time.time())+300))
                elif self.path == '/withdraw':
                    if not db.execute('UPDATE sc_tokens SET withdrawn=? WHERE owner=? AND id=? AND consumed IS NULL AND withdrawn IS NULL',
                                      (int(time.time()),owner,fields['id'])).rowcount:
                        raise PermissionError
                else:
                    return self.page(404, '页面不存在')
            if self.path == '/tokens':
                return self.page(201, f'<code>{token}</code>')
            self.page(303, '', [('Location','/devices')])
        except PermissionError:
            self.page(403, '权限不足或凭据失效')
        except (ValueError, KeyError, sqlite3.IntegrityError):
            self.page(400, '输入无效')


def serve(args):
    store = Accounts(args.root)
    with store.transaction() as db:
        initialized = db.execute("SELECT 1 FROM sc_accounts WHERE role='admin'").fetchone()
    password = os.environ.pop('AXIS_ADMIN_PASSWORD', '')
    if not initialized:
        store.signup('admin', password, 'admin')
    with Server((args.bind,args.port), Console) as server:
        server.sessions = {}
        server.store = store
        server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.context.load_cert_chain(args.cert,args.key)
        server.serve_forever()
