"""Linux solo enrollment. Run inside an isolated lab namespace."""
import argparse
import base64
import fcntl
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from control import Registry
from node_adapter import isolated


ADDR = {'vps': '10.77.0.1/32', 'home': '10.77.0.2/32', 'mobile': '10.77.0.3/32'}
OTHER = {'home': 'mobile', 'mobile': 'home'}


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def axis(*args):
    return subprocess.check_output([opt.axis, *args], stderr=subprocess.DEVNULL, timeout=10)


def write(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        out.write(data)
        out.flush()
        os.fsync(out.fileno())
    os.replace(out.name, path)


def identity():
    if not profile.exists():
        axis('init', profile)
    return Path(str(profile) + '.pub')


def transaction():
    return registry.transaction()


def bind_owner(role, owner, expected):
    with transaction() as db, tempfile.NamedTemporaryFile(dir=root) as card:
        row = db.execute('SELECT card FROM nodes WHERE role=?', (role,)).fetchone()
        if row is None:
            raise ValueError('unknown legacy role')
        card.write(row[0])
        card.flush()
        fingerprint = axis('fingerprint', card.name).decode().strip()
        if not hmac.compare_digest(fingerprint, expected):
            raise ValueError('fingerprint mismatch')
        db.execute('''INSERT INTO sc_devices(owner,name,fingerprint,address,legacy_role)
                      VALUES(?,?,?,?,?) ON CONFLICT(legacy_role) DO NOTHING''',
                   (owner, role, fingerprint, ADDR[role], role))
        if not db.execute('''SELECT 1 FROM sc_devices WHERE legacy_role=?
                             AND owner=? AND fingerprint=? AND revoked=0''',
                          (role, owner, fingerprint)).fetchone():
            raise PermissionError('binding unavailable')


def init():
    identity()
    with transaction() as db:
        db.execute('CREATE TABLE IF NOT EXISTS invites(hash TEXT PRIMARY KEY, role TEXT, expires INTEGER)')
        db.execute('CREATE TABLE IF NOT EXISTS nodes(role TEXT PRIMARY KEY, auth TEXT UNIQUE, card BLOB, pair BLOB)')


def issue(role, ttl):
    if role not in OTHER or not 1 <= ttl <= 86400:
        raise ValueError()
    token = secrets.token_urlsafe(32)
    with transaction() as db:
        db.execute('INSERT INTO invites VALUES(?,?,?)', (digest(token), role, int(time.time())+ttl))
    print(token)


def register(req):
    card = base64.b64decode(req['card'], validate=True)
    auth = req['auth']
    if len(auth) != 64 or len(bytes.fromhex(auth)) != 32:
        raise ValueError()
    with transaction() as db:
        row = db.execute('SELECT role FROM invites WHERE hash=? AND expires>?', (digest(req['invite']), int(time.time()))).fetchone()
        if row is None:
            raise ValueError()
        with tempfile.NamedTemporaryFile(dir=root) as f:
            f.write(card)
            f.flush()
            axis('fingerprint', f.name)
        db.execute('INSERT INTO nodes VALUES(?,?,?,NULL)', (row[0], digest(auth), card))
        db.execute('DELETE FROM invites WHERE hash=?', (digest(req['invite']),))
    return {}


def approve(role, expected):
    with transaction() as db, tempfile.TemporaryDirectory(dir=root) as tmp:
        row = db.execute('SELECT card,pair FROM nodes WHERE role=?', (role,)).fetchone()
        card, pair = Path(tmp)/'peer.pub', Path(tmp)/'link.pair'
        card.write_bytes(row['card'])
        if not hmac.compare_digest(axis('fingerprint', card).decode().strip(), expected):
            raise ValueError('fingerprint mismatch')
        if row['pair'] is None:
            axis('pair', profile, card, pair)
            db.execute('UPDATE nodes SET pair=? WHERE role=?', (pair.read_bytes(), role))


def peer(card, pair, route):
    return dict(card=base64.b64encode(card).decode(), pair=base64.b64encode(pair).decode(), route=route)


def desired(auth=None):
    with transaction() as db:
        if auth is None:
            role = 'vps'
        else:
            row = db.execute('SELECT role FROM nodes WHERE auth=?', (digest(auth),)).fetchone()
            if row is None:
                raise ValueError()
            role = row[0]
        peers = []
        rows = db.execute('''SELECT n.* FROM nodes n JOIN sc_devices d ON d.legacy_role=n.role
                            WHERE n.pair IS NOT NULL AND d.revoked=0 AND EXISTS (
                                SELECT 1 FROM sc_devices p JOIN nodes other ON other.role=p.legacy_role
                                WHERE p.owner=d.owner AND p.legacy_role!=d.legacy_role
                                AND p.revoked=0 AND other.pair IS NOT NULL) ORDER BY n.role''').fetchall()
        for row in rows:
            if role == 'vps':
                peers.append(peer(row['card'], row['pair'], ADDR[row['role']]))
            elif role == row['role']:
                peers.append(peer(identity().read_bytes(), row['pair'], ADDR[OTHER[role]]))
        if not peers:
            raise ValueError()
        return dict(version=len(rows), role=role, peers=peers)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        try:
            size = int(self.headers['Content-Length'])
            if not 0 < size <= 65536:
                raise ValueError()
            req = json.loads(self.rfile.read(size))
            if self.path == '/register':
                reply = register(req)
            elif self.path == '/pull':
                reply = desired(req['auth']) if isinstance(req['auth'], str) else None
                if reply is None:
                    raise ValueError()
            else:
                raise ValueError()
            data = json.dumps(reply).encode()
            self.send_response(200)
        except Exception:
            data = b'{}'
            self.send_response(403)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def post(path, req):
    url = urlsplit(opt.url)
    if url.scheme != 'https' or not url.hostname:
        raise ValueError('HTTPS URL required')
    conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=10,
                                       context=ssl.create_default_context(cafile=opt.ca))
    try:
        conn.request('POST', path, json.dumps(req), {'Content-Type': 'application/json'})
        res = conn.getresponse()
        if res.status != 200:
            raise ValueError('request rejected')
        return json.loads(res.read())
    finally:
        conn.close()


def apply(state):
    role = state['role']
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        candidate = Path(tmp)/'axis0.conf'
        candidate.write_bytes(profile.read_bytes())
        with candidate.open('a') as out:
            out.write(f'\nAddress = {ADDR[role]}\nListenPort = 51820\nLanes = 1\n')
        for p in state['peers']:
            card, pair = Path(tmp)/'peer.pub', Path(tmp)/'peer.pair'
            card.write_bytes(base64.b64decode(p['card'], validate=True))
            pair.write_bytes(base64.b64decode(p['pair'], validate=True))
            endpoint = [] if role == 'vps' else [opt.endpoint]
            axis('peer', 'add', candidate, card, pair, p['route'], *endpoint)
            if endpoint:
                with candidate.open('a') as out:
                    out.write('\nPersistentKeepalive = 1\n')
        os.replace(candidate, root/'axis0.conf')
        write(root/'version', str(state['version']).encode())


def main():
    global opt, root, profile, registry
    parser = argparse.ArgumentParser()
    parser.add_argument('--root', required=True, type=Path)
    parser.add_argument('--axis', required=True)
    parser.add_argument('--url')
    parser.add_argument('--ca')
    parser.add_argument('--endpoint', default='192.0.2.1:51820')
    sub = parser.add_subparsers(dest='cmd', required=True)
    for cmd in ('init','identity','register','pull','vps-apply','run'):
        sub.add_parser(cmd)
    issue_parser = sub.add_parser('invite')
    issue_parser.add_argument('role', choices=list(OTHER))
    issue_parser.add_argument('ttl', type=int)
    approve_parser = sub.add_parser('approve')
    approve_parser.add_argument('role', choices=list(OTHER))
    approve_parser.add_argument('fingerprint')
    sub.add_parser('create-user').add_argument('owner')
    binding = sub.add_parser('bind-owner')
    binding.add_argument('role', choices=list(OTHER))
    binding.add_argument('owner')
    binding.add_argument('fingerprint')
    server = sub.add_parser('serve')
    for name in ('host','cert','key'):
        server.add_argument(name)
    opt = parser.parse_args()
    if not isolated():
        sys.exit('isolated namespace required')
    os.umask(0o077)
    root = opt.root.resolve()
    root.mkdir(mode=0o700, exist_ok=True)
    if root.stat().st_uid != os.getuid() or root.stat().st_mode & 0o077:
        sys.exit('private state directory required')
    profile = root/'identity.conf'
    auth = root/'auth'
    lock = (root/'state.lock').open('a')
    if opt.cmd not in ('serve', 'run'):
        fcntl.flock(lock, fcntl.LOCK_EX)
    if opt.cmd in ('init','create-user','bind-owner','serve','approve','invite','vps-apply'):
        registry = Registry(root)
    if opt.cmd == 'create-user':
        registry.create_user(opt.owner)
    elif opt.cmd == 'bind-owner':
        bind_owner(opt.role, opt.owner, opt.fingerprint)
    elif opt.cmd == 'init':
        init()
    elif opt.cmd == 'invite':
        issue(opt.role, opt.ttl)
    elif opt.cmd == 'identity':
        print(axis('fingerprint', identity()).decode().strip())
    elif opt.cmd == 'approve':
        approve(opt.role, opt.fingerprint)
    elif opt.cmd == 'register':
        if not auth.exists():
            write(auth, secrets.token_hex(32).encode())
        request = dict(invite=sys.stdin.readline().strip(), auth=auth.read_text(),
                       card=base64.b64encode(identity().read_bytes()).decode())
        lock.close()
        post('/register', request)
    elif opt.cmd == 'pull':
        apply(post('/pull', dict(auth=auth.read_text())))
    elif opt.cmd == 'vps-apply':
        apply(desired())
    elif opt.cmd == 'serve':
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(opt.cert, opt.key)
        with ThreadingHTTPServer((opt.host, 8444), Handler) as httpd:
            httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
            httpd.serve_forever()
    elif opt.cmd == 'run':
        if (root/'control.db').exists():
            registry = Registry(root)
            apply(desired())
        engine = str(Path(opt.axis).with_name('axis-tun'))
        os.execl(engine, engine, '-f', root/'axis0.conf')


if __name__ == '__main__':
    try:
        main()
    except Exception as exc:
        sys.exit('enrollment operation failed (' + type(exc).__name__ + ')')
