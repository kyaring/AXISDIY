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
import threading
from contextlib import closing, contextmanager
import fcntl
from http.server import HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sc_identity import message
import sc_devices
from sc_exit import PairingLimitError
from sc_network import schema, change
from control import Registry
from management import Handler, digest
from html import escape
import sc_views as view


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1)


ACTIVE_DEVICES = "legacy_role IS NULL AND revoked=0 AND id NOT IN (SELECT device FROM sc_retired)"


class CapacityError(ValueError):
    """An authenticated enrollment cannot be admitted to the current WAN."""


def capacity(db):
    return db.execute('SELECT tier FROM sc_capacity WHERE id=1').fetchone()[0]


def active_count(db):
    return db.execute('SELECT COUNT(*) FROM sc_devices WHERE ' + ACTIVE_DEVICES).fetchone()[0]


def set_capacity(db, tier):
    if tier not in (20,50,100) or active_count(db) > tier:
        raise ValueError('capacity below current usage or unsupported tier')
    db.execute('UPDATE sc_capacity SET tier=? WHERE id=1',(tier,))


class Accounts(Registry):
    @contextmanager
    def transaction(self):
        # Web workers and the coordinator are separate processes. Queue
        # writers before BEGIN IMMEDIATE instead of contending via busy retries.
        with self.path.with_suffix('.writer.lock').open('ab') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            with super().transaction() as db:
                yield db

    def __init__(self, root):
        super().__init__(root)
        with self.path.with_suffix('.writer.lock').open('ab') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            # Request connections are short lived; set the mode once here so the
            # registered WAL file is reused instead of rewritten per process.
            with closing(sqlite3.connect(self.path,timeout=15)) as setup:
                setup.execute('PRAGMA journal_mode=WAL').fetchone()
                # Leave no idle connection behind: an open handle blocks the
                # truncating checkpoint and lets the WAL grow without bound.
                setup.execute('PRAGMA journal_size_limit=8388608')
        with self.transaction() as db:
            schema(db)
            db.execute('CREATE TABLE IF NOT EXISTS sc_capacity(id INTEGER PRIMARY KEY, tier INTEGER NOT NULL, agent_until INTEGER NOT NULL)')
            db.execute('INSERT OR IGNORE INTO sc_capacity VALUES(1,?,0)',(17 if active_count(db) else 20,))
            db.execute("CREATE TABLE IF NOT EXISTS sc_wan_issued(device INTEGER,version INTEGER,expires INTEGER,PRIMARY KEY(device,version))")
            db.execute("CREATE TABLE IF NOT EXISTS sc_wan_roster(id INTEGER PRIMARY KEY, digest TEXT, members TEXT)")
            db.execute('CREATE TABLE IF NOT EXISTS sc_wan_clients(device INTEGER PRIMARY KEY, wide INTEGER NOT NULL)')
            import sc_subnet, sc_policy, sc_exit
            sc_subnet.schema(db)
            sc_policy.schema(db)
            sc_exit.schema(db)
            db.execute("""CREATE TABLE IF NOT EXISTS sc_accounts(
                owner TEXT PRIMARY KEY REFERENCES sc_users(id), salt BLOB NOT NULL,
                verifier BLOB NOT NULL, role TEXT NOT NULL)""")
            if 'disabled' not in {r[1] for r in db.execute('PRAGMA table_info(sc_accounts)')}:
                db.execute('ALTER TABLE sc_accounts ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0')
            sc_devices.migrate(db)
            db.execute('CREATE TABLE IF NOT EXISTS sc_audit(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, '
                       'actor TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL)')
            db.execute("""CREATE TABLE IF NOT EXISTS sc_tokens(
                id INTEGER PRIMARY KEY, owner TEXT NOT NULL REFERENCES sc_accounts(owner),
                hash BLOB UNIQUE NOT NULL, expires INTEGER NOT NULL, consumed INTEGER,
                withdrawn INTEGER)""")

            db.execute("CREATE TABLE IF NOT EXISTS sc_proofs(nonce TEXT PRIMARY KEY, expires INTEGER)")
            db.execute("""CREATE TABLE IF NOT EXISTS sc_configs(
                device INTEGER PRIMARY KEY REFERENCES sc_devices(id),
                version INTEGER NOT NULL, config TEXT NOT NULL)""")
        self.challenge_key = secrets.token_bytes(32)

    def challenge(self):
        value = f'{int(time.time())+60}.{secrets.token_hex(24)}'
        return value + '.' + hmac.digest(self.challenge_key, value.encode(), 'sha256').hex()

    def prove(self, operation, fields, observed=None):
        fields = dict(fields)
        signature = base64.b64decode(fields.pop('signature'), validate=True)
        required = {'token', 'name'} if operation == 'enroll' else {'device'}
        if operation == 'sync' and 'cached_roster' in fields:
            if not isinstance(fields['cached_roster'],str) or not re.fullmatch('[0-9a-f]{64}',fields['cached_roster']):
                raise ValueError
            required.add('cached_roster')
        if operation == 'material':
            required.add('card')
        if operation == 'ack':
            required.add('version')
        if operation == 'subnet':
            required.add('prefix')
        for name in (('rx_bytes','tx_bytes') if operation == 'sync' else ()):
            if name in fields:
                if type(fields[name]) is not int or not 0 <= fields[name] <= 10**15:
                    raise ValueError
                required.add(name)
        if operation in ('sync','enroll') and 'wan_capacity' in fields:
            if type(fields['wan_capacity']) is not int or fields['wan_capacity'] not in (17,100):
                raise ValueError
            required.add('wan_capacity')
        if set(fields) != required | {'challenge', 'public_key'}:
            raise ValueError
        nonce = fields['challenge']
        expiry, random, mac = nonce.split('.')
        expected = hmac.digest(self.challenge_key, (expiry+'.'+random).encode(), 'sha256').hex()
        if not hmac.compare_digest(mac, expected) or int(expiry) <= time.time():
            raise PermissionError
        raw = base64.b64decode(fields['public_key'], validate=True)
        try:
            Ed25519PublicKey.from_public_bytes(raw).verify(signature, message(operation, fields))
        except InvalidSignature:
            raise PermissionError from None
        fingerprint = hashlib.sha256(raw).hexdigest()
        with self.transaction() as db:
            db.execute('DELETE FROM sc_proofs WHERE expires<=?', (int(time.time()),))
            if not db.execute('INSERT OR IGNORE INTO sc_proofs VALUES(?,?)', (nonce,int(expiry))).rowcount:
                raise PermissionError
            if operation == 'enroll':
                return self._redeem(db, fields['token'], fields['name'], fingerprint, fields.get('wan_capacity') == 100)
            device = db.execute("SELECT * FROM sc_devices WHERE fingerprint=? AND (revoked=0 OR id IN (SELECT device FROM sc_retired)) AND legacy_role IS NULL",
                                (fingerprint,)).fetchone()
            if not device or fields['device'] not in (None, device['id']):
                raise PermissionError
            if operation == 'sync':
                db.execute('INSERT OR REPLACE INTO sc_wan_clients VALUES(?,?)',(device['id'],fields.get('wan_capacity') == 100))
                sc_devices.touch(db, device, fields.get('rx_bytes'), fields.get('tx_bytes'))
            if operation == 'tcp-observe':
                if observed is None or device['revoked'] or db.execute('SELECT mode FROM sc_mode WHERE id=1').fetchone()[0] != 'direct' or db.execute('SELECT 1 FROM sc_retired WHERE device=?',(device['id'],)).fetchone():
                    raise PermissionError
                import ipaddress
                address = str(ipaddress.IPv4Address(observed[0]))
                db.execute('INSERT INTO sc_tcp_candidates VALUES(?,?,?,?) ON CONFLICT(device) DO UPDATE SET ip=excluded.ip,port=excluded.port,expires=excluded.expires',
                           (device['id'],address,observed[1],int(time.time())+30))
                return {'observed': [address, observed[1]]}
            if operation == 'subnet':
                import sc_subnet
                if db.execute('SELECT mode FROM sc_mode').fetchone()[0] != 'direct':
                    raise ValueError('subnets require direct mode')
                protected = list(getattr(self, 'protected_subnets', ()))
                protected += [r[0] for r in db.execute('SELECT pool FROM sc_networks')]
                network = str(sc_subnet.prefix(fields['prefix']))
                sc_subnet.declare(db, device['id'], network, protected)
                return {'declared': True, 'approved': bool(db.execute('SELECT approved FROM sc_subnets WHERE device=? AND prefix=?', (device['id'], network)).fetchone()[0])}
            if operation == 'logout':
                if db.execute('INSERT OR IGNORE INTO sc_retired VALUES(?)', (device['id'],)).rowcount:
                    db.execute('DELETE FROM sc_grants WHERE src=? OR dst=?', (device['id'], device['id']))
                    db.execute('UPDATE sc_policy SET desired=desired+1')
                desired, applied = db.execute('SELECT desired,applied FROM sc_policy').fetchone()
                if db.execute('SELECT mode FROM sc_mode WHERE id=1').fetchone()[0] == 'direct':
                    statuses = [dict(r) for r in db.execute('SELECT * FROM sc_direct_status')]
                    safe = bool(statuses) and desired == applied and all(r['status'] in ('confirmed','lease_expired') for r in statuses)
                    return {'accepted': True, 'data_plane_confirmed': safe, 'endpoints': statuses}
                return {'accepted': True, 'data_plane_confirmed': bool(device['revoked'] and desired == applied)}
            cfg = db.execute('SELECT version,config FROM sc_configs WHERE device=?',(device['id'],)).fetchone()
            if device['revoked'] and operation == 'material':
                raise PermissionError
            if operation == 'material':
                card = fields['card']
                raw_card = base64.b64decode(card, validate=True)
                if not 0 < len(raw_card) <= 16384:
                    raise ValueError
                row = db.execute('SELECT card FROM sc_material WHERE device=?', (device['id'],)).fetchone()
                if row is None:
                    db.execute('INSERT INTO sc_material(device,card) VALUES(?,?)',(device['id'],card))
                    db.execute('UPDATE sc_policy SET desired=desired+1')
                elif row[0] != card:
                    # Direct migration: accept only a Mesh card cryptographically derived
                    # from the legacy public identity already bound to this device.
                    from sc_direct import migrated_material_matches
                    if not migrated_material_matches(row[0], card, device['address']):
                        raise PermissionError
                    db.execute('UPDATE sc_material SET card=?, pair=NULL, applied=NULL WHERE device=?',(card,device['id']))
                    db.execute('UPDATE sc_policy SET desired=desired+1')
            if operation == 'ack':
                version = fields['version']
                if type(version) is not int or not cfg:
                    return {'confirmed':False}
                if version != cfg[0]:
                    # At scale, a renewal can be issued while an ACK is queued.
                    # Only accept a still-live version for this policy epoch.
                    live = db.execute('SELECT 1 FROM sc_wan_issued i JOIN sc_direct_status s ON i.device=s.device WHERE i.device=? AND i.version=? AND i.version>=s.required AND i.expires>?',(device['id'],version,int(time.time()))).fetchone()
                    if not live:
                        return {'confirmed':False}
                db.execute('UPDATE sc_material SET applied=MAX(COALESCE(applied,0),?) WHERE device=?',(version,device['id']))
                return {'confirmed':True}
            mode = db.execute('SELECT mode FROM sc_mode WHERE id=1').fetchone()[0]
            material = db.execute('SELECT card FROM sc_material WHERE device=?', (device['id'],)).fetchone()
            config = json.loads(cfg[1]) if cfg else {}
            extra = {}
            ref = config.get('roster_digest')
            if ref and fields.get('cached_roster') != ref:
                row = db.execute('SELECT members FROM sc_wan_roster WHERE id=1 AND digest=?',(ref,)).fetchone()
                if row is None:
                    raise ValueError('missing signed roster')
                extra['roster'] = row[0]
            payload = {k: device[k] for k in device.keys() if k not in ('last_seen', 'rx_bytes', 'tx_bytes')}
            return dict(device=payload,network_protocol=2 if mode == 'direct' else 1,version=cfg[0] if cfg else 0,
                        material_card=material[0] if mode == 'direct' and material else None,
                        config=config, **extra)

    def signup(self, owner, password, role='user'):
        if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}', owner) or not 16 <= len(password) <= 256:
            raise ValueError
        salt = secrets.token_bytes(16)
        verifier = password_hash(password, salt)
        with self.transaction() as db:
            db.execute('INSERT INTO sc_users VALUES(?)', (owner,))
            db.execute('INSERT INTO sc_networks VALUES(?,?)', (owner, '10.78.0.0/16'))
            db.execute('INSERT INTO sc_accounts(owner,salt,verifier,role) VALUES(?,?,?,?)', (owner, salt, verifier, role))

    def _redeem(self, db, token, name, fingerprint, wide=False):
        now = int(time.time())
        row = db.execute("""SELECT id,owner FROM sc_tokens WHERE hash=? AND expires>?
            AND consumed IS NULL AND withdrawn IS NULL""", (digest(token), now)).fetchone()
        if not row:
            raise PermissionError
        if db.execute("SELECT mode FROM sc_mode").fetchone()[0] == 'direct':
            known = db.execute("SELECT 1 FROM sc_devices WHERE fingerprint=?", (fingerprint,)).fetchone()
            used = active_count(db)
            tier = capacity(db)
            if not known and used >= tier:
                raise CapacityError(f'WAN Mesh supports {tier} active devices')
            if not known and used >= 17:
                ready = db.execute('SELECT agent_until FROM sc_capacity WHERE id=1').fetchone()[0] > now
                old = db.execute('SELECT 1 FROM sc_devices WHERE ' + ACTIVE_DEVICES +
                                 ' AND id NOT IN (SELECT device FROM sc_wan_clients WHERE wide=1) LIMIT 1').fetchone()
                if not wide or old or not ready:
                    raise CapacityError('upgrade the hub and all active clients before expanding beyond 17 devices')
        device = self.register(db, row['owner'], name, fingerprint)
        db.execute('INSERT OR REPLACE INTO sc_wan_clients VALUES(?,?)',(device['id'],wide))
        db.execute('UPDATE sc_tokens SET consumed=? WHERE id=?', (now, row['id']))
        # 事件必须与业务变更同事务入队，否则会出现「设备已入网但没有事件」
        import sc_api
        sc_api.emit(db, row['owner'], 'device.enrolled',
                    {'id': device['id'], 'name': name})
        return device


def decorate(db, devices):
    now = time.time()
    retired = {r[0] for r in db.execute('SELECT device FROM sc_retired')}
    out = []
    for device in devices:
        item = dict(device)
        active = not device['revoked'] and device['id'] not in retired
        item['state'] = ('在线' if sc_devices.online(device, now) else '离线') if active else '已移除'
        item['last'] = sc_devices.seen(device, now) if active else '—'
        created = device.get('created_at')
        item['created'] = time.strftime('%Y-%m-%d %H:%M', time.localtime(created)) if created else '—'
        item['usage'] = f"{sc_devices.usage(device.get('rx_bytes'))} 下行 / {sc_devices.usage(device.get('tx_bytes'))} 上行"
        out.append(item)
    return out


class Console(Handler):
    def page(self, status, body, extra=()):
        session = self.current()
        if status >= 400:
            body = f'<section><h1>{body}</h1><a href="/">返回登录</a></section>'
        if session:
            body += self.form(session, 'logout', '', '退出本会话')
        data = view.document(body, session)
        self.send_response(status)
        for key, value in [*extra, ('Content-Type','text/html; charset=utf-8'),
                           ('Content-Security-Policy',view.CSP), ('Cache-Control','no-store'),
                           ('X-Content-Type-Options','nosniff'), ('Referrer-Policy','same-origin'),
                           ('Content-Length',str(len(data)))]:
            self.send_header(key,value)
        self.end_headers()
        self.wfile.write(data)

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
        return True

    def current(self):
        """Validate the session cookie without opening a nested transaction."""
        from http.cookies import SimpleCookie, CookieError
        cookie = SimpleCookie()
        try:
            cookie.load(self.headers.get('Cookie', ''))
        except CookieError:
            return
        key = cookie.get('__Host-axis')
        with self.server.session_lock:
            session = self.server.sessions.get(key.value) if key else None
        if not session or session['expires'] <= time.monotonic():
            return
        return session

    def account(self, db):
        """Account state for the live session, read inside the caller's transaction."""
        session = self.current()
        if not session:
            return None, None
        row = db.execute('SELECT role,disabled FROM sc_accounts WHERE owner=?', (session['user'],)).fetchone()
        if not row or row['disabled']:
            with self.server.session_lock:
                self.server.sessions.pop(next((k for k, v in self.server.sessions.items() if v is session), ''), None)
            return None, None
        session['admin'] = row['role'] == 'admin'
        return session, row

    def do_GET(self):
        if self.dispatch_api('GET'):
            return
        self._get()

    def dispatch_api(self, method):
        """Serve /api/v1/* with bearer tokens; legacy /api/* stays the device protocol."""
        if not self.path.startswith('/api/v1/'):
            return False
        import sc_api, sc_api_routes
        try:
            size = int(self.headers.get('Content-Length', '0') or 0)
            if size < 0 or size > 65536:
                raise sc_api_routes.ApiError(413, 'payload too large')
            raw = self.rfile.read(size).decode() if size else ''
            data = json.loads(raw) if raw.strip() else {}
            if not isinstance(data, dict):
                raise sc_api_routes.ApiError(400, 'body must be a JSON object')
            # Authenticate before routing: an unauthenticated caller must not be
            # able to tell a real endpoint from an invented one.
            with self.server.store.transaction() as db:
                sc_api.schema(db)
                auth = sc_api.verify(db, sc_api_routes.bearer(self))
                if auth is None:
                    raise sc_api_routes.ApiError(401, 'invalid or missing token')
                owner, scopes = auth
                matched = sc_api_routes.match(method, self.path)
                if matched is None:
                    raise sc_api_routes.ApiError(404, 'unknown endpoint')
                name, scope, params = matched
                if scope and not sc_api.allows(scopes, scope):
                    raise sc_api_routes.ApiError(403, 'scope %s required' % scope)
                result = getattr(sc_api_routes.Api(self, self.server.store, db, owner, scopes),
                                 name)(params, data)
            return self.json_page(200, result)
        except sc_api_routes.ApiError as error:
            return self.json_page(error.status, {'error': error.message})
        except PermissionError:
            return self.json_page(403, {'error': 'forbidden'})
        except (ValueError, TypeError, KeyError, sqlite3.IntegrityError) as error:
            return self.json_page(400, {'error': type(error).__name__})

    def _get(self):
        if self.path in ('/', '/login', '/signup', '/admin/login'):
            return self.page(200, view.auth(self.path))
        with self.server.store.transaction() as db:
            s, account = self.account(db)
            if not s:
                return self.page(401, '请登录')
            owner = s['user']
            if self.path in ('/admin', '/api/admin/users'):
                if db.execute('SELECT role FROM sc_accounts WHERE owner=?', (owner,)).fetchone()[0] != 'admin':
                    return self.page(403, '权限不足')
                users = [dict(r) for r in db.execute('SELECT owner,role,disabled FROM sc_accounts ORDER BY owner')]
                if self.path == '/api/admin/users':
                    return self.json_page(200, users)
                status = [dict(r) for r in db.execute('SELECT d.id,d.owner,d.name,d.address,d.revoked,c.version AS desired,m.applied FROM sc_devices d LEFT JOIN sc_configs c ON c.device=d.id LEFT JOIN sc_material m ON m.device=d.id WHERE legacy_role IS NULL')]
                live = {row['id']: row for row in decorate(db, [dict(r) for r in db.execute('SELECT * FROM sc_devices WHERE legacy_role IS NULL')])}
                for row in status:
                    row.update({k: live.get(row['id'], {}).get(k) for k in ('state', 'last', 'usage')})
                body = view.admin(db, users, status, lambda *args: self.form(s,*args), active_count(db), capacity(db))
                audit = [(time.strftime('%m-%d %H:%M', time.localtime(r[0])), escape(r[1]), escape(r[2]), escape(r[3])[:80])
                         for r in db.execute('SELECT at,actor,action,detail FROM sc_audit ORDER BY id DESC LIMIT 50')]
                body += view.section('操作记录', view.table(['时间','账户','动作','对象'], audit, '暂无管理员操作记录'))
                import sc_policy
                doc = sc_policy.load(db, owner)
                tag_rows = [(escape(name), ', '.join(f'#{i}' for i in ids) or '—',
                             view.confirmation('删除', self.form(s,'policy-tag-delete',
                                 f'<input type="hidden" name="tag" value="{escape(name)}">', '确认删除')))
                            for name, ids in doc['tags'].items()]
                body += view.section('标签',
                    '<p>标签把设备分组，规则按标签授权，无需逐台点选。</p>'
                    + self.form(s, 'policy-tag',
                        '<label>标签名<input required name="tag" maxlength="32"></label>'
                        '<label>设备 ID（逗号分隔）<input required name="devices" placeholder="3,7,12"></label>',
                        '保存标签')
                    + view.table(['标签','成员设备','操作'], tag_rows, '暂无标签'))
                # 按规则内容删除，不用下标：两个会话并发时下标会指向别的规则
                rule_rows = [(escape(r['src']), escape(r['dst']), escape(', '.join(r['ports'])),
                              view.confirmation('删除', self.form(s,'policy-rule-delete',
                                  '<input type="hidden" name="src" value="%s">'
                                  '<input type="hidden" name="dst" value="%s">'
                                  '<input type="hidden" name="ports" value="%s">'
                                  % (escape(r['src']), escape(r['dst']), escape(','.join(r['ports']))),
                                  '确认删除')))
                             for r in doc['rules']]
                body += view.section('策略规则',
                    '<p>选择器：<code>tag:名称</code>、<code>device:ID</code> 或 <code>*</code>；端口写 <code>tcp:443</code> 或 <code>udp:1000-2000</code>，多个用逗号分隔。<strong>默认拒绝</strong>：只有命中规则或显式授权的流量才放行。</p>'
                    + self.form(s, 'policy-rule',
                        '<label>源<select name="src">' + ''.join(f'<option>tag:{escape(n)}</option>' for n in doc['tags'])
                        + '<option>*</option></select></label>'
                        '<label>目标<select name="dst">' + ''.join(f'<option>tag:{escape(n)}</option>' for n in doc['tags'])
                        + '<option>*</option></select></label>'
                        '<label>端口<input required name="ports" placeholder="tcp:443"></label>',
                        '添加规则')
                    + view.table(['源','目标','端口','操作'], rule_rows, '暂无策略规则'))
                exit_rows = []
                for gateway, consumer, approved in db.execute(
                        'SELECT device,consumer,approved FROM sc_exit_nodes ORDER BY device,consumer'):
                    fields = (f'<input type="hidden" name="device" value="{gateway}">'
                              f'<input type="hidden" name="consumer" value="{consumer}">')
                    actions = '' if approved else self.form(s, 'admin/exit-approve', fields, '批准')
                    actions += view.confirmation('撤销', self.form(s, 'exit-revoke', fields, '确认撤销'))
                    exit_rows.append((f'#{gateway}', f'#{consumer}', '已批准' if approved else '待批准', actions))
                body += view.section('出口节点（全流量）',
                    '<p>经指定的出口设备转发全部 TCP/UDP 流量，出口侧做源地址转换。需要设备运行在独立网络命名空间，且本机有可用的默认路由。</p>'
                    + view.ROUTE_CHANGE_NOTICE
                    + self.form(s, 'exit-request',
                        '<label>出口设备 ID<input required name="device" type="number" min="1"></label>'
                        '<label>使用该出口的设备 ID<input required name="consumer" type="number" min="1"></label>',
                        '申请')
                    + view.table(['出口设备','使用方','状态','操作'], exit_rows, '暂无出口节点配置'))
                tokens = db.execute('SELECT id,name,scopes,created,expires,revoked,last_used '
                                    'FROM sc_api_tokens WHERE owner=? ORDER BY id', (owner,))
                rows = [(str(r['id']), escape(r['name']), escape(r['scopes']),
                         time.strftime('%Y-%m-%d', time.localtime(r['expires'])),
                         '已吊销' if r['revoked'] else '有效',
                         view.confirmation('吊销令牌', self.form(s,'api-token-revoke',
                             f'<input type="hidden" name="id" value="{r["id"]}">', '确认吊销')))
                        for r in tokens]
                scope_boxes = ''.join(f'<label><input type="checkbox" name="scope" value="{name}"> {name}</label>'
                                      for name in self.server.scopes)
                body += view.section('API 令牌',
                    '<p>令牌只在创建时显示一次。作用域决定它能做什么，<code>admin</code> 含全部权限。</p>'
                    + self.form(s, 'api-token',
                        '<label>名称<input required name="name" maxlength="64"></label>'
                        + scope_boxes + '<label>有效天数<input name="days" type="number" min="1" max="365" value="90"></label>',
                        '创建令牌')
                    + view.table(['ID','名称','作用域','到期','状态','操作'], rows, '暂无 API 令牌'))
                hooks = db.execute('SELECT id,url,events,active FROM sc_webhooks WHERE owner=? ORDER BY id', (owner,))
                hook_rows = [(str(r['id']), escape(r['url']), escape(r['events']),
                              '启用' if r['active'] else '停用',
                              view.confirmation('删除', self.form(s,'webhook-delete',
                                  f'<input type="hidden" name="id" value="{r["id"]}">', '确认删除')))
                             for r in hooks]
                body += view.section('Webhook',
                    '<p>事件按 HMAC 签名投递，请求头 <code>X-Axis-Signature</code>，格式为 <code>sha256=...</code>。仅接受 https 地址。</p>'
                    + self.form(s, 'webhook',
                        '<label>地址<input required name="url" maxlength="2048" placeholder="https://"></label>'
                        + ''.join(f'<label><input type="checkbox" name="event" value="{e}"> {e}</label>'
                                  for e in self.server.events),
                        '添加 Webhook')
                    + view.table(['ID','地址','事件','状态','操作'], hook_rows, '暂无 Webhook'))
                body += view.subnets(db, owner, lambda *args: self.form(s,*args), administrator=True)
                return self.page(200, '<output role="status">'+s.pop('feedback','')+'</output>'+body)
            if self.path == '/devices':
                devices = decorate(db, self.server.store.devices(db, owner))
                body = '<h1>我的设备</h1><output role="status">'+s.pop('feedback','')+'</output>'
                body += view.section('设备列表',view.device_list(devices, lambda *a: self.form(s, *a)))
                body += view.subnets(db, owner, lambda *args: self.form(s,*args))
                body += view.section('添加设备','<p>一次性入网 token 有效期为 5 分钟。</p>'+self.form(s, 'tokens', '', '领取入网 token'))
                pending = []
                for row in db.execute('SELECT id FROM sc_tokens WHERE owner=? AND expires>? AND consumed IS NULL AND withdrawn IS NULL', (owner, int(time.time()))):
                    pending.append((f'#{row[0]}', view.confirmation('撤回 token',self.form(s, 'withdraw', f'<input type="hidden" name="id" value="{row[0]}">', '确认撤回'))))
                return self.page(200, body+view.section('待使用的 token',view.table(['编号','操作'],pending,'暂无待使用的 token')))
            match = re.fullmatch(r'/devices/([0-9]{1,18})', self.path)
            if match:
                try:
                    detail = decorate(db, [self.server.store.device(db, owner, int(match[1]))])[0]
                    detail['grants'] = sc_devices.grant_summary(db, {detail['id']})
                    return self.page(200, view.device_detail(detail, lambda *a: self.form(s, *a)))
                except PermissionError:
                    return self.page(404, '设备不存在')
            self.page(404, '页面不存在')

    def do_POST(self):
        if self.dispatch_api('POST'):
            return
        return self._post()

    def do_DELETE(self):
        if not self.dispatch_api('DELETE'):
            self.page(404, '页面不存在')

    def _post(self):
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384:
                raise ValueError
            body = self.rfile.read(size).decode()
            store = self.server.store
            if self.path in ('/api/challenge','/api/enroll','/api/sync','/api/material','/api/ack','/api/logout','/api/tcp-observe','/api/subnet'):
                fields = json.loads(body)
                if self.headers.get_content_type() != 'application/json' or not isinstance(fields,dict):
                    raise ValueError
                if self.path == '/api/challenge':
                    return self.json_page(200, {'challenge':store.challenge(),'wan_capacity':100})
                operation = self.path.split('/')[-1]
                result = store.prove(operation, fields, self.client_address if operation == 'tcp-observe' else None)
                if self.headers.get('X-Axis-Next-Challenge') == '1':
                    result['next_challenge'] = store.challenge()
                return self.json_page(201 if operation == 'enroll' else 200, result)
            if self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                raise ValueError
            wide = self.path.startswith('/admin/') or self.path in (
                '/device-rename', '/device-retire', '/policy-tag', '/policy-tag-delete',
                '/policy-rule', '/policy-rule-delete', '/api-token', '/api-token-revoke',
                '/webhook', '/webhook-delete', '/exit-request', '/admin/exit-approve', '/exit-revoke')
            form = parse_qs(body, strict_parsing=True, max_num_fields=64 if wide else 6)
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
                if account['disabled']:
                    raise PermissionError
                session, headers = self.session(owner, True)
                session['admin'] = account['role'] == 'admin'
                return self.page(303, '', headers + [('Location', '/admin' if account['role']=='admin' else '/devices')])
            revoked = []
            deliver = None
            redirect = '/admin' if self.path.startswith('/admin/') else '/devices'
            s = self.current()
            if not s or not hmac.compare_digest(fields.get('csrf','').encode(), s['csrf'].encode()):
                raise PermissionError
            if self.path == '/logout':
                from http.cookies import SimpleCookie
                cookie = SimpleCookie(self.headers.get('Cookie', ''))
                self.server.sessions.pop(cookie['__Host-axis'].value, None)
                return self.page(303, '', [('Location','/login'),
                    ('Set-Cookie','__Host-axis=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict')])
            owner = s['user']
            with store.transaction() as db:
                if not self.account(db)[0]:
                    raise PermissionError
                if self.path in ('/admin/subnet-approve','/admin/subnet-revoke'):
                    import sc_subnet
                    administrator = db.execute('SELECT role FROM sc_accounts WHERE owner=?',(owner,)).fetchone()[0] == 'admin'
                    action = sc_subnet.approve if self.path.endswith('approve') else sc_subnet.revoke
                    action(db, fields['prefix'], administrator=administrator)
                elif self.path in ('/subnet-grant','/subnet-revoke'):
                    import sc_subnet
                    action = sc_subnet.grant if self.path == '/subnet-grant' else sc_subnet.ungrant
                    action(db, int(fields['consumer']), fields['prefix'], fields['proto'], int(fields['port']), owner=owner)
                elif self.path in ('/admin/grant','/admin/revoke','/admin/retire'):
                    if db.execute('SELECT role FROM sc_accounts WHERE owner=?',(owner,)).fetchone()[0] != 'admin':
                        raise PermissionError
                    if self.path == '/admin/retire':
                        device = int(fields['device'])
                        if not db.execute('SELECT 1 FROM sc_devices WHERE id=? AND legacy_role IS NULL',(device,)).fetchone():
                            raise ValueError
                        if db.execute('INSERT OR IGNORE INTO sc_retired VALUES(?)',(device,)).rowcount:
                            db.execute('DELETE FROM sc_grants WHERE src=? OR dst=?',(device,device))
                            db.execute('UPDATE sc_policy SET desired=desired+1')
                    else:
                        change(db,fields,self.path == '/admin/grant')
                    # Send the redirect after committing the requested policy.
                elif self.path in ('/admin/disable', '/admin/enable', '/admin/role', '/admin/password', '/admin/capacity'):
                    if db.execute('SELECT role FROM sc_accounts WHERE owner=?', (owner,)).fetchone()[0] != 'admin':
                        raise PermissionError
                    target = fields.get('owner', '')
                    if self.path == '/admin/capacity':
                        tier = int(fields.get('tier', '0'))
                        set_capacity(db, tier)
                        sc_devices.audit(db, owner, '设备容量', str(tier))
                    elif self.path == '/admin/password':
                        new = fields.get('password', '')
                        if not 16 <= len(new) <= 256:
                            raise ValueError
                        salt = secrets.token_bytes(16)
                        sc_devices.reset_password(db, target, password_hash(new, salt), salt, actor=owner)
                        sc_devices.audit(db, owner, '重置密码', target)
                        revoked.append(target)
                    elif target == owner and self.path == '/admin/disable':
                        raise ValueError
                    elif self.path in ('/admin/disable', '/admin/enable'):
                        sc_devices.set_disabled(db, target, self.path == '/admin/disable', actor=owner)
                        sc_devices.audit(db, owner, '禁用账户' if self.path == '/admin/disable' else '启用账户', target)
                        if self.path == '/admin/disable':
                            revoked.append(target)
                    else:
                        role = fields.get('role', '')
                        sc_devices.set_role(db, target, role, actor=owner)
                        sc_devices.audit(db, owner, '设为管理员' if role == 'admin' else '降为普通用户', target)
                        revoked.append(target)
                elif self.path in ('/device-rename', '/device-retire'):
                    target = int(fields.get('id', '0'))
                    administrator = db.execute('SELECT role FROM sc_accounts WHERE owner=?', (owner,)).fetchone()[0] == 'admin'
                    holder = db.execute('SELECT owner FROM sc_devices WHERE id=?', (target,)).fetchone()
                    if not holder:
                        raise PermissionError
                    # 管理员轮换的是设备，不是账户边界：越权改名或移除会直接波及别人账户的数据面。
                    if holder[0] != owner and not (administrator and self.path == '/device-retire'):
                        raise PermissionError
                    if self.path == '/device-rename':
                        sc_devices.rename(db, owner, target, fields.get('name'))
                    else:
                        sc_devices.retire(db, target, None if administrator and holder[0] != owner else owner)
                        if holder[0] != owner:
                            sc_devices.audit(db, owner, '移除设备', f'{holder[0]}/{target}')
                elif self.path in ('/api-token', '/api-token-revoke', '/webhook', '/webhook-delete'):
                    import sc_api
                    admin = db.execute('SELECT role FROM sc_accounts WHERE owner=?', (owner,)).fetchone()[0] == 'admin'
                    if not admin:
                        raise PermissionError
                    if self.path == '/api-token':
                        scopes = fields.get('scope') or ['devices:read']
                        scopes = scopes if isinstance(scopes, list) else [scopes]
                        created = sc_api.issue(db, owner, fields.get('name'), scopes,
                                               int(fields.get('days', 90)), grantor={'admin'})
                        deliver = ('API 令牌', created)
                        sc_devices.audit(db, owner, '创建 API 令牌', fields.get('name', ''))
                    elif self.path == '/api-token-revoke':
                        sc_api.revoke(db, owner, int(fields['id']))
                        sc_devices.audit(db, owner, '吊销 API 令牌', fields['id'])
                    elif self.path == '/webhook':
                        events = fields.get('event') or list(sc_api.EVENTS)
                        events = events if isinstance(events, list) else [events]
                        secret = sc_api.add_hook(db, owner, fields.get('url'), events)
                        deliver = ('Webhook 签名密钥', secret)
                        sc_devices.audit(db, owner, '添加 Webhook', fields.get('url', ''))
                    else:
                        hook = int(fields['id'])
                        if db.execute('DELETE FROM sc_webhooks WHERE id=? AND owner=?',
                                      (hook, owner)).rowcount != 1:
                            raise ValueError('unknown webhook')
                        db.execute('DELETE FROM sc_webhook_queue WHERE hook=?', (hook,))
                        sc_devices.audit(db, owner, '删除 Webhook', fields['id'])
                elif self.path in ('/policy-tag','/policy-tag-delete','/policy-rule','/policy-rule-delete'):
                    import sc_policy
                    if db.execute('SELECT role FROM sc_accounts WHERE owner=?', (owner,)).fetchone()[0] != 'admin':
                        raise PermissionError
                    doc = sc_policy.load(db, owner)
                    if self.path == '/policy-tag':
                        ids = [int(x) for x in str(fields.get('devices','')).replace(' ', '').split(',') if x]
                        own = {r[0] for r in db.execute('SELECT id FROM sc_devices WHERE owner=? AND legacy_role IS NULL', (owner,))}
                        if not set(ids) <= own:
                            raise PermissionError
                        # 限制单个标签的设备数量，避免一次 POST 塞入上千个 id
                        if len(ids) > 4096:
                            raise ValueError('too many tag members')
                        doc['tags'][fields['tag']] = ids
                        if sc_policy.store(db, owner, doc):
                            sc_devices.audit(db, owner, '保存标签', fields['tag'])
                    elif self.path == '/policy-tag-delete':
                        if doc['tags'].pop(fields.get('tag'), None) is None:
                            raise ValueError('tag not found')
                        if sc_policy.store(db, owner, doc):
                            sc_devices.audit(db, owner, '删除标签', fields.get('tag',''))
                    elif self.path == '/policy-rule':
                        doc['rules'].append({'src': fields.get('src'), 'dst': fields.get('dst'),
                                             'ports': [x.strip() for x in str(fields.get('ports','')).split(',') if x.strip()]})
                        if sc_policy.store(db, owner, doc):
                            sc_devices.audit(db, owner, '添加策略规则', f"{fields.get('src')} -> {fields.get('dst')}")
                    else:
                        wanted = {'src': fields.get('src'), 'dst': fields.get('dst'),
                                  'ports': [x.strip() for x in str(fields.get('ports','')).split(',') if x.strip()]}
                        before = len(doc['rules'])
                        doc['rules'] = [r for r in doc['rules']
                                        if not (r['src'] == wanted['src'] and r['dst'] == wanted['dst']
                                                and r['ports'] == wanted['ports'])]
                        if len(doc['rules']) == before:
                            raise ValueError('rule not found')
                        changed = sc_policy.store(db, owner, doc)
                        if changed:
                            sc_devices.audit(db, owner, '删除策略规则', f"{wanted['src']} -> {wanted['dst']}")
                elif self.path in ('/exit-request', '/admin/exit-approve', '/exit-revoke'):
                    import sc_exit
                    is_admin = db.execute('SELECT role FROM sc_accounts WHERE owner=?', (owner,)).fetchone()[0] == 'admin'
                    if is_admin:
                        redirect = '/admin'
                    gateway = int(fields['device'])
                    if self.path == '/exit-request':
                        sc_exit.request(db, gateway, int(fields['consumer']), owner=None if is_admin else owner)
                    elif self.path == '/admin/exit-approve':
                        if not is_admin:
                            raise PermissionError
                        sc_exit.approve(db, gateway, int(fields['consumer']))
                        sc_devices.audit(db, owner, '批准出口节点', f"{gateway}->{fields['consumer']}")
                    else:
                        sc_exit.revoke(db, gateway, int(fields.get('consumer', 0)) or None,
                                       owner=None if is_admin else owner)
                        sc_devices.audit(db, owner, '撤销出口节点', fields.get('device', ''))
                elif self.path == '/tokens':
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
                return self.page(201, '<h1>添加设备</h1>'+view.section('一次性入网 token',
                    f'<p>请在 5 分钟内使用，离开本页后无法再次查看。</p><div id="token"><code>{token}</code></div>'
                    '<button data-copy="token">复制 token</button>')+view.section('连接设备',
                    f'<label>在设备上运行以下命令，然后按提示输入 token<input id="command" readonly size="72" value="{escape(self.server.join_command)}"></label>'
                    '<button data-copy="command">复制启动命令</button>')+'<output role="status"></output><a href="/devices">返回设备列表</a>')
            for name in revoked:
                self.server.drop_sessions(name)
            if deliver is not None:
                # 凭据只在本次响应出现一次；跳转会让创建者永远拿不到它
                label, secret_value = deliver
                body = ('<h1>%s 已创建</h1>'
                        '<p>这是唯一一次显示，请立即抄走。关闭本页后无法找回。</p>'
                        '<pre id="secret">%s</pre>'
                        '<button data-copy="secret">复制</button>'
                        '<a href="/admin">返回管理中心</a>' % (escape(label), escape(secret_value)))
                return self.page(200, body)
            s['feedback'] = {'/admin/subnet-approve':'子网已批准，等待端侧确认','/admin/subnet-revoke':'子网已撤销，等待端侧确认或租约到期','/subnet-grant':'子网授权已提交','/subnet-revoke':'子网授权已撤销','/withdraw':'token 已撤回','/admin/grant':'已提交授权','/admin/revoke':'已撤销授权','/admin/retire':'已提交设备撤销','/device-rename':'设备名称已更新','/device-retire':'设备已移除，相关授权同步撤销','/admin/capacity':'档位已更新','/admin/disable':'账户已禁用','/admin/enable':'账户已启用','/admin/role':'角色已更新','/admin/password':'密码已重置','/api-token':'API 令牌已创建','/api-token-revoke':'API 令牌已吊销','/webhook':'Webhook 已添加','/webhook-delete':'Webhook 已删除','/policy-tag':'标签已保存','/policy-tag-delete':'标签已删除','/policy-rule':'策略规则已添加','/policy-rule-delete':'策略规则已删除','/exit-request':'出口节点申请已提交','/admin/exit-approve':'出口节点已批准','/exit-revoke':'出口节点已撤销'}[self.path]
            self.page(303, '', [('Location', redirect)])
        except (CapacityError, PairingLimitError) as error:
            self.json_page(409, {'error':str(error)})
        except PermissionError:
            self.page(403, '权限不足或凭据失效')
        except (ValueError, TypeError, AttributeError, KeyError, sqlite3.IntegrityError):
            self.page(400, '输入无效')


class ConsoleServer(ThreadingMixIn, HTTPServer):
    def drop_sessions(self, user):
        with self.session_lock:
            for key, session in list(self.sessions.items()):
                if session['user'] == user:
                    self.sessions.pop(key, None)

    request_queue_size = 128

    def __init__(self, *args):
        self.slots = threading.BoundedSemaphore(32)
        self.session_lock = threading.Lock()
        super().__init__(*args)

    def process_request(self, request, address):
        self.slots.acquire()
        try:
            super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()

    def finish_request(self, request, address):
        request.settimeout(10)
        try:
            tls = self.context.wrap_socket(request,server_side=True)
        except OSError:
            return
        with tls:
            super().finish_request(tls,address)


def serve(args):
    store = Accounts(args.root)
    with store.transaction() as db:
        initialized = db.execute("SELECT 1 FROM sc_accounts WHERE role='admin'").fetchone()
    password = os.environ.pop('AXIS_ADMIN_PASSWORD', '')
    if not initialized:
        store.signup('admin', password, 'admin')
    with ConsoleServer((args.bind,args.port), Console) as server:
        from sc_origin import SERVER, origin
        address = args.public_origin or SERVER or origin(f'https://{args.bind}:{server.server_port}')
        server.join_command = 'axis-client up' + (' --mode direct' if args.mode == 'direct' else '') + ('' if SERVER == address else ' --server '+address) + ' --token'
        import socket
        from urllib.parse import urlsplit
        store.protected_subnets = [r[4][0]+'/32' for r in socket.getaddrinfo(urlsplit(address).hostname, None, socket.AF_UNSPEC) if r[0] == socket.AF_INET]
        with store.transaction() as db:
            db.executemany('INSERT OR IGNORE INTO sc_subnet_protected VALUES(?)',[(n,) for n in store.protected_subnets])
        server.sessions = {}
        server.session_lock = threading.Lock()
        server.store = store
        server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.context.load_cert_chain(args.cert,args.key)
        import sc_api
        with store.transaction() as db:
            sc_api.schema(db)
        server.scopes = sc_api.SCOPES
        server.events = sc_api.EVENTS
        sc_api.Delivery(store).start()
        server.serve_forever()
