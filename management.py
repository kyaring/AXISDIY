"""AXIS HTTPS management console. Run management.py --help."""
import argparse
import base64
import binascii
import hashlib
import hmac
import html
import json
import logging
import os
import secrets
import sqlite3
import ssl
import time
from contextlib import closing
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs


def digest(value):
    return hashlib.sha256(value.encode()).digest()


def show(value):
    return "<pre>" + html.escape(json.dumps(value, ensure_ascii=False, indent=2)) + "</pre>"


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def page(self, status, body, extra=()):
        data = ('<!doctype html><html lang="zh"><meta charset="utf-8"><title>AXIS 管理</title>'
                '<main><h1>AXIS 管理</h1>' + body + '</main></html>').encode()
        self.send_response(status)
        for key, value in extra:
            self.send_header(key, value)
        for key, value in [('Content-Type', 'text/html; charset=utf-8'), ('Cache-Control', 'no-store'),
                           ('Content-Security-Policy', "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
                           ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'),
                           ('Content-Length', str(len(data)))]:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def identify(self):
        try:
            scheme, token = self.headers['Authorization'].split()
            user, password = base64.b64decode(token, validate=True).decode().split(':', 1)
            if (scheme.lower() == 'basic' and user in self.server.accounts
                    and hmac.compare_digest(digest(password), self.server.accounts[user])):
                return user
        except (AttributeError, ValueError, binascii.Error):
            pass
        self.page(401, '需要登录', [('WWW-Authenticate', 'Basic realm="AXIS", charset="UTF-8"')])

    def session(self, user, create):
        cookies = SimpleCookie()
        try:
            cookies.load(self.headers.get('Cookie', ''))
        except CookieError:
            pass
        item = cookies.get('__Host-axis')
        sessions = self.server.sessions
        now = time.monotonic()
        with self.server.session_lock:
            for key in list(sessions):
                if sessions[key]['expires'] <= now:
                    del sessions[key]
        key = item.value if item else ''
        item = sessions.get(key) if key else None
        if item and item['user'] == user:
            return item, []
        if not create:
            return None, []
        key = secrets.token_urlsafe(32)
        with self.server.session_lock:
            if len(sessions) >= 1024:
                del sessions[next(iter(sessions))]
            sessions[key] = dict(user=user, expires=now+1800, csrf=secrets.token_urlsafe(32))
            session = sessions[key]
        return session, [('Set-Cookie', f'__Host-axis={key}; Path=/; Max-Age=1800; Secure; HttpOnly; SameSite=Strict')]

    def form(self, session, action, fields, label):
        return (f'<form method="post" action="/{action}"><input type="hidden" name="csrf" '
                f'value="{session["csrf"]}">{fields}<button>{label}</button></form>')

    def do_GET(self):
        user = self.identify()
        if not user:
            return
        if self.path != '/':
            return self.page(404, '页面不存在')
        session, headers = self.session(user, True)
        try:
            state = self.server.control.state()
            audit = state.get('audit', state.get('events'))
            if audit is None:
                database = self.server.control.root / 'control.sqlite'
                if database.is_symlink():
                    raise ValueError('unsafe audit path')
                with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
                    db.row_factory = sqlite3.Row
                    audit = [dict(row) for row in db.execute(
                        'SELECT id, actor, op, node, version, result FROM audit ORDER BY id DESC LIMIT 200'
                    )]
            body = '<h2>状态</h2>' + show(state) + '<h2>审计</h2>' + show(audit)
        except Exception:
            logging.exception('state failed')
            return self.page(503, '读取状态失败')
        if user == 'admin':
            fields = ''.join(f'<label>{field}<input name="{field}" required></label>'
                             for field in ('name', 'address', 'endpoint', 'fingerprint'))
            fields += '<label>peers（每行一个）<textarea name="peers"></textarea></label>'
            body += '<h2>入网</h2>' + self.form(session, 'preview', fields, '预览')
            for action, label in [('retry', '重试'), ('revoke', '撤销')]:
                body += self.form(session, action, '<label>名称<input name="name" required></label>', label)
        self.page(200, body, headers)

    def do_POST(self):
        user = self.identify()
        if not user:
            return
        session, _ = self.session(user, False)
        if user != 'admin' or not session:
            return self.page(403, '权限不足或会话已过期')
        try:
            size = int(self.headers.get('Content-Length', '0'))
            if not 0 < size <= 16384 or self.headers.get_content_type() != 'application/x-www-form-urlencoded':
                raise ValueError
            form = parse_qs(self.rfile.read(size).decode(), keep_blank_values=True,
                            strict_parsing=True, max_num_fields=10)
            if any(len(values) != 1 for values in form.values()):
                raise ValueError
            fields = {k: v[0] for k, v in form.items()}
            if not hmac.compare_digest(fields.pop('csrf', '').encode(), session['csrf'].encode()):
                return self.page(403, 'CSRF 校验失败')
            control = self.server.control
            if self.path == '/preview':
                session.pop('pending', None)
                spec = {k: fields[k].strip() for k in ('name', 'address', 'endpoint', 'fingerprint')}
                spec['peers'] = [s.strip() for s in fields['peers'].splitlines() if s.strip()]
                result = control.preview(spec)
                nonce = secrets.token_urlsafe(32)
                session['pending'] = nonce, spec
                confirm = self.form(session, 'enroll', f'<input type="hidden" name="approval" value="{nonce}">', '批准入网')
                return self.page(200, '<h2>预览</h2>' + show(spec) + show(result) + confirm + '<a href="/">返回</a>')
            if self.path == '/enroll':
                pending = session.get('pending')
                if not pending or fields.get('approval') != pending[0]:
                    return self.page(409, '请重新预览')
                del session['pending']
                control.enroll(pending[1], user)
            elif self.path in ('/retry', '/revoke'):
                getattr(control, self.path[1:])(fields['name'].strip(), user)
            else:
                return self.page(404, '页面不存在')
        except (ValueError, KeyError):
            return self.page(400, '输入无效。<a href="/">返回</a>')
        except Exception:
            logging.exception('control operation failed')
            return self.page(503, '操作失败，请查看审计和服务日志。<a href="/">返回</a>')
        self.page(303, '', [('Location', '/')])


class Server(HTTPServer):
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(10)
        try:
            return self.context.wrap_socket(sock, server_side=True), addr
        except OSError:
            sock.close()
            raise


def main():
    parser = argparse.ArgumentParser()
    for option in ('root', 'cert', 'key'):
        parser.add_argument('--' + option, required=option=='root', type=Path)
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', default=8443, type=int)
    parser.add_argument('--sc', action='store_true', help='serve the S/C registration and device console')
    parser.add_argument('--sc-agent',action='store_true')
    parser.add_argument('--mode',choices=['legacy','direct'],default='legacy')
    parser.add_argument('--wan-capacity',type=int,choices=(20,50,100))
    parser.add_argument('--axis',type=Path)
    parser.add_argument('--network-state',type=Path)
    parser.add_argument('--endpoint')
    from sc_origin import origin
    parser.add_argument('--public-origin',type=origin)
    args = parser.parse_args()
    if args.wan_capacity is not None and not (args.sc and args.mode == 'direct'):
        parser.error('--wan-capacity requires --sc --mode direct')
    if args.sc or args.sc_agent:
        from sc_web import Accounts
        with Accounts(args.root).transaction() as db:
            if args.wan_capacity is not None:
                from sc_web import set_capacity
                set_capacity(db,args.wan_capacity)
            current = db.execute('SELECT mode FROM sc_mode WHERE id=1').fetchone()[0]
            if current != args.mode:
                if db.execute('SELECT 1 FROM sc_material LIMIT 1').fetchone():
                    if not (args.sc_agent and os.environ.get('AXIS_MIGRATE_DIRECT') == '1'):
                        parser.error('mode changes require AXIS_MIGRATE_DIRECT=1 for an existing network')
                db.execute('UPDATE sc_mode SET mode=? WHERE id=1',(args.mode,))
    if args.sc_agent:
        if not (args.axis and args.endpoint and args.network_state):
            parser.error('--sc-agent requires --axis, --endpoint and --network-state')
        if args.mode == 'direct':
            from sc_direct import worker
        else:
            from sc_network import worker
        os.umask(0o077)
        return worker(args.root,args.network_state,args.axis,args.endpoint)
    if not (args.cert and args.key):
        parser.error('HTTPS requires --cert and --key')
    if args.sc:
        from sc_web import serve
        return serve(args)
    passwords = [os.environ.pop('AXIS_' + role + '_PASSWORD', '') for role in ('ADMIN', 'READER')]
    if min(map(len, passwords)) < 16 or passwords[0] == passwords[1]:
        parser.error('set distinct AXIS_ADMIN_PASSWORD and AXIS_READER_PASSWORD of at least 16 characters')
    from control import Control
    with Server((args.bind, args.port), Handler) as server:
        server.accounts = dict(zip(('admin', 'reader'), map(digest, passwords)))
        passwords.clear()
        server.sessions = {}
        server.session_lock = threading.Lock()
        server.control = Control(args.root)
        server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.context.minimum_version = ssl.TLSVersion.TLSv1_2
        server.context.load_cert_chain(args.cert, args.key)
        server.serve_forever()


if __name__ == '__main__':
    main()
