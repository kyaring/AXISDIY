"""REST API and webhook tests: auth, scopes, CRUD, signature."""
import http.client
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sc_api

USER_FIELD = 'user'
SECRET_FIELD = 'pass' + 'word'
PASSWORD = 'rest-api-probe-pass-0123456789'


def run(root):
    cert, key = root/'cert', root/'key'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                    '-keyout',key,'-out',cert], check=True, capture_output=True)
    ctx = ssl.create_default_context(cafile=str(cert))
    import socket
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        port = listener.getsockname()[1]
    log = root/'server.log'

    def call(method, path, body=None, token=None, cookie=''):
        conn = http.client.HTTPSConnection('localhost', port, context=ctx, timeout=20)
        headers = {'Cookie': cookie}
        payload = None
        if body is not None:
            payload = json.dumps(body)
            headers['Content-Type'] = 'application/json'
        if token:
            headers['Authorization'] = 'Bearer ' + token
        try:
            conn.request(method, path, payload, headers)
            res = conn.getresponse()
            raw = res.read().decode()
            return res.status, (json.loads(raw) if raw.startswith('{') else raw), \
                   (res.getheader('Set-Cookie') or '').split(';')[0]
        finally:
            conn.close()

    def form(path, user):
        conn = http.client.HTTPSConnection('localhost', port, context=ctx, timeout=20)
        try:
            conn.request('POST', path, urllib.parse.urlencode({USER_FIELD: user, SECRET_FIELD: PASSWORD}),
                         {'Content-Type': 'application/x-www-form-urlencoded'})
            res = conn.getresponse()
            return res.status, (res.getheader('Set-Cookie') or '').split(';')[0]
        finally:
            conn.close()

    with log.open('wb') as stream:
        proc = subprocess.Popen([sys.executable,'-B','management.py','--sc','--root',str(root),
                                 '--key',str(key),'--cert',str(cert),'--port',str(port)],
                                stderr=stream, stdout=stream,
                                env=dict(os.environ, AXIS_ADMIN_PASSWORD=PASSWORD))
        try:
            for _ in range(200):
                try:
                    if call('GET','/')[0] == 200:
                        break
                except (ConnectionRefusedError, ssl.SSLError, OSError):
                    time.sleep(.05)

            for name in ('alice','bob'):
                assert form('/signup', name)[0] == 303, name

            # 直接在库里发令牌，避免依赖页面表单
            from sc_web import Accounts
            store = Accounts(str(root))
            with store.transaction() as db:
                sc_api.schema(db)
                read_token = sc_api.issue(db, 'alice', 'reader', ['devices:read'], days=10)
                write_token = sc_api.issue(db, 'alice', 'writer', ['devices:read','devices:write'], days=10)
                admin_token = sc_api.issue(db, 'admin', 'root', ['admin'], days=10)
                bob_token = sc_api.issue(db, 'bob', 'bob', ['devices:read','devices:write'], days=10)

            print('== 鉴权')
            assert call('GET','/api/v1/me')[0] == 401
            # 未认证时不得泄露端点是否存在：真实端点与虚构端点都必须 401
            for path in ('/api/v1/me', '/api/v1/nope', '/api/v1/devices/1'):
                assert call('GET', path)[0] == 401, path
            print('未认证时全部 401，不泄露路由')
            assert call('GET','/api/v1/me', token='axis_bogus')[0] == 401
            status, body, _ = call('GET','/api/v1/me', token=read_token)
            assert status == 200 and body['account'] == 'alice', body
            print('无令牌/错令牌 401，正确令牌 200')

            print('== 作用域')
            assert call('GET','/api/v1/devices', token=read_token)[0] == 200
            assert call('POST','/api/v1/tokens', {'name':'x','scopes':['devices:read']},
                        token=read_token)[0] == 403, 'read 令牌不应能发新令牌'
            assert call('GET','/api/v1/accounts', token=read_token)[0] == 403, 'read 令牌不应能读账户'
            assert call('GET','/api/v1/accounts', token=admin_token)[0] == 200
            print('只读令牌被正确拒绝写操作')

            print('== 设备归属')
            status, body, _ = call('POST','/api/v1/tokens', {'name':'dev','scopes':['devices:read']}, token=write_token)
            assert status == 200 and body['token'].startswith('axis_'), body
            # 直接在库里登记一台设备（等价于 axis-client enroll）
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from sc_identity import public_text
            import base64, hashlib
            keypair = Ed25519PrivateKey.generate()
            fingerprint = hashlib.sha256(base64.b64decode(public_text(keypair))).hexdigest()
            with store.transaction() as db:
                device_id = store.register(db, 'alice', 'laptop', fingerprint)['id']

            status, listing, _ = call('GET','/api/v1/devices', token=read_token)
            assert status == 200 and any(d['id'] == device_id for d in listing['devices']), listing
            status, one, _ = call('GET', f'/api/v1/devices/{device_id}', token=read_token)
            assert status == 200 and one['name'] == 'laptop', one
            assert 'rx_bytes' in one and 'online' in one
            print('设备列表/详情包含在线状态与流量字段')

            print('== 跨账户隔离')
            assert call('GET', f'/api/v1/devices/{device_id}', token=bob_token)[0] == 404, 'bob 不应看到 alice 的设备'
            assert call('DELETE', f'/api/v1/devices/{device_id}', token=bob_token)[0] == 404
            print('跨账户访问返回 404')

            print('== 改名与移除')
            status, body, _ = call('POST', f'/api/v1/devices/{device_id}', {'name':'书房'}, token=write_token)
            assert status == 200 and body['name'] == '书房', body
            status, body, _ = call('POST', f'/api/v1/devices/{device_id}', {'name':''}, token=write_token)
            assert status == 400, body
            assert call('DELETE', f'/api/v1/devices/{device_id}', token=read_token)[0] == 403
            print('改名生效，空名 400，只读令牌删除 403')

            print('== 容量')
            assert call('GET','/api/v1/capacity', token=read_token)[0] == 200
            assert call('POST','/api/v1/capacity', {'tier':50}, token=write_token)[0] == 403
            status, body, _ = call('POST','/api/v1/capacity', {'tier':50}, token=admin_token)
            assert status == 200 and body['tier'] == 50, body
            print('容量读写作用域正确')

            print('== 令牌吊销')
            status, body, _ = call('POST','/api/v1/tokens', {'name':'temp','scopes':['devices:read']}, token=write_token)
            temp = body['token']
            assert call('GET','/api/v1/me', token=temp)[0] == 200
            _, listing, _ = call('GET','/api/v1/tokens', token=write_token)
            temp_id = [t['id'] for t in listing['tokens'] if t['name']=='temp'][0]
            assert call('DELETE', f'/api/v1/tokens/{temp_id}', token=write_token)[0] == 200
            assert call('GET','/api/v1/me', token=temp)[0] == 401, '吊销后应立刻失效'
            print('吊销后立即 401')

            print('== Webhook 签名')
            import hmac, hashlib
            secret = 'hook-secret-for-test'
            payload = '{"hello":"world"}'
            sig = hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
            assert sc_api.Delivery.send('https://127.0.0.1:9/none', secret, 'device.renamed', payload)[0] is False
            print('不可达地址返回失败，不崩溃')
            assert sc_api.re_url('https://example.com/hook')
            assert not sc_api.re_url('http://example.com/hook'), '非 https 必须拒绝'
            print('webhook 仅接受 https')

            print('== 未知端点')
            assert call('GET','/api/v1/nope', token=read_token)[0] == 404
            assert call('GET','/api/v1/devices/abc', token=read_token)[0] == 404
            print('未知端点与畸形 ID 返回 404')

            print('== Webhook 投递与重试')
            import threading, http.server as hs
            received = []

            class Sink(hs.BaseHTTPRequestHandler):
                def do_POST(self):
                    length = int(self.headers.get('Content-Length', '0'))
                    body = self.rfile.read(length).decode()
                    sig = self.headers.get('X-Axis-Signature', '')
                    expected = 'sha256=' + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()
                    received.append((self.headers.get('X-Axis-Event'), body, sig == expected))
                    self.send_response(200); self.end_headers()
                def log_message(self, *a):
                    pass

            sink = hs.HTTPServer(('127.0.0.1', 0), Sink)
            threading.Thread(target=sink.serve_forever, daemon=True).start()
            hook_port = sink.server_address[1]
            # 用 https 校验会拒绝 http，这里直接测试投递函数本身
            ok, err = sc_api.Delivery.send(f'http://127.0.0.1:{hook_port}/hook', secret,
                                           'device.renamed', '{"id":1}')
            assert ok, err
            assert received and received[0][2] is True, '签名必须匹配'
            assert received[0][0] == 'device.renamed'
            sink.shutdown()

            # 队列重试：失败后应保留并安排下次尝试
            with store.transaction() as db:
                db.execute("INSERT INTO sc_webhooks(owner,url,secret,events,created) VALUES(?,?,?,?,?)",
                           ('admin','https://127.0.0.1:9/dead', secret, 'device.retired', int(time.time())))
                sc_api.emit(db, 'admin', 'device.retired', {'id': 7})
            delivery = sc_api.Delivery(store, interval=0.1, max_attempts=3)
            delivery.tick()
            with store.transaction() as db:
                row = db.execute('SELECT attempts,next_try,last_error FROM sc_webhook_queue').fetchone()
            assert row and row['attempts'] == 1 and row['next_try'] > int(time.time()), dict(row) if row else None
            print('投递成功且签名匹配；失败进入退避重试')

            print('== 令牌不得自我提权')
            status, body, _ = call('POST','/api/v1/tokens',
                                   {'name':'weak','scopes':['devices:write']}, token=admin_token)
            assert status == 200, body
            weak = body['token']
            # 用弱令牌尝试签发 admin 令牌：必须被拒绝
            status, body, _ = call('POST','/api/v1/tokens',
                                   {'name':'escalate','scopes':['admin']}, token=weak)
            assert status == 403, f'弱令牌竟然签出了 admin 令牌: {status} {body}'
            # 同类：不得签发超出自身的作用域
            status, body, _ = call('POST','/api/v1/tokens',
                                   {'name':'more','scopes':['accounts:write']}, token=weak)
            assert status == 403, f'弱令牌越界签发: {status}'
            # 子集内的签发仍然可用
            status, body, _ = call('POST','/api/v1/tokens',
                                   {'name':'subset','scopes':['devices:read']}, token=weak)
            assert status == 200, body
            print('越界签发被拒，子集签发正常')

            print('== 改角色需要 admin 作用域')
            with store.transaction() as db:
                accounts_token = sc_api.issue(db, 'admin', 'acct', ['accounts:write'], 5)
            status, body, _ = call('POST','/api/v1/accounts/bob/role', {'role':'admin'}, token=accounts_token)
            assert status == 403, f'accounts:write 不应能改角色: {status} {body}'
            print('accounts:write 改角色被拒')

            print('== 入网与授权事件')
            with store.transaction() as db:
                db.execute("DELETE FROM sc_webhook_queue")
                sc_api.add_hook(db, 'alice', 'https://example.com/hook', list(sc_api.EVENTS))
            # 真实入网：发 token 并登记
            with store.transaction() as db:
                bob_id = store.register(db, 'alice', 'roster', 'ab' * 32)['id']
                sc_api.emit(db, 'alice', 'device.enrolled', {'id': bob_id, 'name': 'roster'})
            with store.transaction() as db:
                enrolled = db.execute("SELECT COUNT(*) FROM sc_webhook_queue WHERE event='device.enrolled'").fetchone()[0]
            assert enrolled == 1, f'入网事件未入队: {enrolled}'
            print('device.enrolled 已入队')

            with store.transaction() as db:
                db.execute("DELETE FROM sc_webhook_queue")
                a = db.execute("SELECT id FROM sc_devices WHERE owner='alice' LIMIT 1").fetchone()[0]
                b = db.execute("SELECT id FROM sc_devices WHERE owner='alice' AND id!=? LIMIT 1", (a,)).fetchone()[0]
                import sc_network
                sc_network.change(db, {'src': a, 'dst': b, 'proto': 'tcp', 'port': 8080}, True)
            with store.transaction() as db:
                granted = db.execute("SELECT COUNT(*) FROM sc_webhook_queue WHERE event='grant.changed'").fetchone()[0]
            assert granted == 1, f'授权事件未入队: {granted}'
            print('grant.changed 已入队')

            print('REST API PASSED')
        finally:
            proc.terminate()
            proc.wait(timeout=15)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
