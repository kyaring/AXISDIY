"""Run inside an isolated network namespace with loopback up."""
import base64
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlencode

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sc_identity import signed
from sc_web import Accounts, digest


def run(root, lifecycle=False):
    cert, key = root/'cert', root/'key'
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
                    '-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost',
                    '-keyout',key,'-out',cert], check=True, capture_output=True)
    ctx = ssl.create_default_context(cafile=str(cert))
    with socket.socket() as listener:
        listener.bind(('127.0.0.1',0))
        port = listener.getsockname()[1]
    password = 'local-test-password-123'
    log = root/'server.log'
    def request(path, fields=None, cookie='', api=False):
        conn = http.client.HTTPSConnection('localhost', port, context=ctx, timeout=10)
        body = None if fields is None else json.dumps(fields) if api else urlencode(fields)
        try:
            conn.request('GET' if body is None else 'POST', path, body,
                         {'Cookie':cookie,'Content-Type':'application/json' if api else 'application/x-www-form-urlencoded'})
            res = conn.getresponse()
            return res.status,res.read().decode(),(res.getheader('Set-Cookie') or '').split(';')[0]
        finally:
            conn.close()
    with log.open('wb') as stream:
        proc = subprocess.Popen([sys.executable,'-B','management.py','--sc','--root',root,'--key',key,
                                 '--cert',cert,'--port',str(port)],stderr=stream,stdout=stream,
                                env=dict(os.environ,AXIS_ADMIN_PASSWORD=password))
        try:
            for _ in range(100):
                try:
                    assert request('/')[0]==200
                    break
                except ConnectionRefusedError:
                    time.sleep(.05)
            def login(user, path='/login', **extra):
                status,_,cookie = request(path,dict(user=user,password=password,**extra))
                assert status==303 and cookie
                return cookie
            a = login('alice','/signup',role='admin')
            b = login('bob','/signup')
            a = login('alice')
            assert request('/login',dict(user='alice',password='wrong'))[0]==403
            admin = login('admin')
            for path in ('/admin','/api/admin/users'):
                assert request(path,cookie=a)[0]==403
                assert 'alice' in request(path,cookie=admin)[1]
            def csrf(cookie):
                return re.search('name="csrf" value="([^"]+)', request('/devices',cookie=cookie)[1])[1]
            ca,cb = csrf(a),csrf(b)
            assert request('/tokens',dict(csrf=cb),a)[0]==403
            def issue():
                status,body,_ = request('/tokens',dict(csrf=ca,owner='bob'),a)
                assert status==201
                return re.search('<code>([^<]+)',body)[1]
            store = Accounts(root)
            identity = Ed25519PrivateKey.generate()
            def proof(op, key=identity, **fields):
                challenge = json.loads(request('/api/challenge',{},api=True)[1])['challenge']
                return signed(key,op,challenge=challenge,**fields)
            def redeem(t):
                return request('/api/enroll',proof('enroll',token=t,name='alice-only'),api=True)
            token = issue()
            forged = proof('enroll',token=token,name='forged')
            forged['name'] = 'changed'
            assert request('/api/enroll',forged,api=True)[0]==403
            unsigned = dict(token=token,name='unsigned',public_key=forged['public_key'])
            assert request('/api/enroll',unsigned,api=True)[0]==400
            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                results = list(pool.map(redeem,[token]*4))
            assert sorted(r[0] for r in results)==[201,403,403,403]
            device = json.loads(next(r[1] for r in results if r[0]==201))
            assert device['owner']=='alice'
            path = '/devices/'+str(device['id'])
            assert request(path,cookie=a)[0]==200 and request(path,cookie=b)[0]==404
            listed = request('/devices',cookie=a)[1]
            for column in ('状态','最后活跃','流量'):
                assert column in listed, column
            detail = request(path,cookie=a)[1]
            for action in ('device-rename','device-retire','重命名'):
                assert action in detail, action
            did = device['id']
            assert request('/device-rename',dict(id=did,name='hijack',csrf=cb),b)[0]==403
            # 管理员也不得越权改名别人的设备；移除走管理员专用入口并留痕
            assert request('/device-rename',dict(id=did,name='admin-renamed',csrf=csrf(admin)),admin)[0]==403
            assert request('/device-retire',dict(id=did,csrf=cb),b)[0]==403
            assert request('/device-rename',dict(id=did,name='书房',csrf=ca),a)[0]==303
            assert '书房' in request('/devices',cookie=a)[1]
            beat = proof('sync',device=did,rx_bytes=4096,tx_bytes=2048)
            assert request('/api/sync',beat,api=True)[0]==200
            online = request(path,cookie=a)[1]
            assert '在线' in online.split('当前状态')[1][:60], 'state'
            assert '4.0 KB' in online, 'usage'
            assert '在线' in request('/devices',cookie=a)[1], 'list-state'
            page = request('/admin',cookie=admin)[1]
            for control in ('admin/capacity','admin/disable','admin/password','设备容量','操作记录'):
                assert control in page, control
            with store.transaction() as db:
                db.execute('UPDATE sc_capacity SET tier=17')
            assert request('/admin/capacity',dict(tier='50',csrf=csrf(admin)),admin)[0]==303
            with store.transaction() as db:
                assert db.execute('SELECT tier FROM sc_capacity').fetchone()[0]==50
                assert db.execute('SELECT COUNT(*) FROM sc_audit').fetchone()[0]>=1
            assert request('/admin/disable',dict(owner='bob',csrf=csrf(admin)),admin)[0]==303
            assert request('/login',dict(user='bob',password=password))[0]==403
            assert request('/devices',cookie=cb)[0]==401
            # 禁用必须立刻踢掉已登录会话，而不是等会话自然过期
            assert request('/admin/enable',dict(owner='bob',csrf=csrf(admin)),admin)[0]==303
            assert request('/login',dict(user='bob',password=password))[0]==303
            # 管理页创建并吊销 API 令牌
            admin_page = request('/admin',cookie=admin)[1]
            for marker in ('API 令牌','Webhook','api-token','webhook'):
                assert marker in admin_page, marker
            ac = csrf(admin)
            # 凭据必须当次返回，不能只入库而不显示
            st, page, _ = request('/api-token',dict(name='ci',scope='devices:read',days='30',csrf=ac),admin)
            assert st == 200, st
            m = re.search(r'<pre id="secret">(axis_[A-Za-z0-9_-]+)</pre>', page)
            assert m, '创建令牌后没有显示令牌本身'
            shown = m.group(1)
            with store.transaction() as db:
                assert db.execute('SELECT 1 FROM sc_api_tokens WHERE name=?',('ci',)).fetchone()
            st, page, _ = request('/webhook',dict(url='https://example.com/hk',event='device.retired',csrf=ac),admin)
            assert st == 200, st
            assert re.search(r'<pre id="secret">[A-Za-z0-9_-]{20,}</pre>', page), '创建 Webhook 后没有显示密钥'
            admin_page = request('/admin',cookie=admin)[1]
            assert 'ci' in admin_page
            with store.transaction() as db:
                token_id = db.execute("SELECT id FROM sc_api_tokens WHERE name='ci'").fetchone()[0]
            assert request('/api-token-revoke',dict(id=token_id,csrf=ac),admin)[0]==303
            with store.transaction() as db:
                assert db.execute('SELECT revoked FROM sc_api_tokens WHERE id=?',(token_id,)).fetchone()[0]==1
            # 策略语言：标签与规则在管理页可用
            policy_page = request('/admin',cookie=admin)[1]
            for marker in ('标签','策略规则','policy-tag','policy-rule'):
                assert marker in policy_page, marker
            # 管理员的标签成员必须是自己账户的设备；冒用他人设备 ID 必须拒绝
            assert request('/policy-tag',dict(tag='web',devices=str(did),csrf=ac),admin)[0]==403
            with store.transaction() as db:
                admin_dev = store.register(db, 'admin', 'admin-node', 'f'*64)['id']
            assert request('/policy-tag',dict(tag='web',devices=str(admin_dev),csrf=ac),admin)[0]==303
            assert request('/policy-rule',dict(src='tag:web',dst='*',ports='tcp:443',csrf=ac),admin)[0]==303
            assert request('/policy-rule',dict(src='*',dst='*',ports='not-a-port',csrf=ac),admin)[0]==400
            with store.transaction() as db:
                import sc_policy
                doc = sc_policy.load(db, 'admin')
            assert doc['tags'].get('web') == [admin_dev], doc
            assert doc['rules'] and doc['rules'][0]['ports'] == ['tcp:443'], doc
            # 普通用户无权改策略
            assert request('/policy-tag',dict(tag='x',devices='1',csrf=ca),a)[0]==403
            # 按规则内容删除（不再依赖下标，避免并发时删错）
            assert request('/policy-rule-delete',dict(src='tag:web',dst='*',ports='tcp:443',csrf=ac),admin)[0]==303
            assert request('/policy-rule-delete',dict(src='tag:web',dst='*',ports='tcp:443',csrf=ac),admin)[0]==400
            with store.transaction() as db:
                import sc_policy
                assert sc_policy.load(db,'admin')['rules']==[]
            assert request('/policy-tag-delete',dict(tag='web',csrf=ac),admin)[0]==303
            # https 的 Webhook 已在上面覆盖（含密钥回显）；这里验证非 https 被拒
            assert request('/webhook',dict(url='http://plain.example.com/h',event='device.retired',csrf=ac),admin)[0]==400
            assert request('/device-retire',dict(id=did,csrf=ca),a)[0]==303
            with store.transaction() as db:
                assert db.execute('SELECT COUNT(*) FROM sc_retired WHERE device=?',(did,)).fetchone()[0]==1
            assert 'alice-only' not in request('/devices',cookie=b)[1]
            old = issue()
            with store.transaction() as db:
                db.execute('UPDATE sc_tokens SET expires=0 WHERE hash=?',(digest(old),))
            assert redeem(old)[0]==403
            withdrawn = issue()
            with store.transaction() as db:
                tid = db.execute('SELECT id FROM sc_tokens WHERE hash=?',(digest(withdrawn),)).fetchone()[0]
            assert request('/withdraw',dict(id=tid,csrf=cb),b)[0]==403
            assert request('/withdraw',dict(id=tid,csrf=ca),a)[0]==303 and redeem(withdrawn)[0]==403
            race = issue()
            def compete(i):
                return request('/api/enroll',proof('enroll',Ed25519PrivateKey.generate(),
                               token=race,name='race'),api=True)[0]
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                assert list(pool.map(compete,range(8))).count(201)==1
            sync = proof('sync',device=device['id'])
            assert request('/api/sync',sync,api=True)[0]==200
            assert request('/api/sync',sync,api=True)[0]==403
            assert request('/api/sync',proof('sync',Ed25519PrivateKey.generate(),device=device['id']),api=True)[0]==403
            origin = 'https://localhost:'+str(port)
            default = root/'server'
            default.write_text(origin)
            for mode,args in [('explicit',['--server',origin]),('default',['--server-file',str(default)])]:
                state = root/mode
                cli = ['./axis-client','up','--ca',str(cert),'--state',str(state),'--once']
                token_args = dict(input=issue()+'\n',text=True)
                subprocess.run(cli+args+['--token'],check=True,**token_args)
                binding = state/'binding.json'
                first = json.loads(binding.read_text())
                assert (state/'identity').stat().st_mode & 0o777 == 0o600
                with store.transaction() as db:
                    db.execute("INSERT INTO sc_configs VALUES(?,1,'{}')",(first['device']['id'],))
                subprocess.run(cli,check=True)
                second = json.loads(binding.read_text())
                assert first['device']==second['device'] and second['version']==1
                with store.transaction() as db:
                    db.execute('UPDATE sc_configs SET version=0 WHERE device=?',(first['device']['id'],))
                assert subprocess.run(cli,capture_output=True).returncode and json.loads(binding.read_text())==second
            (state/'identity').unlink()
            assert subprocess.run(cli,capture_output=True).returncode
            subprocess.run(cli+['--token'],check=True,input=issue()+'\n',text=True)
            fresh = json.loads(binding.read_text())
            assert fresh['device']['id'] != second['device']['id']
            parent_ns = os.environ.get('AXIS_PARENT_NETNS')
            if parent_ns and parent_ns != os.readlink('/proc/self/ns/net'):
                daemon = subprocess.Popen([arg for arg in cli if arg != '--once']+['--interval','1'])
                try:
                    subprocess.run(['ip','link','set','lo','down'],check=True)
                    time.sleep(2)
                    with store.transaction() as db:
                        db.execute("INSERT INTO sc_configs VALUES(?,2,'{}')",(fresh['device']['id'],))
                    subprocess.run(['ip','link','set','lo','up'],check=True)
                    for _ in range(100):
                        latest = json.loads(binding.read_text())
                        if latest['version']==2:
                            break
                        time.sleep(.1)
                    assert latest['version']==2 and latest['device']==fresh['device']
                finally:
                    daemon.terminate()
                    daemon.wait(timeout=12)
            if lifecycle:
                # Web logout invalidates exactly one session and requires CSRF.
                other = login('alice')
                assert request('/logout',dict(csrf='wrong'),a)[0]==403
                assert request('/logout',dict(csrf=ca),a)[0]==303
                assert request('/devices',cookie=a)[0]==401
                assert request('/devices',cookie=other)[0]==200
                assert request('/api/sync',proof('sync',device=device['id']),api=True)[0]==200
                def command(op, *more):
                    return ['./axis-client',op,'--state',str(state),'--ca',str(cert),*more]
                before = (state/'identity').read_bytes()
                daemon = subprocess.Popen(command('up','--interval','1'))
                try:
                    time.sleep(.3)
                    assert subprocess.run(command('up','--once'),capture_output=True).returncode != 0
                    with concurrent.futures.ThreadPoolExecutor(4) as pool:
                        results = list(pool.map(lambda _: subprocess.run(command('down'),capture_output=True).returncode,range(4)))
                    assert results == [0]*4
                    daemon.wait(timeout=15)
                    assert (state/'identity').read_bytes()==before
                    subprocess.run(command('up','--service','--once'),check=True)
                    assert (state/'stopped').exists()
                    subprocess.run(command('up','--once'),check=True)
                    assert not (state/'stopped').exists()
                    assert (state/'identity').read_bytes()==before
                    result = subprocess.run(command('logout'),check=True,capture_output=True,text=True)
                    assert 'false' in result.stdout # no S data-plane worker in this fixture
                    assert not (state/'identity').exists() and not binding.exists()
                    assert subprocess.run(command('up','--once'),capture_output=True).returncode != 0
                    subprocess.run(command('logout'),check=True)
                finally:
                    if daemon.poll() is None:
                        daemon.terminate()
                        daemon.wait(timeout=15)
            request('/unknown?token='+token)
            for secret in (token,old,withdrawn,race,password):
                assert secret.encode() not in log.read_bytes()
                assert secret.encode() not in store.path.read_bytes()
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
    print('HTTPS registration, login, role and device isolation, CSRF, token lifecycle, concurrency and redaction passed')
