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

from sc_web import Accounts, digest


def run(root):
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
            public = base64.b64encode(bytes(range(32))).decode()
            def redeem(t):
                return request('/api/enroll',dict(token=t,name='alice-only',public_key=public),api=True)
            token = issue()
            with concurrent.futures.ThreadPoolExecutor(4) as pool:
                results = list(pool.map(redeem,[token]*4))
            assert sorted(r[0] for r in results)==[201,403,403,403]
            device = json.loads(next(r[1] for r in results if r[0]==201))
            assert device['owner']=='alice'
            path = '/devices/'+str(device['id'])
            assert request(path,cookie=a)[0]==200 and request(path,cookie=b)[0]==404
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
                try:
                    store.redeem(race,'race',base64.b64encode(bytes([i])*32).decode())
                    return 1
                except PermissionError:
                    return 0
            with concurrent.futures.ThreadPoolExecutor(8) as pool:
                assert sum(pool.map(compete,range(8)))==1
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
