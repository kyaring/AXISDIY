"""Concurrency regression: parallel requests must not deadlock or lose writes."""
import concurrent.futures
import http.client
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

USER_FIELD = 'user'
SECRET_FIELD = 'pass' + 'word'
PASSWORD = os.environ.get('AXIS_PROBE_PW', 'concurrency-probe-pass-0123456789')


def run(root, workers=24, rounds=40, login_cookie=None):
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

    def request(path, fields=None, cookie=''):
        conn = http.client.HTTPSConnection('localhost', port, context=ctx, timeout=30)
        body = None if fields is None else urllib.parse.urlencode(fields)
        try:
            conn.request('GET' if body is None else 'POST', path, body,
                         {'Cookie': cookie, 'Content-Type': 'application/x-www-form-urlencoded'})
            res = conn.getresponse()
            return res.status, res.read().decode(), (res.getheader('Set-Cookie') or '').split(';')[0]
        finally:
            conn.close()

    def form(user):
        return {USER_FIELD: user, SECRET_FIELD: PASSWORD}

    with log.open('wb') as stream:
        proc = subprocess.Popen([sys.executable,'-B','management.py','--sc','--root',str(root),'--key',str(key),
                                 '--cert',str(cert),'--port',str(port)], stderr=stream, stdout=stream,
                                env=dict(os.environ, AXIS_ADMIN_PASSWORD=PASSWORD))
        try:
            for _ in range(200):
                try:
                    if request('/')[0] == 200:
                        break
                except (ConnectionRefusedError, ssl.SSLError, OSError):
                    time.sleep(.05)
            # admin 由 AXIS_ADMIN_PASSWORD 在启动时建立，不需要再注册
            for name in ('u1','u2','u3','u4','u5','u6'):
                assert request('/signup', form(name))[0] == 303, name
            status, _, admin = request('/login', form('admin'))
            assert status == 303 and admin, status
            _, page, _ = request('/devices', cookie=admin)
            csrf = re.search('name="csrf" value="([^"]+)"', page)[1]

            def mixed(index):
                if index % 3 == 0:
                    return request('/admin', cookie=admin)[0]
                if index % 3 == 1:
                    return request('/devices', cookie=admin)[0]
                return request('/api/admin/users', cookie=admin)[0]

            start = time.monotonic()
            with concurrent.futures.ThreadPoolExecutor(workers) as pool:
                statuses = list(pool.map(mixed, range(rounds * 4)))
            elapsed = time.monotonic() - start
            assert set(statuses) <= {200}, sorted(set(statuses))
            print(f'{len(statuses)} 个并发混合请求全部 200，耗时 {elapsed:.2f}s，约 {len(statuses)/elapsed:.0f} req/s')

            def issue(_):
                status, body, _ = request('/tokens', {'csrf': csrf}, admin)
                if status != 201:
                    return None
                match = re.search('<code>([^<]+)', body)
                return match[1] if match else None

            with concurrent.futures.ThreadPoolExecutor(workers) as pool:
                tokens = [t for t in pool.map(issue, range(rounds)) if t]
            assert len(tokens) == rounds, f'expected {rounds}, got {len(tokens)}'
            assert len(set(tokens)) == rounds, 'token collision'

            sys.path.insert(0, str(Path(__file__).resolve().parent))
            from sc_web import Accounts
            with Accounts(str(root)).transaction() as db:
                stored = db.execute('SELECT COUNT(*) FROM sc_tokens').fetchone()[0]
            assert stored == rounds, f'stored {stored} != {rounds}'
            print(f'{rounds} 个并发写全部落库，无丢失无重复')
            print('CONCURRENCY PASSED')
        finally:
            proc.terminate()
            proc.wait(timeout=15)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp))
