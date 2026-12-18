"""Exercise management.py over verified HTTPS inside the disposable v13 lab."""
import base64
from contextlib import ExitStack
import hashlib
import html
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import subprocess
import sys
import time
from urllib.parse import urlencode

from test_node_lab import four_nodes


def main(axis):
    with four_nodes(axis) as (root, peers, probe), ExitStack() as cleanup:
        subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
        inventory = {p['name']: {'fingerprint': p['fingerprint']} for p in peers}
        (root / 'inventory.json').write_text(json.dumps({'nodes': inventory}))
        cert, key = root / 'cert.pem', root / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                        '-days', '1', '-subj', '/CN=localhost', '-addext',
                        'subjectAltName=IP:127.0.0.1', '-out', cert, '-keyout', key],
                       check=True, stderr=subprocess.DEVNULL)
        password = secrets.token_urlsafe()
        service = subprocess.Popen([sys.executable, '-B', Path(__file__).with_name('management.py'),
                                    '--root', root, '--cert', cert, '--key', key],
                                   env=dict(os.environ, AXIS_ADMIN_PASSWORD=password,
                                            AXIS_READER_PASSWORD=secrets.token_urlsafe()))
        cleanup.callback(service.wait)
        cleanup.callback(service.terminate)
        context = ssl.create_default_context(cafile=str(cert))
        token = base64.b64encode(f'admin:{password}'.encode()).decode()
        headers = {'Authorization': 'Basic ' + token}
        def request(path, form=None):
            conn = http.client.HTTPSConnection('127.0.0.1', 8443, context=context, timeout=90)
            try:
                data = urlencode(form) if form is not None else None
                conn.request('POST' if data else 'GET', path, data, headers)
                response = conn.getresponse()
                body = response.read().decode()
                expected = 303 if path in ('/enroll', '/revoke') else 200
                if response.status != expected:
                    raise RuntimeError(f'{path} returned {response.status}')
                cookie = response.getheader('Set-Cookie')
                if cookie:
                    headers['Cookie'] = cookie.split(';')[0]
                return body
            finally:
                conn.close()

        for _ in range(100):
            try:
                page = request('/')
                break
            except ConnectionRefusedError:
                if service.poll() is not None:
                    raise RuntimeError('management exited on startup')
                time.sleep(.05)
        else:
            raise RuntimeError('management startup timeout')
        csrf = re.search(r'name="csrf" value="([^"]+)"', page)[1]
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
        def check_mesh(count):
            for i in range(count):
                for j in range(count):
                    if i != j and probe(i, j):
                        raise RuntimeError(f'n{i+1} cannot reach n{j+1}')

        def check_page(version, op, count):
            state, audit = [json.loads(html.unescape(block)) for block in
                            re.findall(r'<pre>(.*?)</pre>', request('/'), re.S)]
            assert state['version'] == version
            assert set(state['nodes']) == {p['name'] for p in peers[:count]}
            assert state['desired'] == state['confirmed']
            assert set(state['status'].values()) == {'confirmed'}
            rows = [row for row in audit if row['version'] == version]
            target = peers[min(version, 4)-1]['name']
            expected = [(op, target, 'requested')] + [
                ('apply', p['name'], 'confirmed') for p in peers[:min(version, 4)]]
            assert [(r['op'], r['node'], r['result']) for r in reversed(rows)] == expected
            assert all(r['actor'] == hashlib.sha256(b'admin').hexdigest() for r in rows)

        for index, peer in enumerate(peers):
            preview = request('/preview', dict(peer, csrf=csrf,
                              peers='\n'.join(p['name'] for p in peers[:index])))
            approval = re.search(r'name="approval" value="([^"]+)"', preview)[1]
            request('/enroll', dict(csrf=csrf, approval=approval))
            check_page(index+1, 'enroll', index+1)
            if index >= 2:
                check_mesh(index+1)
        request('/revoke', dict(csrf=csrf, name='n4'))
        check_page(5, 'revoke', 3)
        check_mesh(3)
        for i in range(3):
            for source, dest in ((i, 3), (3, i)):
                if probe(source, dest) == 0:
                    raise RuntimeError('revoked path reachable')
        print('HTTPS enrollment/revocation passed: baseline 6/6, joined 12/12, '
              'retained 6/6, revoked 0/6 reachable, audit versions 1-5 verified')


if __name__ == '__main__':
    main(sys.argv[1])
