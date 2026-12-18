"""Forced-command SSH gateway for AXIS public materials.

Install with authorized_keys restrict,command="... python3 .../ssh_material.py ROOT NODE AXIS".
ROOT and NODE are fixed by the node administrator.
"""
import base64
import fcntl
import json
import os
from pathlib import Path
import subprocess
import socket
import sys
import tempfile

from node_adapter import label

LIMIT = 65536


def store(path, data):
    if not 0 < len(data) <= LIMIT:
        raise ValueError('invalid material size')
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)


def material(directory, peer):
    cache = directory / 'materials' / label(peer)
    cache.mkdir(mode=0o700, parents=True, exist_ok=True)
    return cache


def handle(directory, axis, req):
    op = req['op']
    profile = directory / 'axlab.conf'
    if op == 'card' and set(req) == {'op'}:
        return (directory / 'axlab.conf.pub').read_bytes()
    cache = material(directory, req['peer'])
    card = cache / 'peer.pub'
    pair = cache / 'link.pair'
    if op == 'put-card' and set(req) == {'op', 'peer', 'data', 'fingerprint'}:
        data = base64.b64decode(req['data'], validate=True)
        with tempfile.NamedTemporaryFile(dir=cache) as test:
            test.write(data)
            test.flush()
            actual = subprocess.check_output([axis, 'fingerprint', test.name], timeout=5)
            if actual.decode().strip() != req['fingerprint']:
                raise ValueError('incorrect fingerprint')
        store(card, data)
        return b''
    if op == 'pair' and set(req) == {'op', 'peer'}:
        with (cache / 'lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if not pair.exists():
                with tempfile.TemporaryDirectory(dir=cache) as temp:
                    candidate = Path(temp) / 'link.pair'
                    subprocess.run([axis, 'pair', profile, card, candidate], timeout=5,
                                   check=True, stdout=subprocess.DEVNULL)
                    candidate.replace(pair)
            return pair.read_bytes()
    if op == 'put-pair' and set(req) == {'op', 'peer', 'data'}:
        store(pair, base64.b64decode(req['data'], validate=True))
        return b''
    raise ValueError('unknown material operation')


if __name__ == '__main__':
    os.umask(0o077)
    root, node, binary = sys.argv[1:4]
    directory = Path(root) / 'axis-lab' / label(node)
    command = os.environ.get('SSH_ORIGINAL_COMMAND')
    if sys.argv[4:] == ['probe-only'] and command != 'axis-probe':
        sys.exit(1)
    if command == 'axis-verify':
        from ssh_transport import call
        request = json.loads(sys.stdin.buffer.readline(512))
        target = json.loads((directory / 'probe-targets.json').read_text())[label(request['node'])]
        if target['host'] != request['host']:
            sys.exit(1)
        route = json.loads(subprocess.check_output(['ip', '-j', 'route', 'get', target['host']]))
        if route[0]['dev'] != 'axis0':
            sys.exit(1)
        try:
            response = call(target, 'axis-probe', request['nonce'])
        except subprocess.SubprocessError:
            sys.exit(1)
        sys.stdout.buffer.write(response)
        sys.exit(0)
    if command == 'axis-probe':
        nonce = json.loads(sys.stdin.buffer.readline(128))
        if not isinstance(nonce, str) or len(nonce) != 48 or not nonce.isalnum():
            sys.exit(1)
        print(nonce, flush=True)
        sys.exit(0)
    if command == 'axis-apply':
        request = sys.stdin.buffer.readline(65537)
        if not request.endswith(b'\n') or len(request) > 65536:
            sys.exit(1)
        with socket.socket(socket.AF_UNIX) as client:
            client.settimeout(45)
            client.connect(str(directory / 'agent.sock'))
            client.sendall(request)
            with client.makefile('rb') as reader:
                if reader.readline(128) != b'ready\n':
                    sys.exit(1)
                print('ready', flush=True)
                if sys.stdin.buffer.readline(16) != b'confirm\n':
                    sys.exit(1)
                client.sendall(b'confirm\n')
                if reader.readline(128) != b'ok\n':
                    sys.exit(1)
                print('ok', flush=True)
        sys.exit(0)
    if os.environ.get('SSH_ORIGINAL_COMMAND') != 'axis-material':
        sys.exit(1)
    request = sys.stdin.buffer.readline(2 * LIMIT)
    if not request.endswith(b'\n'):
        sys.exit(1)
    result = handle(Path(root) / 'axis-lab' / label(node), binary, json.loads(request))
    if len(result) > LIMIT:
        sys.exit(1)
    sys.stdout.buffer.write(base64.b64encode(result) + b'\n')
