"""Independent Linux double-NAT simultaneous-open experiment, no AXIS claims.
Run: unshare -Urnm python3 -B test_tcp_simopen.py PERSISTENT_DIRECTORY
"""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time
import test_sc_network
from test_solo_lab import isolated, mount_owned, lab


def experiment(axis, root, launch, run):
    results = []
    for trial, blocked in enumerate((False, True)):
        port = 43100 + trial
        if blocked:
            for nat in ('nat1', 'nat2'):
                run('nft', '-f', '-', ns=nat, data='insert rule ip edge forward iifname "wan0" tcp flags & (syn | ack) == syn drop\n')
        start = time.time() + 2
        processes = []
        for node, remote in (('home', '192.0.2.3'), ('mobile', '192.0.2.2')):
            output = root/f'{trial}-{node}.json'
            code = f"""import socket,time,json
from pathlib import Path
s=socket.socket()
s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('0.0.0.0',{port}))
s.settimeout(7)
time.sleep(max(0,{start}-time.time()))
try:
 s.connect(({remote!r},{port}))
 s.sendall(b'simopen')
 data=b''
 while len(data)<7:
  chunk=s.recv(7-len(data))
  if not chunk:
   break
  data+=chunk
 result={{'ok':data==b'simopen','local':s.getsockname(),'peer':s.getpeername()}}
except OSError as e:
 result={{'ok':False,'error':str(e)}}
Path({str(output)!r}).write_text(json.dumps(result))
"""
            processes.append(launch(node, sys.executable, '-c', code))
        for p in processes:
            p.wait(12)
            assert p.returncode == 0
        pair = [json.loads((root/f'{trial}-{n}.json').read_text()) for n in ('home','mobile')]
        results.append(dict(block_initial_syn=blocked, endpoints=pair))
    report = dict(
        conditions='Linux netfilter masquerade; explicit assumed port-preserving TCP candidate 43100/43101; no UDP-derived candidate; no DNAT; concurrent connect with bound local ports',
        limitation='Transport socket experiment only, not implemented in the AXIS peer dialer; mapping discovery and non-port-preserving NAT not covered',
        trials=results)
    (root/'simopen.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report), flush=True)
    # Persist both outcomes before asserting, so failed runs retain evidence.
    assert all(p['ok'] for p in results[0]['endpoints']), 'permissive NAT did not establish both directions'
    assert not any(p['ok'] for p in results[1]['endpoints']), 'blocked initial SYN unexpectedly established TCP'


if __name__ == '__main__':
    if not isolated() or not mount_owned():
        sys.exit('use unshare -Urnm')
    os.umask(0o077)
    root = Path(sys.argv[1]).resolve()
    root.mkdir(parents=True, exist_ok=False)
    test_sc_network.exercise = experiment
    os.environ.pop('SC_TEST_TCP',None)
    os.environ.pop('SC_TEST_DIRECT',None)
    with ExitStack() as stack:
        lab(Path('/unused'),root,stack,sc=True)
