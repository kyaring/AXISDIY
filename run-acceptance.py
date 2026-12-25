#!/usr/bin/env python3
"""Export a committed source snapshot and run one isolated functional acceptance."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess as sp

p=argparse.ArgumentParser()
p.add_argument('commit')
p.add_argument('engine',type=Path)
p.add_argument('evidence',type=Path)
p.add_argument('--kind',choices=['auto','explicit','udp','subnet-auto','subnet-tcp','subnet-udp','exit'],required=True)
a=p.parse_args()
for command in ('git','tar','unshare','ip','nft','openssl','curl','tcpdump','ss'):
    if shutil.which(command) is None:
        p.error('missing required tool: '+command)
engine=a.engine.resolve(strict=True)
if sp.check_output([str(engine),'--peer-tcp-version'],text=True).strip()!='axis-peer-tcp-v3':
    p.error('requires axis-peer-tcp-v3; do not use a v1/v2 engine')
sp.run(['unshare','-Urnm','true'],check=True)
repo=Path(__file__).resolve().parent
commit=sp.check_output(['git','-C',str(repo),'rev-parse',a.commit+'^{commit}'],text=True).strip()
root=a.evidence.resolve()
root.mkdir(mode=0o700,parents=True,exist_ok=False)
source=root/'source';source.mkdir()
with (root/'source.tar').open('wb') as f:
    sp.run(['git','-C',str(repo),'archive',commit],stdout=f,check=True)
sp.run(['tar','-xf',str(root/'source.tar'),'-C',str(source)],check=True)
env=os.environ.copy()
for name in ('SC_TEST_TCP','SC_TEST_TCP_AUTO','SC_TEST_OUTER_UDP','SC_TEST_DIRECT','SC_SUBNET_TCP','SC_SUBNET_AUTO','SC_TEST_EXIT'):
    env.pop(name,None)
if a.kind == 'exit':
    script='test_subnet_network.py'
    env['SC_TEST_EXIT']='1'
elif a.kind.startswith('subnet'):
    script='test_subnet_network.py'
    if a.kind!='subnet-udp':env['SC_SUBNET_TCP']='1'
    if a.kind=='subnet-auto':env['SC_SUBNET_AUTO']='1'
else:
    script='test_direct_lab.py'
    env['SC_TEST_TCP']='1'
    if a.kind=='auto':env['SC_TEST_TCP_AUTO']='1'
    if a.kind=='udp':env['SC_TEST_OUTER_UDP']='1'
metadata=dict(commit=commit,engine=str(engine),engine_sha256=hashlib.sha256(engine.read_bytes()).hexdigest(),kind=a.kind,uid=os.getuid())
(root/'manifest.json').write_text(json.dumps(metadata,indent=2))
checks = []
if a.kind == 'exit':
    # Reproduce a parent namespace where the usual host interface names are in use.
    setup = ('mount -t tmpfs tmpfs /run\n'
             'ip link add axis0 type dummy\n'
             'ip link add eth0 type dummy\n'
             'exec python3 -B test_exit_network.py')
    checks.append(('veth.log', ['unshare', '-Urnm', '--propagation', 'private', 'sh', '-ec', setup]))
checks.append(('test.log', ['unshare', '-Urnm', 'python3', '-B', script, str(engine), str(root/'lab')]))
for logfile, command in checks:
    with (root/logfile).open('wb') as log:
        result = sp.run(command, cwd=source, env=env, stdout=log, stderr=sp.STDOUT)
    if result.returncode:
        break
(root/'exit').write_text(str(result.returncode)+'\n')
# Retain allowlisted evidence, never ephemeral profiles, tokens or TLS private keys.
lab=root/'lab'
if lab.is_dir():
    evidence=root/'evidence'; evidence.mkdir(mode=0o700)
    names=('acceptance.json','tcp-lifecycle.json','recovery-times.json','peer-payload.txt','tcp-observations.json','nat1-rules.txt','nat2-rules.txt','revoke-confirmations.json','home-expired-set.json','mobile-expired-set.json','home-tcp-states.jsonl','mobile-tcp-states.jsonl','https-evidence.jsonl')
    if a.kind == 'exit':
        names += ('home-exit.txt', 'mobile-exit.txt', 'web-exit.txt', 'nat1-exit.txt', 'nat2-exit.txt')
    retained=[]
    for name in names:
        item=lab/name
        if item.is_file():
            data=item.read_bytes(); target=evidence/name; target.write_bytes(data); target.chmod(0o600)
            retained.append(dict(path=name,sha256=hashlib.sha256(data).hexdigest()))
    for node in ('home','mobile','web','hub'):
        logs = [lab/node/'network/mesh.log', lab/node/'mesh.log']
        if a.kind == 'exit':
            logs.append(lab/node/'network/subnet.log')
        for item in logs:
            if item.is_file():
                name=node+'-'+item.parent.name+'-'+item.name; data=item.read_bytes()
                target=evidence/name;target.write_bytes(data);target.chmod(0o600)
                retained.append(dict(path=name,sha256=hashlib.sha256(data).hexdigest()))
    (evidence/'manifest.json').write_text(json.dumps(retained,indent=2))
    shutil.rmtree(lab)
    (root/'sanitized.json').write_text(json.dumps(dict(removed='ephemeral lab state',retained='allowlisted evidence')))
print(json.dumps(dict(metadata,exit=result.returncode)))
raise SystemExit(result.returncode)
