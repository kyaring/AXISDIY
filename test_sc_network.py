"""Invoked by test_solo_lab.py --sc after constructing its dual NAT network."""
import os
from pathlib import Path
import re
import shlex
import signal
import sqlite3
import subprocess as sp
import sys
import time


def until(check):
    for _ in range(150):
        if check():
            return
        time.sleep(.1)
    raise AssertionError('timeout waiting for ' + check.__name__)


def exercise(axis,tmp,launch,run):
    cert,key = tmp/'cert',tmp/'key'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=vps',
        '-addext','subjectAltName=IP:192.0.2.1','-keyout',key,'-out',cert)
    root = tmp/'db'
    root.mkdir()
    py = [sys.executable,'-B']
    url = 'https://192.0.2.1:8443'
    password = 'local-test-secret-123'
    release = tmp/'release'
    builtin = os.environ.get('SC_TEST_BUILTIN') == '1'
    run(*py,'sc-release.py',release,*(['--builtin-server',url] if builtin else []))
    run('sh','-ec','cd "$1" && sha256sum -c SHA256SUMS','sh',release)
    install = tmp/'installed'
    install.mkdir()
    server = install/'axis-server'
    run('install','-m','755',release/'axis-server',server)
    launch('vps','env','AXIS_ADMIN_PASSWORD='+password,server,'--public-origin',url,'--sc','--root',root,'--key',key,'--cert',cert,'--bind','192.0.2.1')
    Path('/run/axis').mkdir(exist_ok=True)
    mount = ['unshare','-m','--propagation','private','sh','-ec','mount -t tmpfs tmpfs /run/axis && exec "$@"','sh']
    fault = tmp/'fail'
    shim = tmp/'bin'
    shim.mkdir()
    stub = shim/'sysctl'
    stub.write_text(f'#!/bin/sh\ntest ! -e "{fault}" && exec /usr/sbin/sysctl "$@"\n')
    stub.chmod(0o700)
    launch('vps',*mount,'env','PATH='+str(shim)+':'+os.environ['PATH'],server,'--sc-agent','--root',root,'--axis',axis,'--network-state',tmp/'hub','--endpoint','192.0.2.1:51820')
    def web(path,who,*args):
        jar = tmp/(who+'.cookies')
        return run('curl','--noproxy','*','--silent','--show-error','--fail','--retry','3','--retry-connrefused','--cacert',cert,'-c',jar,'-b',jar,*args,url+path,ns='home')
    for who,path in [('alice','/signup'),('bob','/signup'),('admin','/login')]:
        web(path,who,'-d',f'user={who}&password={password}')
    def csrf(path,who):
        return re.search('name="csrf" value="([^"]+)',web(path,who))[1]
    admin = csrf('/admin','admin')
    db = sqlite3.connect(root/'control.db',isolation_level=None)
    processes = {}
    nodes = ('home','mobile','third','bob1','bob2')
    for i,node in enumerate(nodes[2:],5):
        run('ip','netns','add',node)
        run('ip','link','set','lo','up',ns=node)
        run('ip','link','add',node,'type','veth','peer','name','wan0','netns',node)
        run('ip','link','set',node,'master','wan')
        run('ip','link','set',node,'up')
        run('ip','addr','add',f'192.0.2.{i}/24','dev','wan0',ns=node)
        run('ip','link','set','wan0','up',ns=node)
    ids = {}
    addresses = {}
    for node in nodes:
        who = 'bob' if node.startswith('bob') else 'alice'
        page = web('/tokens',who,'-d','csrf='+csrf('/devices',who))
        token = re.search('<code>([^<]+)',page)[1]
        command = shlex.split(re.search('readonly size="72" value="([^"]+)',page)[1])
        assert command == ['axis-client','up',*([] if builtin else ['--server',url]),'--token']
        credential = tmp/(node+'.token')
        credential.write_text(token)
        client_bin = tmp/node/'bin'
        client_bin.mkdir(parents=True)
        run('install','-m','755',release/'axis-client',client_bin/'axis-client')
        processes[node] = launch(node,*mount,'env','PATH='+str(client_bin)+':'+str(axis.parent)+':'+os.environ['PATH'],
                                 'SSL_CERT_FILE='+str(cert),'HOME='+str(tmp/node),'sh','-c',
                                 'exec "$@" < "$0"',credential,*command,'--interval','1','--name',node)
        until(lambda: db.execute('SELECT 1 FROM sc_devices JOIN sc_material ON device=id WHERE name=?',(node,)).fetchone())
        ids[node],address = db.execute('SELECT id,address FROM sc_devices WHERE name=?',(node,)).fetchone()
        addresses[node] = address.split('/')[0]
    def policy(action,port,source='mobile'):
        web('/admin/'+action,'admin','-d',f"csrf={admin}&src={ids[source]}&dst={ids['home']}&proto=tcp&port={port}")
    def confirmed():
        return db.execute('SELECT desired=applied FROM sc_policy').fetchone()[0] and db.execute('SELECT count(*) FROM sc_configs JOIN sc_material USING(device) WHERE version=applied').fetchone()[0]==len(nodes)
    assert len(set(addresses.values())) == len(nodes)
    assert 'third' not in web('/devices','bob') and 'bob1' not in web('/devices','alice')
    policy('grant',8443)
    policy('grant',8444)
    policy('grant',8445)
    until(confirmed)
    for port in (8443,8444,9443):
        launch('home',*py,'test_solo_lab.py','serve',addresses['home'],str(port))
    def probe(port):
        try:
            return run('curl','--noproxy','*','-fs','--max-time','1',f"http://{addresses['home']}:{port}/proof",ns='mobile') == addresses['mobile']
        except sp.CalledProcessError:
            return False
    until(lambda: probe(8443))
    assert not probe(9443)
    state = tmp/'mobile/.local/state/axis-client'
    identity = (state/'identity').read_bytes()
    client = tmp/'mobile/bin/axis-client'
    run(client,'down','--state',state,ns='mobile')
    assert processes['mobile'].wait(15)==0
    assert 'axis0' not in run('ip','-br','link',ns='mobile')
    assert addresses['home'] not in run('ip','route',ns='mobile')
    processes['mobile'] = launch('mobile',*mount,client,'up','--state',state,'--ca',cert,'--axis',axis,'--interval','1')
    until(lambda: probe(8443))
    assert (state/'identity').read_bytes()==identity
    # Switch the active mobile device from its NAT uplink to the lab WAN.
    run('ip','link','add','roam','type','veth','peer','name','wan1','netns','mobile')
    run('ip','link','set','roam','master','wan')
    run('ip','link','set','roam','up')
    run('ip','addr','add','192.0.2.8/24','dev','wan1',ns='mobile')
    run('ip','link','set','wan1','up',ns='mobile')
    run('ip','link','set','eth0','down',ns='mobile')
    until(lambda: probe(8443))
    run('ip','link','del','roam')
    run('ip','link','set','eth0','up',ns='mobile')
    run('ip','route','replace','default','via','10.8.2.1',ns='mobile')
    until(lambda: probe(8443))
    for node in ('third','bob1','bob2'):
        denied = sp.run(['ip','netns','exec',node,'curl','--noproxy','*','-fs','--max-time','1',
                         f"http://{addresses['home']}:8443/proof"],capture_output=True)
        assert denied.returncode != 0
    policy('grant',8443,'third')
    until(confirmed)
    def third_ok():
        try:
            return run('curl','--noproxy','*','-fs','--max-time','1',
                       f"http://{addresses['home']}:8443/proof",ns='third') == addresses['third']
        except sp.CalledProcessError:
            return False
    until(third_ok)
    policy('revoke',8443,'third')
    until(confirmed)
    assert not third_ok()
    # The same authorized port must reject a source outside the peer's /32.
    run('ip','addr','add','198.18.0.7/32','dev','lo',ns='mobile')
    try:
        run('curl','--noproxy','*','-fs','--max-time','2','--interface','198.18.0.7',
            f"http://{addresses['home']}:8443/proof",ns='mobile')
    except sp.CalledProcessError:
        pass
    else:
        raise AssertionError('unauthorized source reached the granted port')
    assert probe(8443)
    launch('home',*py,'-c',"""
import socket,sys
with socket.create_server((sys.argv[1],8445)) as server:
    conn,_ = server.accept()
    with conn:
        while data := conn.recv(1024):
            conn.sendall(data)
""",addresses['home'])
    flow = launch('mobile',*py,'-c',"""
import socket,sys,time
from pathlib import Path
out = Path(sys.argv[2])
with socket.create_connection((sys.argv[1],8445),3) as conn:
    conn.settimeout(2)
    while True:
        try:
            conn.sendall(b'x')
            if conn.recv(1) != b'x':
                break
        except OSError:
            break
        with out.open('a') as f:
            f.write('x')
        time.sleep(.05)
""",addresses['home'],tmp/'flow')
    until(lambda: (tmp/'flow').exists() and (tmp/'flow').stat().st_size >= 3)
    processes['mobile'].send_signal(signal.SIGSTOP)
    try:
        fault.touch()
        policy('revoke',8445)
        policy('revoke',8443)
        until(lambda: db.execute('SELECT applied IS NULL FROM sc_policy').fetchone()[0])
        assert not probe(8443)
        assert flow.wait(timeout=5)==0
        fault.unlink()
        until(lambda: db.execute('SELECT applied=desired FROM sc_policy').fetchone()[0])
        assert not probe(8443)
    finally:
        processes['mobile'].send_signal(signal.SIGCONT)
    until(confirmed)
    until(lambda: probe(8444))
    assert not probe(8443)
    run('ip','link','set','eth0','down',ns='mobile')
    web('/admin/retire','admin','-d',f"csrf={admin}&device={ids['mobile']}")
    until(lambda: db.execute('SELECT revoked FROM sc_devices WHERE id=?',(ids['mobile'],)).fetchone()[0])
    assert not confirmed()
    run('ip','link','set','eth0','up',ns='mobile')
    run('ip','route','replace','default','via','10.8.2.1',ns='mobile')
    until(confirmed)
    assert all('axis0' not in run('ip','-br','link',ns=n) for n in ('vps','mobile','home'))
    assert db.execute('SELECT revoked FROM sc_devices WHERE id=?',(ids['mobile'],)).fetchone()[0]
    assert processes['mobile'].wait(5)==0
    for node in ('bob1','bob2'):
        local = tmp/node/'.local/state/axis-client'
        if node == 'bob1':
            run('ip','link','set','wan0','down',ns=node)
        result = run(tmp/node/'bin/axis-client','logout','--state',local,'--ca',cert,ns=node)
        assert ('false' if node == 'bob1' else 'true') in result
        assert not (local/'identity').exists() and not (local/'network').exists()
        assert processes[node].wait(15)==0
        assert 'axis0' not in run('ip','-br','link',ns=node)
    for node in nodes:
        if node != 'mobile':
            web('/admin/retire','admin','-d',f"csrf={admin}&device={ids[node]}")
            assert processes[node].wait(20)==0
        assert 'axis0' not in run('ip','-br','link',ns=node)
        routes = run('ip','route',ns=node)
        assert all(address not in routes for address in addresses.values())
        (tmp/node/'bin/axis-client').unlink()
    print('device fingerprint prefixes:',db.execute('SELECT name,substr(fingerprint,1,12) FROM sc_devices ORDER BY id').fetchall())
    db.close()
    print('S/C dual NAT: authorized transfer, port rejection, failed revoke apply, retry and automatic shutdown passed')
