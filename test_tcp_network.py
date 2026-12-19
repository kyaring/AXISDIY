"""S/C business regression: automatic TCP, explicit DNAT TCP, or outer UDP."""
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess as sp
import sys
import time

from test_sc_network import until as wait_until


def until(check):
    def ready():
        try:
            return check()
        except sqlite3.OperationalError as error:
            if error.sqlite_errorcode not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                raise
            return False
    ready.__name__ = check.__name__
    wait_until(ready)


def exercise(axis,tmp,launch,run):
    use_tcp = os.environ.get('SC_TEST_OUTER_UDP') != '1'
    automatic = use_tcp and os.environ.get('SC_TEST_TCP_AUTO') == '1'
    timings = {}
    if automatic:
        from tcp_acceptance import monitor
        monitor(launch, tmp, ('home','mobile'), 42422)
    candidates = tmp/'tcp-candidates'
    candidates.write_text('')
    # Isolated NATs; only explicit mode installs DNAT below.
    for i in (1,2):
        run('nft','-f','-',ns=f'nat{i}',data='add chain ip edge input { type filter hook input priority 0; policy drop; }\n')
    cert,key = tmp/'cert',tmp/'key'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=vps',
        '-addext','subjectAltName=IP:192.0.2.1','-keyout',key,'-out',cert)
    root = tmp/'db'
    root.mkdir()
    py = [sys.executable,'-B']
    url = 'https://192.0.2.1:8443'
    password = 'local-test-secret-123'
    release = tmp/'release'
    run(*py,Path(__file__).with_name('sc-release.py'),release)
    run('sh','-ec','cd "$1" && sha256sum -c SHA256SUMS','sh',release)
    server = release/'axis-server'
    launch('vps','env','AXIS_ADMIN_PASSWORD='+password,*py,server,'--sc','--mode','direct',
           '--root',root,'--key',key,'--cert',cert,'--bind','192.0.2.1','--public-origin',url)
    Path('/run/axis').mkdir(exist_ok=True)
    mount = ['unshare','-m','--propagation','private','sh','-ec','mount -t tmpfs tmpfs /run/axis && exec "$@"','sh']
    agent = launch('vps',*mount,*py,server,'--sc-agent','--mode','direct','--root',root,
                   '--axis',axis,'--network-state',tmp/'hub','--endpoint','192.0.2.1')
    # S cannot forward any L3 payload even if a route is accidentally installed.
    run('nft','-f','-',ns='vps',data='table inet proof { chain forward { type filter hook forward priority -20; policy drop; counter; }; }\n')
    def web(path,who,*args):
        jar = tmp/(who+'.cookies')
        return run('curl','--noproxy','*','-fsS','--retry','3','--retry-connrefused','--cacert',cert,
                   '-c',jar,'-b',jar,*args,url+path,ns='home')
    web('/signup','alice','-d',f'user=alice&password={password}')
    web('/login','admin','-d',f'user=admin&password={password}')
    def csrf(path,who):
        return re.search('name="csrf" value="([^"]+)',web(path,who))[1]
    admin = csrf('/admin','admin')
    db = sqlite3.connect(root/'control.db',isolation_level=None)
    ids, addresses, processes = {},{},{}
    client = release/'axis-client'
    shim = tmp/'bin'
    shim.mkdir()
    nft = shim/'nft'
    nft.write_text('#!/bin/sh\ntest ! -e "$SC_NFT_FAIL" || exit 1\nexec /usr/sbin/nft "$@"\n')
    nft.chmod(0o700)
    for node in ('home','mobile','web'):
        page = web('/tokens','alice','-d','csrf='+csrf('/devices','alice'))
        token = re.search('<code>([^<]+)',page)[1]
        tokenfile = tmp/(node+'.token')
        tokenfile.write_text(token)
        processes[node] = launch(node,*mount,'env','PATH='+str(shim)+':'+os.environ['PATH'],'SC_NFT_FAIL='+str(tmp/(node+'.nft-fail')),'sh','-c','exec "$@" < "$0"',tokenfile,*py,client,
                                'up','--mode','direct',*(['--peer-tcp-port','42422',*(['--peer-tcp-auto'] if automatic else ['--peer-tcp-file',candidates])] if use_tcp else []),'--server',url,'--token','--state',tmp/node,
                                '--ca',cert,'--axis',axis,'--interval','1','--name',node)
        until(lambda: db.execute('SELECT 1 FROM sc_devices JOIN sc_material ON device=id WHERE name=?',(node,)).fetchone())
        ids[node], address = db.execute('SELECT id,address FROM sc_devices WHERE name=?',(node,)).fetchone()
        addresses[node] = address.split('/')[0]
    candidates.write_text(''.join(addresses[n]+' '+ip+' 42422\n' for n,ip in
        [('home','192.0.2.2'),('mobile','192.0.2.3'),('web','192.0.2.4')]))
    if use_tcp:
        for i in (() if automatic else (1,2)):
            run('nft','-f','-',ns=f'nat{i}',data=f'''add chain ip edge pre {{ type nat hook prerouting priority dstnat; }}
    add rule ip edge pre iifname "wan0" tcp dport 42422 dnat to 10.8.{i}.2:42422
    insert rule ip edge forward tcp dport 42422 accept
    ''')
        for node in ('home','mobile','web'):
            run('nft','-f','-',ns=node,data='table inet tcp_only { chain output { type filter hook output priority -30; policy accept; oifname != "lo" oifname != "axis*" meta l4proto udp counter drop; }; }')
            # Reload through normal lifecycle and reuse the persisted TCP options.
            run(*py,client,'down','--state',tmp/node,ns=node)
            processes[node].wait(15)
            if node == 'home':
                # Upgrade from a client predating local member-card persistence.
                (tmp/node/'network/member.card').unlink()
            processes[node] = launch(node,*mount,'env','PATH='+str(shim)+':'+os.environ['PATH'],
                'SC_NFT_FAIL='+str(tmp/(node+'.nft-fail')),*py,client,
                'up','--mode','direct','--state',tmp/node,'--ca',cert,'--axis',axis,'--interval','1')
    def grant(action,port,proto='udp'):
        web('/admin/'+action,'admin','-d',f"csrf={admin}&src={ids['mobile']}&dst={ids['home']}&proto={proto}&port={port}")
    grant('grant',9000)
    grant('grant',9443,'tcp')
    from test_direct_https import HTTPSProbe
    https = HTTPSProbe(tmp, addresses['home'], launch, run)
    capture = launch('nat1','tcpdump','-Z','root','-U','-ni','wan0','-w',tmp/'peer.pcap',('tcp port 42422 and host 192.0.2.3' if use_tcp else 'udp and host 192.0.2.3'))
    # Echo keeps source-port reply semantics for connection tracking.
    echo = f"""import socket
from pathlib import Path
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('0.0.0.0',9000))
while True:
    b,a=s.recvfrom(2048)
    with Path({str(tmp/'received')!r}).open('ab') as log:
        log.write(b)
    s.sendto(b,a)
"""
    launch('home',*py,'-c',echo)
    launch('home',*py,'-c',echo.replace('9000','9001'))
    def probe(port=9000):
        code = f"import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); s.sendto(b'direct-proof'*100,({addresses['home']!r},{port})); assert s.recv(2048)==b'direct-proof'*100"
        return sp.run(['ip','netns','exec','mobile',*py,'-c',code],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode == 0
    start = time.monotonic()
    until(probe)
    timings['first_business_seconds'] = time.monotonic()-start
    assert not probe(9001)
    until(https.allowed)
    first, second = https.request(), https.request()
    assert first['ok'] and second['ok'] and first['source_port'] == second['source_port']
    assert https.denied_port()
    print('HTTPS certificate verified, persistent flow and denied TCP port passed',flush=True)
    print('DIRECT allowed UDP and denied port passed',flush=True)
    assert run('ip','-br','link',ns='vps').find('axis') < 0
    assert 'packets 0 bytes 0' in run('nft','list','table','inet','proof',ns='vps')
    print('S has no tunnel and zero forwarded packets',flush=True)
    for _ in range(20):
        assert probe()
    time.sleep(2)  # allow libpcap's capture buffer to flush
    capture.terminate()
    capture.wait(5)
    packets = run('tcpdump','-Z','root','-nn','-r',tmp/'peer.pcap',('tcp port 42422' if use_tcp else 'udp'))
    assert re.search(r'192\.0\.2\.2\.\d+ > 192\.0\.2\.3\.\d+',packets) and re.search(r'192\.0\.2\.3\.\d+ > 192\.0\.2\.2\.\d+',packets)
    (tmp/'peer-payload.txt').write_text(packets)
    if automatic:
        assert '192.0.2.2.42422 > 192.0.2.3.42422' in packets
        assert '192.0.2.3.42422 > 192.0.2.2.42422' in packets
        observed = list(db.execute('SELECT device,ip,port,expires FROM sc_tcp_candidates'))
        assert len(observed) == 3 and all(r[2] == 42422 for r in observed)
        (tmp/'tcp-observations.json').write_text(json.dumps(observed))
        for nat in ('nat1','nat2'):
            rules = run('nft','list','ruleset',ns=nat)
            assert 'dnat' not in rules
            (tmp/(nat+'-rules.txt')).write_text(rules)
    print('C-C packets captured in both directions; outer transport='+('TCP (outer UDP blocked)' if use_tcp else 'UDP'),flush=True)
    if automatic:
        # A transient control-store writer must not terminate lease renewal.
        db.execute('BEGIN IMMEDIATE')
        try:
            time.sleep(7)
            assert agent.poll() is None
        finally:
            db.execute('COMMIT')
        until(probe)
        print('Transient control database writer did not terminate lease worker',flush=True)
    run('ip','link','set','eth0','down',ns='mobile')
    assert not probe()
    if automatic:
        time.sleep(6)  # exceed the native 5s liveness deadline before reconnecting
    start = time.monotonic()
    run('ip','link','set','eth0','up',ns='mobile')
    run('ip','route','replace','default','via','10.8.2.1',ns='mobile')
    until(probe)
    timings['network_restore_seconds'] = time.monotonic()-start
    (tmp/'recovery-times.json').write_text(json.dumps(timings,indent=2))
    if automatic:
        assert timings['network_restore_seconds'] <= 9, timings
    print('Network outage and re-punch passed',flush=True)
    run('nft','-f','-',ns='mobile',data='table inet cut_peer { chain output { type filter hook output priority -40; policy accept; ip daddr 192.0.2.2 drop; }; }')
    assert not probe()
    run('nft','delete','table','inet','cut_peer',ns='mobile')
    until(probe)
    print('TCP interruption recovered; no hub relay',flush=True)
    for node in (('home','mobile','web') if use_tcp else ()):
        (tmp/(node+'-outer-udp-block.txt')).write_text(run('nft','list','table','inet','tcp_only',ns=node))
    until(https.allowed)
    established = https.request()
    grant('revoke',9443,'tcp')
    until(lambda: db.execute("SELECT desired=applied FROM sc_policy").fetchone()[0] == 1)
    blocked = https.request()
    assert not blocked['ok'] and blocked['source_port'] == established['source_port']
    assert not https.allowed()
    print('Existing HTTPS flow and new connection blocked after TCP grant revocation',flush=True)
    grant('grant',9443,'tcp')
    until(https.allowed)
    print('HTTPS reconnect after reauthorization passed',flush=True)
    grant('revoke',9000)
    until(lambda: not probe())
    print('DIRECT revoke blocked',flush=True)
    grant('grant',9000)
    until(probe)
    until(lambda: db.execute("SELECT count(*) FROM sc_direct_status WHERE status!='confirmed'").fetchone()[0] == 0)
    print('All endpoints acknowledged revoked/regranted configuration',flush=True)
    fault = tmp/'home.nft-fail'
    fault.touch()
    until(lambda: not probe())
    fault.unlink()
    until(probe)
    print('Endpoint ACL installation failure closes data plane and recovers',flush=True)
    # Preserve an established HTTPS connection while userspace renewal is paused.
    until(https.allowed)
    established = https.request()
    for node in ('home','mobile','web'):
        status = json.loads(run(*py,client,'status','--state',tmp/node,ns=node))
        assert status['configured_transport'] == (('automatic-tcp-with-udp-fallback' if automatic else 'explicit-tcp-with-udp-fallback') if use_tcp else 'udp')
        assert status['lease_current'] and status['automatic_tcp_hole_punching'] == automatic
        (tmp/(node+'-status.json')).write_text(json.dumps(status))
    for process in processes.values():
        process.send_signal(19)
    agent.send_signal(19)
    try:
        for _ in range(31):
            time.sleep(2)
        blocked = https.request()
        assert not blocked['ok'] and blocked['source_port'] == established['source_port']
        assert not https.allowed() and not probe()
        print('Kernel expiry blocked established HTTPS, new HTTPS and UDP with renewal paused',flush=True)
    finally:
        for process in processes.values():
            process.send_signal(18)
        try:
            # S still serves the old expired lease: clients must retry, not exit or ack it.
            time.sleep(3)
            assert all(process.poll() is None for process in processes.values())
        finally:
            agent.send_signal(18)
    until(https.allowed)
    until(probe)
    print('HTTPS and UDP recovered after lease renewal resumed',flush=True)
    for node in ('home','mobile','web'):
        run(*py,client,'down','--state',tmp/node,ns=node)
        processes[node].wait(15)
        assert 'axis' not in run('ip','-br','link',ns=node)
    if automatic:
        from tcp_acceptance import verify
        verify(tmp, ('home','mobile'))
    print('DIRECT lifecycle cleanup passed',flush=True)
