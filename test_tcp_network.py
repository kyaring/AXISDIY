"""Reachable peer TCP integration: explicit test DNAT, outer UDP blocked."""
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess as sp
import sys
import time

from test_sc_network import until


def exercise(axis,tmp,launch,run):
    candidates = tmp/'tcp-candidates'
    candidates.write_text('')
    # Model two port-preserving NATs. No DNAT/port-forward rule exists;
    # incoming traffic still requires an outbound conntrack flow.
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
        processes[node] = launch(node,*mount,'env','PATH='+str(shim)+':'+os.environ['PATH'],'AXIS_PEER_TCP_PORT=42422','AXIS_PEER_TCP_FILE='+str(candidates),'SC_NFT_FAIL='+str(tmp/(node+'.nft-fail')),'sh','-c','exec "$@" < "$0"',tokenfile,*py,client,
                                'up','--mode','direct','--server',url,'--token','--state',tmp/node,
                                '--ca',cert,'--axis',axis,'--interval','1','--name',node)
        until(lambda: db.execute('SELECT 1 FROM sc_devices JOIN sc_material ON device=id WHERE name=?',(node,)).fetchone())
        ids[node], address = db.execute('SELECT id,address FROM sc_devices WHERE name=?',(node,)).fetchone()
        addresses[node] = address.split('/')[0]
    candidates.write_text(''.join(addresses[n]+' '+ip+' 42422\n' for n,ip in
        [('home','192.0.2.2'),('mobile','192.0.2.3'),('web','192.0.2.4')]))
    for i in (1,2):
        run('nft','-f','-',ns=f'nat{i}',data=f'''add chain ip edge pre {{ type nat hook prerouting priority dstnat; }}
add rule ip edge pre iifname "wan0" tcp dport 42422 dnat to 10.8.{i}.2:42422
insert rule ip edge forward tcp dport 42422 accept
''')
    for node in ('home','mobile','web'):
        run('nft','-f','-',ns=node,data='table inet tcp_only { chain output { type filter hook output priority -30; policy accept; oifname != "lo" oifname != "axis*" meta l4proto udp counter drop; }; }')
        # Restart only this lab namespace's engine to load explicit candidates.
        for pid in run('ip','netns','pids',node).split():
            cmd = Path('/proc/'+pid+'/cmdline').read_bytes().split(b'\0')
            if cmd and cmd[0] == str(axis).encode() and b'join' in cmd:
                os.kill(int(pid),15)
    def grant(action,port):
        web('/admin/'+action,'admin','-d',f"csrf={admin}&src={ids['mobile']}&dst={ids['home']}&proto=udp&port={port}")
    grant('grant',9000)
    capture = launch('nat1','tcpdump','-Z','root','-U','-ni','wan0','-w',tmp/'peer.pcap','tcp port 42422 and host 192.0.2.3')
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
    until(probe)
    assert not probe(9001)
    print('DIRECT allowed UDP and denied port passed',flush=True)
    assert run('ip','-br','link',ns='vps').find('axis') < 0
    assert 'packets 0 bytes 0' in run('nft','list','table','inet','proof',ns='vps')
    print('S has no tunnel and zero forwarded packets',flush=True)
    for _ in range(20):
        assert probe()
    time.sleep(2)  # allow libpcap's capture buffer to flush
    capture.terminate()
    capture.wait(5)
    packets = run('tcpdump','-Z','root','-nn','-r',tmp/'peer.pcap','tcp port 42422')
    assert re.search(r'192\.0\.2\.2\.\d+ > 192\.0\.2\.3\.\d+',packets) and re.search(r'192\.0\.2\.3\.\d+ > 192\.0\.2\.2\.\d+',packets)
    (tmp/'peer-payload.txt').write_text(packets)
    print('C-C TCP packets captured with outer UDP blocked in both directions',flush=True)
    run('ip','link','set','eth0','down',ns='mobile')
    assert not probe()
    run('ip','link','set','eth0','up',ns='mobile')
    run('ip','route','replace','default','via','10.8.2.1',ns='mobile')
    until(probe)
    print('Network outage and re-punch passed',flush=True)
    run('nft','-f','-',ns='mobile',data='table inet cut_peer { chain output { type filter hook output priority -40; policy accept; ip daddr 192.0.2.2 tcp dport 42422 drop; ip daddr 192.0.2.2 tcp sport 42422 drop; }; }')
    assert not probe()
    run('nft','delete','table','inet','cut_peer',ns='mobile')
    until(probe)
    print('TCP interruption recovered; no hub relay',flush=True)
    # A reachable endpoint presenting a different signed identity must not be
    # accepted as the configured peer. Point both candidates at the third member.
    correct_candidates = candidates.read_text()
    def restart_mesh():
        for node in ('home','mobile','web'):
            for pid in run('ip','netns','pids',node).split():
                try:
                    cmd = Path('/proc/'+pid+'/cmdline').read_bytes().split(b'\0')
                except FileNotFoundError:
                    continue
                if cmd and cmd[0] == str(axis).encode() and b'join' in cmd:
                    os.kill(int(pid),15)
    candidates.write_text(''.join(addresses[n]+' 192.0.2.4 42422\n' for n in addresses))
    restart_mesh()
    time.sleep(5)
    for _ in range(3):
        assert not probe()
    candidates.write_text(correct_candidates)
    restart_mesh()
    until(probe)
    print('Wrong TCP candidate identity denied; corrected candidate recovered',flush=True)
    for node in ('home','mobile','web'):
        (tmp/(node+'-outer-udp-block.txt')).write_text(run('nft','list','table','inet','tcp_only',ns=node))
    # A compromised third member bypasses its own local ACL, then claims
    # mobile's authorized IP. The destination must reject by authenticated peer.
    third = processes['web']
    third.send_signal(19)  # SIGSTOP only the test client's sync supervisor.
    run('nft','delete','table','inet','axis_direct',ns='web')
    run('ip','addr','add',addresses['mobile']+'/32','dev','lo',ns='web')
    spoof = f"import socket,time; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(({addresses['mobile']!r},0)); [(s.sendto(b'spoof-proof',({addresses['home']!r},9000)),time.sleep(.2)) for _ in range(20)]"
    run(*py,'-c',spoof,ns='web')
    time.sleep(1)
    assert b'spoof-proof' not in (tmp/'received').read_bytes()
    run('ip','addr','del',addresses['mobile']+'/32','dev','lo',ns='web')
    third.send_signal(18)  # SIGCONT
    print('Forged authorized source from different authenticated peer denied',flush=True)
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
    # Stop renewal: established traffic must expire in kernel without relying on polling.
    for process in processes.values():
        process.send_signal(19)
    try:
        agent.terminate()
        agent.wait(10)
        time.sleep(62)
        assert not probe()
        print('Kernel lease expiry blocked flow with sync supervisors stopped',flush=True)
    finally:
        for process in processes.values():
            process.send_signal(18)
    for node in ('home','mobile','web'):
        run(*py,client,'down','--state',tmp/node,ns=node)
        processes[node].wait(15)
        assert 'axis' not in run('ip','-br','link',ns=node)
    assert re.search(r'spoofed source [1-9][0-9]*',(tmp/'home/network/mesh.log').read_text())
    print('Authenticated peer source-check counter confirms spoof rejection',flush=True)
    print('DIRECT lifecycle cleanup passed',flush=True)
