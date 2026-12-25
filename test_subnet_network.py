"""Normal-operation subnet acceptance in self-owned network namespaces only."""
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess as sp
import sys
import time
from contextlib import ExitStack
def until(check, timeout=30):
    end = time.monotonic()+timeout
    while time.monotonic()<end:
        try:
            if check():
                return
        except sqlite3.OperationalError as error:
            if 'locked' not in str(error):
                raise
        time.sleep(.2)
    raise AssertionError('timeout waiting for '+check.__name__)


def exercise(axis,tmp,launch,run):
    py = [sys.executable,'-B']
    exit_test = os.environ.get('SC_TEST_EXIT') == '1'
    cert,key = tmp/'cert',tmp/'key'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=lab',
        '-addext','subjectAltName=IP:192.0.2.1,IP:172.20.10.2','-keyout',key,'-out',cert)
    for i in (1,2):
        run('nft','-f','-',ns=f'nat{i}',data='add chain ip edge input { type filter hook input priority 0; policy drop; }\n')
    tcp_mode = os.environ.get('SC_SUBNET_TCP') == '1'
    automatic = tcp_mode and os.environ.get('SC_SUBNET_AUTO') == '1'
    if automatic:
        from tcp_acceptance import monitor
        monitor(launch, tmp, ('home','mobile'), 42050)
    if tcp_mode and not automatic:
        for i in (1,2):
            run('nft','-f','-',ns=f'nat{i}',data=f'add chain ip edge pre {{ type nat hook prerouting priority dstnat; }}\nadd rule ip edge pre ip saddr 192.0.2.{3 if i==1 else 2} tcp dport 42050 dnat to 10.8.{i}.2:42050\nadd rule ip edge forward ip daddr 10.8.{i}.2 tcp dport 42050 accept\n')
    run('ip','netns','add','lan')
    run('ip','link','set','lo','up',ns='lan')
    run('ip','link','add','lan0','netns','home','type','veth','peer','name','eth0','netns','lan')
    for node,dev,last in (('home','lan0',1),('lan','eth0',2)):
        run('ip','addr','add',f'172.20.10.{last}/24','dev',dev,ns=node)
        run('ip','link','set',dev,'up',ns=node)
    run('ip','route','add','10.78.0.0/16','via','172.20.10.1',ns='lan')
    launch('lan',*py,Path(__file__).with_name('test_solo_lab.py'),'serve','172.20.10.2','8443',cert,key)
    root = tmp/'db'
    root.mkdir()
    release = tmp/'release'
    run(*py,Path(__file__).with_name('sc-release.py'),release)
    run('sh','-ec','cd "$1" && sha256sum -c SHA256SUMS','sh',release)
    server,client = release/'axis-server',release/'axis-client'
    password='local-test-secret-123'
    url='https://192.0.2.1:8443'
    launch('vps','env','AXIS_ADMIN_PASSWORD='+password,*py,server,'--sc','--mode','direct',
           '--root',root,'--key',key,'--cert',cert,'--bind','192.0.2.1','--public-origin',url)
    Path('/run/axis').mkdir(exist_ok=True)
    mount=['unshare','-m','--propagation','private','sh','-ec','mount -t tmpfs tmpfs /run/axis && exec "$@"','sh']
    if exit_test:
        for node in ('home', 'mobile'):
            run('sysctl', '-qw', 'net.ipv4.ip_forward=0', 'net.ipv4.conf.all.rp_filter=1', ns=node)
    def start_agent():
        return launch('vps',*mount,*py,server,'--sc-agent','--mode','direct','--root',root,
                      '--axis',axis,'--network-state',tmp/'hub','--endpoint','192.0.2.1')
    agent=start_agent()
    run('nft','-f','-',ns='vps',data='table inet proof { chain forward { type filter hook forward priority -20; policy drop; counter; }; }\n')
    def web(path,who,*args):
        jar=tmp/(who+'.cookies')
        return run('curl','--noproxy','*','-sS','--retry','3','--retry-connrefused','--cacert',cert,
                   '-c',jar,'-b',jar,*args,url+path,ns='home')
    def csrf(path,who):
        return re.search('name="csrf" value="([^"]+)',web(path,who))[1]
    web('/signup','alice','-d',f'user=alice&password={password}')
    web('/signup','bob','-d',f'user=bob&password={password}')
    web('/login','admin','-d',f'user=admin&password={password}')
    admin=csrf('/admin','admin')
    db=sqlite3.connect(root/'control.db',isolation_level=None,timeout=15)
    ids,addresses,processes={}, {}, {}
    def start_client(node, token=None):
        args=[*mount,*py,client,'up','--mode','direct','--server',url,'--state',tmp/node,
              '--ca',cert,'--axis',axis,'--interval','1','--name',node]
        if node=='home':
            args += ['--subnet','172.20.10.0/24']
        if tcp_mode and node in ('home','mobile'):
            candidates = tmp/(node+'-tcp.txt')
            candidates.write_text('10.78.0.1 192.0.2.2 42050\n10.78.0.2 192.0.2.3 42050\n')
            args += ['--peer-tcp-port','42050',*(['--peer-tcp-auto'] if automatic else ['--peer-tcp-file',str(candidates)])]
        if token:
            tokenfile=tmp/(node+'.token')
            tokenfile.write_text(token)
            return launch(node,'sh','-c','exec "$@" < "$0"',tokenfile,*args,'--token')
        return launch(node,*args)
    for node in ('home','mobile','web'):
        owner='bob' if node=='web' and not exit_test else 'alice'
        page=web('/tokens',owner,'-d','csrf='+csrf('/devices',owner))
        token=re.search('<code>([^<]+)',page)[1]
        processes[node]=start_client(node,token)
        until(lambda: db.execute('SELECT 1 FROM sc_devices JOIN sc_material ON device=id WHERE name=?',(node,)).fetchone(),timeout=90)
        ident,address=db.execute('SELECT id,address FROM sc_devices WHERE name=?',(node,)).fetchone()
        ids[node],addresses[node]=ident,address.split('/')[0]
    until(lambda: db.execute('SELECT 1 FROM sc_subnets').fetchone())
    assert '待批准' in web('/admin','admin')
    def routes(node):
        return run('ip','route','show','172.20.10.0/24',ns=node)
    assert not routes('mobile')
    def probe(node='mobile',port=8443):
        ok = sp.run(['ip','netns','exec',node,'curl','--noproxy','*','-fsS','--max-time','2','--cacert',str(cert),
                       f'https://172.20.10.2:{port}/proof'],stdout=sp.DEVNULL,stderr=sp.DEVNULL).returncode==0
        if not ok and routes('mobile'):
            for n in ('home','mobile'):
                (tmp/(n+'-diagnostic.txt')).write_text(run('nft','list','table','inet','axis_direct',ns=n)+'\n'+run('ip','-s','link',ns=n)+'\n'+run('ip','rule',ns=n)+'\n'+run('ip','route','show','table','all',ns=n))
        return ok
    assert not probe()
    print('PASS pending declaration: no consumer route and no business traffic',flush=True)
    def admin_action(action):
        return web('/admin/subnet-'+action,'admin','-o','/dev/null','-w','%{http_code}','-d',f'csrf={admin}&prefix=172.20.10.0/24')
    def grant(owner='alice',node='mobile',action='grant',proto='tcp',port=8443):
        return web('/subnet-'+action,owner,'-o','/dev/null','-w','%{http_code}','-d',
                   f'csrf={csrf("/devices",owner)}&consumer={ids[node]}&prefix=172.20.10.0/24&proto={proto}&port={port}')
    if exit_test:
        from test_exit_network import mesh_acceptance
        mesh_acceptance(tmp, run, web, admin, ids, probe, admin_action, grant, client, processes, start_client, agent, db)
        db.close()
        return
    for n in ('home','mobile'):
        launch(n,'tcpdump','-Z','root','-U','-ni','any','-w',tmp/(n+'-subnet.pcap'),'ip proto 4 or net 172.20.10.0/24')
    assert grant()=='403'
    assert admin_action('approve')=='303'
    if tcp_mode:
        for node,other in (('home','192.0.2.3'),('mobile','192.0.2.2')):
            run('nft','-f','-',ns=node,data=f'table inet tcp_only {{ chain output {{ type filter hook output priority -20; policy accept; ip daddr {other} meta l4proto udp drop; }}; }}\n')
    assert grant()=='303'
    until(probe,timeout=180 if automatic else 90)
    assert 'axsn' in routes('mobile')
    assert not routes('web') and not probe('web') and not probe(port=9443)
    assert grant('bob','web')=='403'
    assert 'packets 0 bytes 0' in run('nft','list','table','inet','proof',ns='vps')
    assert 'axis' not in run('ip','-br','link',ns='vps')
    print('PASS approved HTTPS and return path; unauthorized device/port denied; coordinator forwards zero',flush=True)
    # Existing connection, source preservation, and retransmission after revocation.
    echo = """import socket
from pathlib import Path
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('172.20.10.2',9443)); s.listen()
while True:
 c,a=s.accept()
 Path(SOURCE).write_text(a[0])
 try:
  while True:
   b=c.recv(2048)
   if not b: break
   c.sendall(b)
 except OSError: pass
 c.close()
""".replace('SOURCE',repr(str(tmp/'source')))
    launch('lan',*py,'-c',echo)
    time.sleep(.2)
    denied = sp.run(['ip','netns','exec','mobile',*py,'-c',"import socket; socket.create_connection(('172.20.10.2',9443),2)"],capture_output=True)
    assert denied.returncode != 0
    assert grant(port=9443)=='303'
    until(lambda: all(r[0]=='confirmed' for r in db.execute('SELECT status FROM sc_direct_status')))
    flow="""import socket,time
from pathlib import Path
s=socket.create_connection(('172.20.10.2',9443),5); s.settimeout(2)
while True:
 s.sendall(b'normal-business'); assert s.recv(100)==b'normal-business'
 with Path(LOG).open('a') as f: f.write('ok\\n')
 time.sleep(.2)
""".replace('LOG',repr(str(tmp/'flow')))
    stream=launch('mobile',*py,'-c',flow)
    until(lambda: (tmp/'flow').exists())
    assert (tmp/'source').read_text()==addresses['mobile']
    assert admin_action('revoke')=='303'
    until(lambda: not routes('mobile'))
    until(lambda: stream.poll() is not None)
    assert not probe()
    until(lambda: all(r[0]=='confirmed' for r in db.execute('SELECT status FROM sc_direct_status')))
    (tmp/'revoke-confirmations.json').write_text(json.dumps(list(db.execute('SELECT device,required,deadline,status FROM sc_direct_status')),indent=2))
    assert 'axsn' not in run('ip','-br','link',ns='home')
    print('PASS preserved consumer source; revocation terminates existing TCP and removes prefix routes/tunnels',flush=True)
    assert admin_action('approve')=='303' and grant()=='303'
    until(probe,timeout=90)
    udp = "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(('172.20.10.2',9000)); exec('while True:\\n b,a=s.recvfrom(2048); s.sendto(b,a)')"
    launch('lan',*py,'-c',udp)
    assert grant(proto='udp',port=9000)=='303'
    def udp_probe():
        code="import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(1); s.sendto(b'normal-udp',('172.20.10.2',9000)); assert s.recv(128)==b'normal-udp'"
        return sp.run(['ip','netns','exec','mobile',*py,'-c',code],capture_output=True).returncode==0
    until(udp_probe)
    print('PASS authorized UDP LAN round trip',flush=True)
    # Restart both endpoint and controller with persistent state.
    run(*py,client,'down','--state',tmp/'mobile',ns='mobile')
    processes['mobile'].wait(15)
    assert not routes('mobile')
    processes['mobile']=start_client('mobile')
    agent.terminate(); agent.wait(10); agent=start_agent()
    until(probe,timeout=90)
    assert len([r for r in json.loads(run('ip','-j','route',ns='mobile')) if r.get('dst')=='172.20.10.0/24'])==1
    print('PASS endpoint/controller restart idempotence and renewed HTTPS',flush=True)
    run('ip','link','set','eth0','down',ns='mobile')
    assert not probe()
    run('ip','link','set','eth0','up',ns='mobile')
    run('ip','route','replace','default','via','10.8.2.1',ns='mobile')
    until(probe,timeout=90)
    print('PASS offline blocks traffic and connectivity recovery restores authorized HTTPS',flush=True)
    agent.terminate(); agent.wait(10)
    # Both sync processes can stall; kernel authorization still expires.
    for process in processes.values(): process.send_signal(19)
    try:
        deadline=time.time()+63
        while time.time()<deadline: time.sleep(1)
        assert not probe()
        for node in ('home','mobile'):
            expired = json.loads(run('nft','-j','list','set','inet','axis_direct','sn_peers',ns=node))
            assert all(not item['set'].get('elem') for item in expired['nftables'] if 'set' in item)
            (tmp/(node+'-expired-set.json')).write_text(json.dumps(expired,indent=2))
        print('PASS kernel lease expiry blocks traffic with endpoint supervisors stopped',flush=True)
    finally:
        for process in processes.values(): process.send_signal(18)
    until(lambda: not routes('mobile'),timeout=30)
    print('PASS expired configuration cleans routes after supervisor resumes',flush=True)
    for node in processes:
        run(*py,client,'down','--state',tmp/node,ns=node)
        assert processes[node].wait(15) == 0
        assert 'axsn' not in run('ip','-br','link',ns=node)
    if automatic:
        from tcp_acceptance import verify
        verify(tmp, ('home','mobile'))
    (tmp/'acceptance.json').write_text(json.dumps(dict(result='passed',transport=('automatic-peer-tcp' if automatic else 'explicit-peer-tcp') if tcp_mode else 'peer-udp',source_preserved=addresses['mobile'],tests=[
        'pending-no-route','approved-https-return','unauthorized-device-port','revoke-existing-flow',
        'route-cleanup','endpoint-confirmation','udp-round-trip','restart-idempotence','offline-recovery','kernel-expiry','no-coordinator-forward']),indent=2))
    db.close()


if __name__=='__main__':
    from test_solo_lab import lab,mount_owned
    from node_adapter import isolated
    if not isolated() or not mount_owned():
        sys.exit('run in unshare -Urnm')
    os.umask(0o077)
    os.environ['SC_TEST_SUBNET']='1'
    evidence=Path(sys.argv[2]).resolve()
    evidence.mkdir(parents=True,exist_ok=False)
    with ExitStack() as stack:
        lab(Path(sys.argv[1]).resolve(),evidence,stack,sc=True)
