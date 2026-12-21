"""Live WAN tiers: unshare -Urnmpf --mount-proc python3 test_wan_tiers.py ENGINE NEW_DIR N."""
import base64
import json
import ssl
import urllib.request
import urllib.error
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization
from sc_identity import signed
import os
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import re
import secrets
import signal
import sqlite3
import subprocess as sp
import sys
import time

from test_solo_lab import isolated, mount_owned


def run(*args, **kw):
    return sp.check_output(list(map(str,args)),text=True,timeout=20,**kw)


def wait(check, seconds=240):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return
        time.sleep(.5)
    raise TimeoutError(check.__name__)


def exercise(engine, out, tier):
    if not isolated() or not mount_owned():
        raise RuntimeError('requires private user, network and mount namespaces')
    os.umask(0o077)
    out.mkdir(mode=0o700)
    run('mount','--make-rprivate','/')
    run('mount','-t','tmpfs','tmpfs','/run')
    Path('/run/axis').mkdir()
    run('ip','link','set','lo','up')
    run('ip','link','add','wan','type','bridge')
    run('ip','addr','add','192.0.2.1/24','dev','wan')
    run('ip','link','set','wan','up')
    for i in range(tier):
        ns = f'c{i}'
        run('ip','netns','add',ns)
        run('ip','link','add',ns,'type','veth','peer','name','eth0','netns',ns)
        run('ip','link','set',ns,'master','wan')
        run('ip','link','set',ns,'up')
        for dev in ('lo','eth0'):
            run('ip','-n',ns,'link','set',dev,'up')
        run('ip','-n',ns,'addr','add',f'192.0.2.{i+2}/24','dev','eth0')
    run(sys.executable,'sc-release.py',out/'release')
    server = out/'release/axis-server'
    client = out/'release/axis-client'
    url = 'https://192.0.2.1:8443'
    cert,key = out/'cert',out/'key'
    run('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=wan',
        '-addext','subjectAltName=IP:192.0.2.1','-keyout',key,'-out',cert,stderr=sp.DEVNULL)
    password = secrets.token_hex(18)
    procs = []

    def launch(label, args, token=None):
        with (out/(label+'.log')).open('ab') as log:
            p = sp.Popen(list(map(str,args)),stdin=sp.PIPE if token else sp.DEVNULL,
                         stdout=log,stderr=log,start_new_session=True)
        procs.append(p)
        if token:
            p.stdin.write((token+'\n').encode())
            p.stdin.close()
        return p

    def web(who,path,form=None):
        jar = out/(who+'.cookies')
        args = ['curl','--noproxy','*','--cacert',cert,'-fsS','--retry','4','--retry-connrefused','-b',jar,'-c',jar]
        if form:
            args += ['-d',form]
        return run(*args,url+path)

    def csrf(page):
        return re.search('name="csrf" value="([^"]+)',page)[1]

    root = out/'state'
    root.mkdir()
    private = ['unshare','-m','--propagation','private','sh','-ec','mount -t tmpfs tmpfs /run/axis && exec "$@"','sh']
    start = time.monotonic()
    try:
        launch('web',['env','AXIS_ADMIN_PASSWORD='+password,sys.executable,server,'--sc','--mode','direct',
                      '--wan-capacity',tier,'--bind','192.0.2.1','--root',root,'--cert',cert,'--key',key])
        web('admin','/login','user=admin&password='+password)
        web('test','/signup','user=test&password='+password)
        web('other','/signup','user=other&password='+password)
        admin = csrf(web('admin','/admin'))
        forms = {who: 'csrf='+csrf(web(who,'/devices')) for who in ('test','other')}
        def token(who):
            return re.search('<code>([^<]+)',web(who,'/tokens',forms[who]))[1]
        launch('agent',[*private,sys.executable,server,'--sc-agent','--mode','direct','--root',root,
                        '--axis',engine,'--network-state',out/'hub','--endpoint','192.0.2.1'])
        db = sqlite3.connect(root/'control.db',timeout=30)
        wait(lambda: db.execute('SELECT agent_until FROM sc_capacity').fetchone()[0]>time.time())
        # Stage enrollment through HTTPS before simultaneously starting the C
        # services. This measures a fixed roster, not N intermediate restarts.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                     urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=cert)))
        def api(op,fields):
            req = urllib.request.Request(url+'/api/'+op,json.dumps(fields).encode(),
                                         {'Content-Type':'application/json'})
            with opener.open(req,timeout=20) as response:
                return json.load(response)
        def register(i,token):
            identity = Ed25519PrivateKey.generate()
            nonce = api('challenge',{})['challenge']
            device = api('enroll',signed(identity,'enroll',name=f'c{i}',token=token,
                                         wan_capacity=100,challenge=nonce))
            state = out/f'c{i}'
            state.mkdir(mode=0o700)
            (state/'identity').write_bytes(identity.private_bytes(serialization.Encoding.Raw,
                       serialization.PrivateFormat.Raw,serialization.NoEncryption()))
            network = state/'network'
            network.mkdir(mode=0o700)
            card = run(engine,'--home',network,'init',device['address'].split('/')[0]).encode()
            (network/'member.card').write_bytes(card)
            return identity, device['id'], base64.b64encode(card).decode()
        def publish(member):
            identity, device, card = member
            api('material',signed(identity,'material',device=device,card=card,
                                  challenge=api('challenge',{})['challenge']))
        # Enroll the cohort first, then publish cards. Measure startup of the
        # full roster separately from churn through intermediate roster sizes.
        cohort = [register(i,token('other' if i==tier-1 else 'test')) for i in range(tier)]
        with ThreadPoolExecutor(6) as pool:
            list(pool.map(publish,cohort))
        clients_started = time.monotonic()
        for i in range(tier):
            launch(f'client{i}',['ip','netns','exec',f'c{i}',*private,sys.executable,client,'up','--mode','direct',
                                 '--server',url,'--name',f'c{i}','--state',out/f'c{i}',
                                 '--ca',cert,'--axis',engine,'--interval',5])
            time.sleep(.08)
        def ready():
            for proc in procs:
                if proc.poll() is not None:
                    raise RuntimeError(f'process {proc.pid} exited {proc.returncode}')
            confirmed = db.execute("SELECT count(*) FROM sc_direct_status WHERE status='confirmed'").fetchone()[0]
            if confirmed != tier:
                return False
            for i in range(tier):
                binding = out/f'c{i}'/'binding.json'
                log = out/f'c{i}'/'network'/'mesh.log'
                if not binding.exists() or not log.exists():
                    return False
                if json.loads(binding.read_text())['config'].get('expires',0) <= time.time():
                    return False
                if 'Hub connected' not in log.read_text():
                    return False
            return True
        wait(ready,420)
        ready_s = round(time.monotonic() - clients_started,2)
        cgroup = Path('/sys/fs/cgroup') / Path('/proc/self/cgroup').read_text().strip().split('::')[-1].lstrip('/')
        usage = {k:int((cgroup/k).read_text()) for k in ('memory.current','memory.peak','pids.current') if (cgroup/k).is_file()}
        nodes = dict((name,(index,addr.split('/')[0])) for name,index,addr in db.execute('SELECT name,id,address FROM sc_devices'))
        def rule(action,src,dst):
            web('admin','/admin/'+action,f'csrf={admin}&src={nodes[src][0]}&dst={nodes[dst][0]}&proto=tcp&port=8900')
        def probe(src,dst):
            p = sp.run(['ip','netns','exec',src,'curl','--noproxy','*','-fsS','--max-time','2',
                        f'http://{nodes[dst][1]}:8900/proof'],capture_output=True,text=True)
            return p.returncode==0 and p.stdout==nodes[src][1]
        for n in ('c0','c1'):
            launch('echo'+n,['ip','netns','exec',n,sys.executable,'test_solo_lab.py','serve',nodes[n][1],8900])
        for a,b in [('c0','c1'),('c1','c0')]:
            rule('grant',a,b)
            wait(lambda: probe(a,b))
        form = 'csrf='+csrf(web('test','/devices'))
        extra = re.search('<code>([^<]+)',web('test','/tokens',form))[1]
        try:
            register(tier,extra)
        except urllib.error.HTTPError as error:
            assert error.code == 409
        else:
            raise AssertionError('extra client accepted')
        assert probe('c0','c1') and probe('c1','c0')
        assert not probe(f'c{tier-1}','c0')
        rule('revoke','c0','c1')
        wait(lambda: not probe('c0','c1'))
        # A replacement must redeem the same unused token after retirement.
        web('admin','/admin/retire',f"csrf={admin}&device={nodes['c1'][0]}")
        publish(register(tier,extra))
        assert db.execute('SELECT count(*) FROM sc_devices WHERE revoked=0 AND id NOT IN (SELECT device FROM sc_retired)').fetchone()[0] == tier
        result = dict(resources=usage,clients_ready_s=ready_s,replacement=True,tier=tier,online=tier,elapsed_s=round(time.monotonic()-start,2),bidirectional=True,
                      cross_account_denied=True,revoked=True)
        (out/'result.json').write_text(json.dumps(result)+'\n')
        print(result,flush=True)
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                os.killpg(p.pid,signal.SIGTERM)
        for p in procs:
            try:
                p.wait(6)
            except sp.TimeoutExpired:
                os.killpg(p.pid,signal.SIGKILL)
                p.wait()


if __name__=='__main__':
    exercise(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve(),int(sys.argv[3]))
