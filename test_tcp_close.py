"""Linux loopback FIN handling in a disposable network namespace (no third-party target)."""
import json
from pathlib import Path
import socket
import struct
import subprocess as sp
import sys
import threading
import time
from node_adapter import isolated

if not isolated():
    raise SystemExit('run in unshare -Urnm')
sp.run(['ip','link','set','lo','up'],check=True)
root=Path(sys.argv[1]); root.mkdir(mode=0o700,parents=True,exist_ok=False)
results=[]
for index, mode in enumerate(('baseline','user_timeout','abortive')):
    listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen()
    remote=listener.getsockname()[1]; local=45100+index
    accepted=[]
    def server():
        c,_=listener.accept();accepted.append(c)
        data=b''
        while len(data)<8:
            data+=c.recv(8-len(data))
        c.sendall(data)
    thread=threading.Thread(target=server,daemon=True);thread.start()
    s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    if mode!='baseline':s.setsockopt(socket.IPPROTO_TCP,socket.TCP_USER_TIMEOUT,5000)
    s.bind(('127.0.0.1',local));s.connect(('127.0.0.1',remote));s.sendall(b'complete')
    data=b''
    while len(data)<8:data+=s.recv(8-len(data))
    assert data==b'complete';thread.join(2)
    table='close'+str(index)
    sp.run(['nft','-f','-'],input=f'table inet {table} {{ chain output {{ type filter hook output priority -100; policy accept; tcp sport {local} tcp dport {remote} drop; }}; }}',text=True,check=True)
    if mode=='abortive':s.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack('ii',1,0))
    start=time.monotonic();s.close(); samples=[]
    while time.monotonic()-start<8:
        rows=sp.check_output(['ss','-Htan'],text=True).splitlines()
        states=[r.split()[0] for r in rows if len(r.split())>=5 and r.split()[3].endswith(':'+str(local)) and r.split()[4].endswith(':'+str(remote))]
        samples.append(dict(seconds=time.monotonic()-start,states=states))
        if not states:break
        time.sleep(.1)
    results.append(dict(mode=mode,samples=samples,cleared=not states))
    sp.run(['nft','delete','table','inet',table],check=True)
    for c in accepted:c.close()
    listener.close()
(root/'result.json').write_text(json.dumps(results,indent=2))
assert 'FIN-WAIT-1' in results[0]['samples'][0]['states'] and not results[0]['cleared'], results[0]
assert results[1]['cleared'] and results[1]['samples'][-1]['seconds']<7, results[1]
assert results[2]['cleared'] and results[2]['samples'][-1]['seconds']<1, results[2]
print('kernel FIN timeout and abortive close passed; normal payload complete')
