"""Read-only socket evidence for isolated peer TCP functional tests."""
import json
from pathlib import Path
import re
import sys


def monitor(launch, root, nodes, port):
    code = '''import json,subprocess,time
from pathlib import Path
out=Path(PATH)
while True:
 rows=subprocess.check_output(['ss','-Htan'],text=True).splitlines()
 rows=[r for r in rows if len(r.split())>=5 and r.split()[3].endswith(':'+str(PORT)) and r.split()[4].endswith(':'+str(PORT))]
 with out.open('a') as f: f.write(json.dumps({'time':time.monotonic(),'rows':rows})+'\\n')
 time.sleep(.2)
'''
    return [launch(n,sys.executable,'-B','-c',code.replace('PATH',repr(str(root/(n+'-tcp-states.jsonl')))).replace('PORT',str(port))) for n in nodes]


def verify(root, nodes):
    result = {}
    for node in nodes:
        text=(root/node/'network/mesh.log').read_text()
        busy=[int(x) for x in re.findall(r'peer_tcp time=(\d+).*class=local_tuple_busy',text)]
        rows=[json.loads(x) for x in (root/(node+'-tcp-states.jsonl')).read_text().splitlines()]
        fin=[x['time'] for x in rows if any('FIN-WAIT-1' in r for r in x['rows'])]
        result[node]={'tuple_busy_count':len(busy),'tuple_busy_window_seconds':max(busy)-min(busy) if busy else 0,'fin_wait_1_samples':len(fin),'fin_wait_1_window_seconds':max(fin)-min(fin) if fin else 0}
    (root/'tcp-lifecycle.json').write_text(json.dumps(result,indent=2))
    for row in result.values():
        assert row['tuple_busy_window_seconds'] <= 5, result
        assert row['fin_wait_1_window_seconds'] <= 5, result
    return result
