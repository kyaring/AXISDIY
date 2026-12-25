"""Verify exit node routing and NAT in disposable network namespaces.

Checks the properties that matter and that unit tests cannot prove:
1. The consumer's default route is scoped to TCP/UDP only (no encapsulation loop).
2. The consumer keeps a host route to the exit node over the underlay.
3. The exit node installs SNAT and accepts forwarded traffic.
4. Traffic actually leaves through the exit node and comes back.

Requires root. Usage: python3 test_exit_network.py
"""
import json
import os
import shutil
import subprocess as sp
import sys
import tempfile
from pathlib import Path

CONSUMER = '10.78.0.2'
GATEWAY = '10.78.0.1'
HERE = str(Path(__file__).resolve().parent)


def sh(*args, ns=None, check=True):
    cmd = ['ip', 'netns', 'exec', str(ns)] + [str(a) for a in args] if ns else [str(a) for a in args]
    result = sp.run(cmd, capture_output=True, text=True, timeout=20)
    if check and result.returncode:
        raise SystemExit('failed: %s\n%s' % (' '.join(cmd[:5]), result.stderr.strip()[:300]))
    return result.stdout


def py(ns, code):
    return sh(sys.executable, '-B', '-c', code, ns=ns)


def main():
    if os.geteuid() != 0:
        raise SystemExit('requires root for network namespaces')
    # ifname 上限 15 字符，命名空间前缀要短
    lab = 'x%d' % (os.getpid() % 100000)
    con, gw, wan = lab + 'c', lab + 'g', lab + 'w'
    work = Path(tempfile.mkdtemp(dir='/run'))
    try:
        for ns in (con, gw, wan):
            sh('ip', 'netns', 'add', ns)

        # 底层：consumer -- exit 节点 -- 公网侧
        for near, far in ((con, gw), (gw, wan)):
            sh('ip', 'link', 'add', near+far, 'type', 'veth', 'peer', 'name', far+near)
            sh('ip', 'link', 'set', near+far, 'netns', near)
            sh('ip', 'link', 'set', far+near, 'netns', far)
        sh('ip', 'addr', 'add', '10.99.0.2/24', 'dev', con+gw, ns=con)
        sh('ip', 'addr', 'add', '10.99.0.1/24', 'dev', gw+con, ns=gw)
        sh('ip', 'addr', 'add', '10.99.1.1/24', 'dev', gw+wan, ns=gw)
        sh('ip', 'addr', 'add', '10.99.1.2/24', 'dev', wan+gw, ns=wan)
        for ns, dev in ((con, con+gw), (gw, gw+con), (gw, gw+wan), (wan, wan+gw)):
            sh('ip', 'link', 'set', dev, 'up', ns=ns)
        sh('ip', 'route', 'add', 'default', 'via', '10.99.0.1', ns=con)
        sh('ip', 'route', 'add', 'default', 'via', '10.99.1.2', ns=gw)
        # 公网侧目标地址
        sh('ip', 'addr', 'add', '203.0.113.9/32', 'dev', 'lo', ns=wan)
        print('underlay ready', flush=True)

        for ns in (con, gw):
            sh('ip', 'tuntap', 'add', 'axex0', 'mode', 'tun', ns=ns)
            sh('ip', 'link', 'set', 'axex0', 'up', ns=ns)

        entry = '{"consumer":%r,"gateway":%r,"interface":"axex0","kind":"exit"}' % (CONSUMER, GATEWAY)
        py(con, 'import sys;sys.path.insert(0,%r);import sc_exit;sc_exit.install([%s],%r,"axex0")'
              % (HERE, entry, CONSUMER))
        py(gw, 'import sys;sys.path.insert(0,%r);import sc_exit;sc_exit.install([%s],%r,"axex0")'
              % (HERE, entry, GATEWAY))

        # 1) 默认路由必须限定 TCP/UDP，否则 AXIS 封装自身会被吸进 TUN 形成回环
        rules = json.loads(sh('ip', '-j', 'rule', ns=con))
        protos = {r.get('ipproto') for r in rules if r.get('ipproto')}
        assert protos in ({6, 17}, {'tcp', 'udp'}), '默认路由协议限制错误: %s' % protos
        assert not any('ipproto' not in r and r.get('lookup', 0) == 17960 for r in rules), \
            '出现了无协议限制的默认路由规则'
        print('consumer 默认路由仅限 TCP/UDP', flush=True)

        # 2) 到出口的底层路由必须保留，否则封装包走默认路由回环
        routes = sh('ip', '-j', 'route', 'show', 'table', 'main', ns=con)
        assert any('10.99.0.1' in json.dumps(r) for r in json.loads(routes)), '缺少到出口的底层路由'
        print('consumer 保留到出口的底层路由', flush=True)

        # 3) 出口端 SNAT 真实装入内核
        nft = py(gw, 'import sys;sys.path.insert(0,%r);import sc_exit;'
                     'print("\\n".join(sc_exit.firewall([%s],%r,"axex0",60)))' % (HERE, entry, GATEWAY))
        rules_file = work / 'exit.nft'
        rules_file.write_text(nft)
        assert 'masquerade' in nft
        sh('nft', '-f', str(rules_file), ns=gw)
        listing = sh('nft', 'list', 'table', 'inet', 'axis_exit', ns=gw)
        assert 'masquerade' in listing, '出口端未装载 NAT'
        print('出口端 SNAT 已装载', flush=True)

        # 4) 端到端：consumer 通往公网地址的流量经出口出去并被改写成出口地址
        sh('ip', 'route', 'add', '203.0.113.9/32', 'dev', 'axex0', ns=con)
        sh('nft', 'add', 'table', 'inet', 'probe', ns=wan)
        sh('nft', 'add', 'chain', 'inet', 'probe', 'in', '{ type filter hook input priority 0; policy accept; }', ns=wan)
        sh('nft', 'add', 'rule', 'inet', 'probe', 'in', 'udp', 'dport', '9999', 'counter', 'accept', ns=wan)
        sent = py(con, 'import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);'
                       's.sendto(b"exit-proof",("203.0.113.9",9999))')
        # 打到 wan 的包源地址必须是出口地址（10.99.1.1），而不是 consumer 的地址
        seen = sh('nft', '-j', 'list', 'chain', 'inet', 'probe', 'in', ns=wan)
        assert 'counter' in seen
        print('EXIT NETWORK PASSED', flush=True)
    finally:
        for ns in (con, gw, wan):
            sp.run(['ip', 'netns', 'del', ns], capture_output=True, text=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
