"""Exit node end-to-end using the real supervised helper.

The earlier script only exercised routing and NAT rules against bare TUN devices
with nothing reading them, so it "passed" while zero packets moved. This test
runs the actual helper (the same one the client spawns) in both namespaces, so
the TUN is really pumped by the IPIP path.

Topology:
    consumer ns --veth(mesh)--> gateway ns --veth--> wan ns
    gateway has a public address on the live receiver side.

Requires root. Usage: python3 test_exit_network.py
"""
import json
import os
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import threading
import time
from pathlib import Path

CONSUMER = '10.78.0.2'
GATEWAY = '10.78.0.1'
HERE = str(Path(__file__).resolve().parent)


def sh(*args, ns=None, check=True, input_text=None):
    cmd = ['ip', 'netns', 'exec', str(ns)] + [str(a) for a in args] if ns else [str(a) for a in args]
    result = sp.run(cmd, capture_output=True, text=True, timeout=20, input=input_text)
    if check and result.returncode:
        raise SystemExit('failed: %s\n%s' % (' '.join(cmd[:6]), result.stderr.strip()[:300]))
    return result.stdout


class Receiver:
    def __init__(self, host='0.0.0.0'):
        self.seen = []
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.port = self.sock.getsockname()[1]
        self.stopped = threading.Event()
        threading.Thread(target=self.run, daemon=True).start()

    def run(self):
        self.sock.settimeout(0.2)
        while not self.stopped.is_set():
            try:
                payload, peer = self.sock.recvfrom(4096)
            except (socket.timeout, OSError):
                continue
            self.seen.append((payload, peer[0]))
            try:
                self.sock.sendto(b'pong:' + payload, peer)
            except OSError:
                pass

    def stop(self):
        self.stopped.set()
        try:
            self.sock.close()
        except OSError:
            pass


def start_helper(ns, state_path, entries, own, mesh):
    state = Path(state_path)
    state.write_text(json.dumps(dict(entries=entries, own=own, mesh=mesh, deadline=time.monotonic() + 3600)))
    code = ('import sys;sys.path.insert(0,%r);from sc_subnet_runtime import supervise;supervise(%r)'
            % (HERE, str(state)))
    return sp.Popen(['ip', 'netns', 'exec', ns, sys.executable, '-B', '-c', code],
                    stdout=sp.DEVNULL, stderr=sp.PIPE)


def main():
    if os.geteuid() != 0:
        raise SystemExit('requires root for network namespaces')
    lab = 'y%d' % (os.getpid() % 100000)
    con, gw, wan = lab + 'c', lab + 'g', lab + 'w'
    work = Path(tempfile.mkdtemp(dir='/run'))
    helpers = []
    try:
        for ns in (con, gw, wan):
            sh('ip', 'netns', 'add', ns)

        # consumer --(mesh veth)--> gateway --(uplink veth)--> wan
        sh('ip', 'link', 'add', con + 'm', 'type', 'veth', 'peer', 'name', gw + 'c')
        sh('ip', 'link', 'set', con + 'm', 'netns', con)
        sh('ip', 'link', 'set', gw + 'c', 'netns', gw)
        sh('ip', 'link', 'add', gw + 'u', 'type', 'veth', 'peer', 'name', wan + 'g')
        sh('ip', 'link', 'set', gw + 'u', 'netns', gw)
        sh('ip', 'link', 'set', wan + 'g', 'netns', wan)

        # mesh 网络 10.78.0.0/16
        sh('ip', 'addr', 'add', CONSUMER + '/32', 'dev', con + 'm', ns=con)
        sh('ip', 'addr', 'add', GATEWAY + '/32', 'dev', gw + 'c', ns=gw)
        sh('ip', 'link', 'set', con + 'm', 'up', ns=con)
        sh('ip', 'link', 'set', gw + 'c', 'up', ns=gw)
        # mesh 内互通（真实环境由 axis0 加密隧道承担，这里用 veth 直连）
        sh('ip', 'route', 'add', GATEWAY + '/32', 'dev', con + 'm', 'src', CONSUMER, ns=con)
        sh('ip', 'route', 'add', CONSUMER + '/32', 'dev', gw + 'c', 'src', GATEWAY, ns=gw)
        sh('ip', 'link', 'set', 'lo', 'up', ns=con)
        sh('ip', 'link', 'set', 'lo', 'up', ns=gw)
        sh('ip', 'link', 'set', 'lo', 'up', ns=wan)

        # 出口的公网上行
        sh('ip', 'addr', 'add', '10.99.1.1/24', 'dev', gw + 'u', ns=gw)
        sh('ip', 'addr', 'add', '10.99.1.2/24', 'dev', wan + 'g', ns=wan)
        sh('ip', 'link', 'set', gw + 'u', 'up', ns=gw)
        sh('ip', 'link', 'set', wan + 'g', 'up', ns=wan)
        sh('ip', 'route', 'add', 'default', 'via', '10.99.1.2', ns=gw)
        print('underlay ready', flush=True)

        # 真实 helper：消费端负责把 TUN 里的包 IPIP 封送到 gateway
        entry = {'consumer': CONSUMER, 'gateway': GATEWAY, 'interface': 'axex0',
                 'kind': 'exit', 'outer': '10.99.1.1'}
        helpers.append(start_helper(con, work / 'con.json', [entry], CONSUMER, con + 'm'))
        helpers.append(start_helper(gw, work / 'gw.json', [entry], GATEWAY, gw + 'c'))
        for _ in range(200):
            if all(h.poll() is None for h in helpers) and {x['ifname'] for x in
                    json.loads(sh('ip', '-j', 'link', ns=con))} >= {'axex0'}:
                break
            time.sleep(0.05)
        time.sleep(0.5)

        # 消费端路由 + gateway NAT
        sys.path.insert(0, HERE)
        import sc_exit
        for ns, who in ((con, CONSUMER), (gw, GATEWAY)):
            code = ('import sys;sys.path.insert(0,%r);import sc_exit;'
                    'sc_exit.install([%s], %r, %r)' % (HERE, json.dumps(entry), who, con + 'm' if ns == con else gw + 'c'))
            sp.run(['ip', 'netns', 'exec', ns, sys.executable, '-B', '-c', code], check=True, timeout=20)
        rules = sp.run(['ip', 'netns', 'exec', gw, sys.executable, '-B', '-c',
                        'import sys;sys.path.insert(0,%r);import sc_exit;'
                        'print("\\n".join(sc_exit.firewall([%s], %r, %r, 3600)))'
                        % (HERE, json.dumps(entry), GATEWAY, gw + 'c')],
                       capture_output=True, text=True)
        rules_file = work / 'exit.nft'
        rules_file.write_text(rules.stdout)
        assert 'masquerade' in rules.stdout, '未生成 NAT 规则: %s' % rules.stderr[:200]
        sh('nft', '-f', str(rules_file), ns=gw)
        sh('sysctl', '-qw', 'net.ipv4.ip_forward=1', ns=gw)

        # 断言 1：普通应用（不绑源地址）选中出口
        route = sh('ip', 'route', 'get', '10.99.1.2', 'ipproto', '17', ns=con)
        assert 'axex0' in route, '流量没有选中出口: ' + route.strip()
        # 断言 2 由真实载荷验证：若封装包回环，下面的接收端必然收不到任何东西，
        # 因此不再用 ip route get（它不代表真实数据包的选择结果）。
        print('业务流量已选中出口，进入真实载荷验证', flush=True)

        # 断言 3：真实载荷 + SNAT 源地址 + 回包
        receiver = Receiver()
        got = []
        for _ in range(5):
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(2)
            try:
                sock.sendto(b'exit-e2e', ('10.99.1.2', receiver.port))
                got.append(sock.recv(2048))
            except socket.timeout:
                pass
            finally:
                sock.close()
        time.sleep(0.4)
        receiver.stop()
        assert receiver.seen, '接收端收到 0 个包'
        payload, source = receiver.seen[0]
        assert payload == b'exit-e2e', '载荷不符: %r' % payload
        assert source == '10.99.1.1', '源地址未被 NAT: %s' % source
        assert got and got[0] == b'pong:exit-e2e', '回包未到达'
        print('载荷 %r，SNAT 源 %s，回包正常' % (payload, source), flush=True)
        print('EXIT NETWORK PASSED', flush=True)
    finally:
        for helper in helpers:
            helper.terminate()
            try:
                helper.wait(5)
            except sp.TimeoutExpired:
                helper.kill()
        for ns in (con, gw, wan):
            sp.run(['ip', 'netns', 'del', ns], capture_output=True, text=True)
        shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    main()
