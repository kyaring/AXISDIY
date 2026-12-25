"""IPv4 subnet adaptation over authenticated Mesh /32 peers (no NAT)."""
import hashlib
import ipaddress as ip
import json
import subprocess as sp


def run(*args):
    return sp.check_output(list(map(str,args)), text=True, timeout=5)


def links():
    return json.loads(run('ip','-j','link'))


def cleanup():
    # This runtime is only used in Client's dedicated namespace.
    for row in json.loads(run('ip','-j','-N','rule')):
        if 17840 <= row.get('priority', 0) < 17940 and str(row.get('protocol')) == '186':
            run('ip','rule','del','priority',row['priority'])
    for link in links():
        if link['ifname'].startswith('axsn'):
            result = sp.run(['ip','link','del',link['ifname']],capture_output=True,text=True,timeout=5)
            # The helper may close its last TUN fd between enumeration and deletion.
            if result.returncode and link['ifname'] in {x['ifname'] for x in links()}:
                raise OSError(result.stderr.strip())


def normalized(entries, own, protected=()):
    own = str(ip.IPv4Address(own))
    result = []
    for e in entries:
        e = dict(e)
        e['consumer'] = str(ip.IPv4Address(e['consumer']))
        e['gateway'] = str(ip.IPv4Address(e['gateway']))
        net = ip.IPv4Network(e['prefix'])
        if not any(net.subnet_of(ip.IPv4Network(n)) for n in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')):
            raise ValueError('only private IPv4 subnet LANs supported')
        if own not in (e['consumer'], e['gateway']) or e['consumer'] == e['gateway']:
            raise ValueError('invalid subnet recipient')
        if any(ip.IPv4Address(a) in net for a in (e['consumer'], e['gateway'], *protected)):
            raise ValueError('subnet intersects control or overlay address')
        if e['proto'] not in ('tcp','udp') or type(e['port']) is not int or not 1 <= e['port'] <= 65535:
            raise ValueError('invalid subnet service')
        e['prefix'] = str(net)
        e['interface'] = 'axsn'+hashlib.sha256((e['consumer']+' '+e['gateway']).encode()).hexdigest()[:10]
        result.append(e)
    return result


def install(entries, own, mesh):
    pairs = {}
    for e in entries:
        pairs[e['interface']] = e
    if len(pairs) > 90:
        raise ValueError('too many subnet pairs')
    if any(17840 <= row.get('priority',0) < 17940 for row in json.loads(run('ip','-j','-N','rule'))):
        raise ValueError('subnet policy rule range already in use')
    # Verify LAN reachability without ever installing an underlay/default route.
    routes = json.loads(run('ip','-j','route','show','table','main'))
    for e in entries:
        net = ip.IPv4Network(e['prefix'])
        if any(r.get('gateway') and ip.IPv4Address(r['gateway']) in net for r in routes):
            raise ValueError('subnet contains an underlay next hop')
        if own == e['gateway']:
            if not any(r.get('dev','').startswith(('axis','axsn')) is False and
                       r.get('dst') not in (None,'default') and
                       net.subnet_of(ip.IPv4Network(r['dst'],strict=False)) for r in routes):
                raise ValueError('gateway requires an existing LAN route')
        else:
            if any(r.get('dst') not in (None,'default') and
                   not r.get('dev','').startswith('axis') and
                   net.overlaps(ip.IPv4Network(r['dst'],strict=False)) for r in routes):
                raise ValueError('subnet conflicts with local underlay route')
    for idx, (name,e) in enumerate(sorted(pairs.items())):
        remote = e['gateway'] if own == e['consumer'] else e['consumer']
        # The supervised helper owns this TUN; closing its fd removes the routes.
        if name not in {x['ifname'] for x in links()}:
            raise OSError('subnet helper interface unavailable')
        # Mesh IPv4 MTU minus the extra IPv4 header.
        mtu = next(x['mtu'] for x in links() if x['ifname'] == mesh)
        run('ip','link','set',name,'mtu',max(576,mtu-20),'up')
        run('sysctl','-qw',f'net.ipv4.conf.{name}.rp_filter=0')
        if own == e['gateway']:
            table = 17840 + idx
            run('ip','route','replace','table',table,remote+'/32','dev',name)
            for prefix in sorted({x['prefix'] for x in entries if x['interface']==name}):
                run('ip','rule','add','priority',table,'from',prefix,'to',remote+'/32','table',table,'protocol','186')
        else:
            for prefix in sorted({x['prefix'] for x in entries if x['interface']==name}):
                run('ip','route','add',prefix,'dev',name,'src',own)
    if entries:
        run('sysctl','-qw','net.ipv4.conf.all.rp_filter=0')
        if any(own == e['gateway'] for e in entries):
            run('sysctl','-qw','net.ipv4.ip_forward=1')


def firewall(entries, own, mesh, seconds):
    """Rules in axis_direct, so no accept can bypass the existing terminal drop."""
    lines = []
    if entries and seconds > 0:
        lines += ['add set inet axis_direct sn_peers { type ipv4_addr . ipv4_addr; flags timeout; }', 'flush set inet axis_direct sn_peers']
        pairs = sorted({(e['consumer'], e['gateway']) for e in entries})
        for a,b in pairs:
            for src,dst in ((a,b),(b,a)):
                lines.append(f'add element inet axis_direct sn_peers {{ {src} . {dst} timeout {seconds}s }}')
        for chain,direction in (('input','iifname'),('output','oifname')):
            lines.append(f'add rule inet axis_direct {chain} {direction} "{mesh}" ip protocol 4 ip saddr . ip daddr @sn_peers counter accept')
        for i,e in enumerate(entries):
            name, consumer, net, proto, port = (e[k] for k in ('interface','consumer','prefix','proto','port'))
            s = f'sn_{i}'
            lines += [f'add set inet axis_direct {s} {{ type ipv4_addr; flags interval,timeout; }}',
                      f'flush set inet axis_direct {s}',
                      f'add element inet axis_direct {s} {{ {net} timeout {seconds}s }}']
            original_chain,reply_chain = ('output','input') if own == consumer else ('forward','forward')
            original_dir,reply_dir = ('oifname','iifname') if own == consumer else ('iifname','oifname')
            lines.append(f'add rule inet axis_direct {original_chain} {original_dir} "{name}" ip saddr {consumer} ip daddr @{s} {proto} dport {port} ct direction original counter accept')
            lines.append(f'add rule inet axis_direct {reply_chain} {reply_dir} "{name}" ip daddr {consumer} ip saddr @{s} {proto} sport {port} ct state established ct direction reply counter accept')
    # IPIP addressed to our overlay identity must arrive over the authenticated mesh.
    if own:
        lines.append(f'add rule inet axis_direct input ip daddr {own} ip protocol 4 counter drop')
    for chain,direction in (('input','iifname'),('output','oifname'),('forward','iifname'),('forward','oifname')):
        lines.append(f'add rule inet axis_direct {chain} {direction} "axsn*" counter drop')
    if any(own == e['gateway'] for e in entries):
        # Enabling forwarding must not enable unrelated LAN/underlay transit.
        lines.append('add rule inet axis_direct forward counter drop')
    return lines


def _accepts(entry, own, outer_source, inner_source, inner_destination):
    """Endpoint-prefix binding, widened for exit nodes which carry all destinations."""
    if entry.get('kind') == 'exit':
        if own == entry['gateway']:
            return outer_source == entry['consumer'] and inner_source == entry['consumer']
        return outer_source == entry['gateway'] and inner_destination == own
    if own == entry['gateway']:
        return (outer_source == entry['consumer'] and inner_source == entry['consumer']
                and ip.IPv4Address(inner_destination) in ip.IPv4Network(entry['prefix']))
    return (outer_source == entry['gateway'] and inner_destination == own
            and ip.IPv4Address(inner_source) in ip.IPv4Network(entry['prefix']))


def _encapsulate(packet, remote, own):
    """Raw IPIP datagrams are addressed by sendto; the kernel adds the outer header."""
    return packet


def supervise(path):
    """TUN/IPIP bridge. All received outer packets already traverse Mesh and nft INPUT."""
    import ctypes
    import fcntl
    import os
    from pathlib import Path
    import select
    import signal
    import socket
    import struct
    import time
    state = Path(path)
    parent = os.getppid()
    ctypes.CDLL(None).prctl(1, signal.SIGTERM, 0, 0, 0)
    if os.getppid() != parent or parent == 1:
        return
    cfg = json.loads(state.read_text())
    entries, own, mesh = cfg['entries'], cfg['own'], cfg['mesh']
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IPIP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, mesh.encode()+b'\0')
    sock.bind((own, 0))
    sock.setblocking(False)
    pairs = {}
    fds = {}
    for e in entries:
        name = e['interface']
        if name in pairs:
            continue
        remote = e['gateway'] if own == e['consumer'] else e['consumer']
        fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
        fcntl.ioctl(fd, 0x400454ca, struct.pack('16sH',name.encode(),0x0001|0x1000))
        pairs[name] = (fd, remote)
        fds[fd] = remote
        # 新建的 TUN 默认是 DOWN，必须显式拉起；否则包只进队列，永远不流动。
        # 子网条目由 install() 负责置 up，出口条目没有那道工序，只能在这里统一做。
        sp.run(['ip', 'link', 'set', name, 'up'], capture_output=True, timeout=5)
        # 严格反向路径校验会丢弃来自 overlay 的 IPIP 包。内核默认值因发行版而异
        # （Debian 系 default.rp_filter 可为 2），必须在收包接口上关掉。
        for key in (f'net.ipv4.conf.{name}.rp_filter', f'net.ipv4.conf.{mesh}.rp_filter',
                    'net.ipv4.conf.all.rp_filter'):
            sp.run(['sysctl', '-qw', key + '=0'], capture_output=True, timeout=5)
    incoming = {remote for fd,remote in pairs.values()}
    last_error = 0
    # The state file is only written after signature and monotonic lease validation.
    while True:
        renewed = json.loads(state.read_text())
        if any(renewed[k] != cfg[k] for k in ('entries','own','mesh')):
            return
        if time.monotonic() >= renewed['deadline']:
            return
        ready,_,_ = select.select([sock,*fds],[],[],max(0,min(.2,renewed['deadline']-time.monotonic())))
        for source in ready:
            if source is sock:
                packet,addr = sock.recvfrom(65535)
                if addr[0] not in incoming or len(packet)<40 or packet[0]>>4 != 4:
                    continue
                offset = (packet[0]&15)*4
                inner = packet[offset:]
                if len(inner)<20 or inner[0]>>4 != 4:
                    continue
                # Explicit endpoint-prefix binding before TUN injection.
                src, dst = socket.inet_ntoa(inner[12:16]), socket.inet_ntoa(inner[16:20])
                allowed = next((e for e in entries if _accepts(e, own, addr[0], src, dst)), None)
                if allowed:
                    os.write(pairs[allowed['interface']][0],inner)
            else:
                packet = os.read(source,65535)
                try:
                    sock.sendto(_encapsulate(packet, fds[source], own), (fds[source], 0))
                except OSError as error:
                    if time.monotonic()-last_error > 30:
                        print('subnet path send failed:', error, flush=True)  # No coordinator fallback.
                        last_error = time.monotonic()
