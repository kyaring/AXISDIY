"""Measure AXIS overlay TCP throughput on a real or isolated link.

Start the server on the far side of the overlay, then run the client:

    python3 -B bench/tcp_bench.py serve 10.78.0.2 5201
    python3 -B bench/tcp_bench.py run 10.78.0.2 5201 --seconds 10 --streams 1,4
"""
import argparse
import json
import os
import socket
import struct
import subprocess as sp
import sys
import threading
import time
from pathlib import Path

CHUNK = 1 << 20
HEADER = struct.Struct('!Q')


def rss_kb():
    for line in Path('/proc/self/status').read_text().splitlines():
        if line.startswith('VmRSS:'):
            return int(line.split()[1])
    return 0


def cpu_sample():
    """Return (wall, cpu_seconds) for this process tree."""
    import resource
    usage = resource.getrusage(resource.RUSAGE_SELF)
    child = resource.getrusage(resource.RUSAGE_CHILDREN)
    return time.monotonic(), usage.ru_utime + usage.ru_stime + child.ru_utime + child.ru_stime


def serve(host, port):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((host, port))
    listener.listen(64)
    print(f'listening {host}:{port}', flush=True)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=feed, args=(conn,), daemon=True).start()


def feed(conn):
    """Read the requested byte count, then stream exactly that many bytes."""
    try:
        want = HEADER.unpack(recv_exact(conn, HEADER.size))[0]
        payload = b'x' * CHUNK
        sent = 0
        while sent < want:
            n = min(CHUNK, want - sent)
            conn.sendall(payload[:n])
            sent += n
    except OSError:
        pass
    finally:
        conn.close()


def recv_exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise OSError('short read')
        buf += chunk
    return bytes(buf)


def client_once(host, port, seconds):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    start = time.monotonic()
    sock.connect((host, port))
    connect = time.monotonic() - start
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    total = int(seconds * 200e6)  # request enough; we stop by time, not by size
    sock.sendall(HEADER.pack(total))
    begin = time.monotonic()
    received = 0
    rtt = []
    while True:
        chunk = sock.recv(1 << 18)
        if not chunk:
            break
        received += len(chunk)
        now = time.monotonic()
        if now - begin >= seconds:
            break
    elapsed = time.monotonic() - begin
    sock.close()
    return dict(bytes=received, seconds=elapsed, connect_s=round(connect, 4),
                mbps=round(received * 8 / elapsed / 1e6, 2))


def run_streams(host, port, seconds, streams):
    results = []
    lock = threading.Lock()

    def worker():
        try:
            r = client_once(host, port, seconds)
        except OSError as error:
            r = dict(error=str(error), bytes=0, seconds=0, mbps=0)
        with lock:
            results.append(r)

    wall0, cpu0 = cpu_sample()
    threads = [threading.Thread(target=worker) for _ in range(streams)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    wall1, cpu1 = cpu_sample()
    total_bytes = sum(r['bytes'] for r in results)
    elapsed = wall1 - wall0
    return dict(
        streams=streams,
        mbps_total=round(total_bytes * 8 / elapsed / 1e6, 2) if elapsed else 0,
        mbps_sum=round(sum(r['mbps'] for r in results), 2),
        cpu_percent=round((cpu1 - cpu0) / elapsed * 100, 1) if elapsed else 0,
        rss_mb=round(rss_kb() / 1024, 1),
        connect_s=sorted(r.get('connect_s', 0) for r in results),
        per_stream=results,
    )


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest='mode', required=True)
    s = sub.add_parser('serve')
    s.add_argument('host')
    s.add_argument('port', type=int)
    r = sub.add_parser('run')
    r.add_argument('host')
    r.add_argument('port', type=int)
    r.add_argument('--seconds', type=float, default=10)
    r.add_argument('--streams', default='1,4')
    r.add_argument('--out', type=Path)
    args = parser.parse_args()

    if args.mode == 'serve':
        serve(args.host, args.port)
        return

    report = dict(target=f'{args.host}:{args.port}', seconds=args.seconds,
                  started=time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
                  runs=[])
    for streams in [int(x) for x in args.streams.split(',') if x.strip()]:
        report['runs'].append(run_streams(args.host, args.port, args.seconds, streams))
    text = json.dumps(report, indent=2)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + '\n')
    print(text)


if __name__ == '__main__':
    main()
