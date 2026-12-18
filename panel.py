"""AXIS M1 loopback dashboard. Python 3.10+, Linux iproute2 and iputils."""
import argparse
import json
import subprocess
import threading
import time
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

NODES = {"wjy": "10.252.95.1", "OCI": "10.252.95.2", "HWSG": "10.252.95.3"}
HISTORY = [
    ("wjy", "OCI", 12000, 102, "216.20"), ("OCI", "wjy", 10299, 102, "216.38"),
    ("wjy", "HWSG", 12000, 121, "77.31"), ("HWSG", "wjy", 12000, 121, "77.17"),
    ("OCI", "HWSG", 12000, 121, "156.33"), ("HWSG", "OCI", 12000, 121, "156.43"),
]
lock = threading.Lock()
snapshot = None


def run(args):
    return subprocess.run(args, capture_output=True, timeout=3, check=True).stdout


def interface():
    for link in json.loads(run(["ip", "-j", "-4", "addr", "show"])):
        if any(addr["local"] == NODES["wjy"] for addr in link["addr_info"]):
            return link["ifname"]
    raise ValueError("missing interface")


def collect(previous):
    nodes = {name: {"address": addr, "reach": "未知", "rx": None, "tx": None,
                    "handshake": "未知（未接入引擎握手数据）"} for name, addr in NODES.items()}
    current = None
    try:
        dev = interface()
    except (OSError, ValueError, subprocess.SubprocessError):
        dev = None
    if dev:
        nodes["wjy"]["reach"] = "本机接口已就绪"
        try:
            stats = Path("/sys/class/net") / dev / "statistics"
            current = (dev, time.monotonic(), *(int((stats / f"{side}_bytes").read_text())
                                                for side in ("rx", "tx")))
            if previous and previous[0] == dev:
                elapsed = current[1] - previous[1]
                for index, side in enumerate(("rx", "tx"), 2):
                    delta = current[index] - previous[index]
                    if 0 < elapsed <= 45 and delta >= 0:
                        nodes["wjy"][side] = round(delta / elapsed, 1)
        except (OSError, ValueError):
            current = None
        for name in ("OCI", "HWSG"):
            try:
                run(["ping", "-n", "-I", dev, "-c", "1", "-W", "1", NODES[name]])
                nodes[name]["reach"] = "从 wjy 可达"
            except subprocess.CalledProcessError as error:
                nodes[name]["reach"] = "本次无应答" if error.returncode == 1 else "未知（探测失败）"
            except (OSError, subprocess.SubprocessError):
                nodes[name]["reach"] = "未知（探测失败）"
    else:
        for node in nodes.values():
            node["reach"] = "未知（未取得 wjy 隧道接口）"
    return {"time": time.time(), "nodes": nodes}, current


def sampler():
    global snapshot
    previous = None
    while True:
        sample, previous = collect(previous)
        with lock:
            snapshot = sample
        time.sleep(10)


def table(headers, rows):
    def row(cells, tag):
        return "<tr>" + "".join(f"<{tag}>{escape(str(c))}</{tag}>" for c in cells) + "</tr>"
    return "<div><table><thead>" + row(headers, "th") + "</thead><tbody>" + "".join(
        row(cells, "td") for cells in rows) + "</tbody></table></div>"


def loss(received, sent):
    return str((Decimal(100 * (sent - received)) / sent).quantize(Decimal(".01"), rounding=ROUND_HALF_UP)) + "%"


def render(sample):
    live = "<p>等待首次采集</p>"
    if sample:
        stale = time.time() - sample["time"] > 45
        stamp = datetime.fromtimestamp(sample["time"], timezone.utc).strftime("%F %T UTC")
        rows = []
        for name, node in sample["nodes"].items():
            def rate(side):
                if stale:
                    return "未知（过期）"
                if node[side] is None:
                    return "未知（缺连续样本）" if name == "wjy" else "未知（无远端采集）"
                return f"{node[side]:,.1f}"
            rows.append((name, node["address"], "未知（过期）" if stale else node["reach"],
                         node["handshake"], rate("rx"), rate("tx")))
        live = f"<p>采集于 {stamp}</p>" + table(
            ["节点", "隧道地址", "可达状态", "握手年龄", "接收 B/s", "发送 B/s"], rows)
    udp = [(f"{a} → {b}", 12000, n, loss(n, 12000)) for a,b,n,_,_ in HISTORY]
    ping = [(f"{a} → {b}", f"{p}/121", loss(p,121), r) for a,b,_,p,r in HISTORY]
    return ("""<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<meta http-equiv="refresh" content="10"><title>AXIS 网络总览</title><style>
*{box-sizing:border-box}body{font:16px/1.6 system-ui,sans-serif;background:#f1f5f4;color:#173530;margin:0}
main{max-width:1080px;margin:auto;padding:24px}h1{font-size:2.4rem}h2{margin:32px 0 6px}
div{overflow:auto;background:white;border:1px solid #cadad4;border-radius:8px}table{border-collapse:collapse;width:100%}
th,td{text-align:left;white-space:nowrap;padding:9px 14px;border-bottom:1px solid #e2ebe7}th{background:#deebe6}
td{font-variant-numeric:tabular-nums}p{color:#415f56}</style><main><h1>AXIS 网络总览</h1><h2>实时节点状态</h2>"""
            + live + "<h2>历史单向 UDP 质量</h2><p>2026-12-18 · 每方向 10 分钟 · 20 包/秒 · 1200 字节/包</p>"
            + table(["方向", "发送", "去重接收", "丢包率"], udp)
            + "<h2>历史 ping 往返测试</h2><p>同日独立测量 · 每方向 121 次 · 每秒一次</p>"
            + table(["发起端 → 目标", "应答 / 请求", "往返丢包率", "平均 RTT (ms)"], ping)
            + "</main></html>").encode()


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/":
            self.send_error(404)
            return
        with lock:
            page = render(snapshot)
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=18743)
    args = parser.parse_args()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    threading.Thread(target=sampler, daemon=True).start()
    server.serve_forever()
