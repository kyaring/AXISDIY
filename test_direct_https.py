"""Real HTTPS business traffic on a persistent connection in the isolated lab."""
import json
from pathlib import Path
import subprocess as sp
import sys
import time
from test_sc_network import until


class HTTPSProbe:
    def __init__(self, tmp, address, launch, run):
        self.tmp, self.address = tmp, address
        self.seq = 0
        cert, key = tmp/'business-cert', tmp/'business-key'
        run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-days', '1', '-subj', '/CN=business',
            '-addext', 'subjectAltName=IP:'+address, '-keyout', key, '-out', cert)
        self.cert = cert
        script = str(Path(__file__).resolve())
        for port in (9443, 9444):
            launch('home', sys.executable, '-B', script, 'serve', str(port), str(cert), str(key))
        launch('mobile', sys.executable, '-B', script, 'client', str(tmp), address)

    def request(self):
        self.seq += 1
        command = self.tmp/'https-command'
        command.write_text(str(self.seq))
        result = self.tmp/'https-result'
        def ready():
            try:
                return json.loads(result.read_text())['seq'] == self.seq
            except (FileNotFoundError, ValueError):
                return False
        until(ready)
        reply = json.loads(result.read_text())
        with (self.tmp/'https-evidence.jsonl').open('a') as out:
            out.write(json.dumps(reply)+'\n')
        return reply

    def allowed(self):
        return self.request()['ok']

    def denied_port(self):
        return sp.run(['ip', 'netns', 'exec', 'mobile', 'curl', '--noproxy', '*',
                       '--cacert', str(self.cert), '--max-time', '2', '-fsS',
                       'https://'+self.address+':9444/proof'],
                      stdout=sp.DEVNULL, stderr=sp.DEVNULL).returncode != 0


if __name__ == '__main__':
    if sys.argv[1] == 'serve':
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import ssl
        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def do_GET(self):
                body = b'axis-https-business-proof'
                self.send_response(200)
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            def log_message(self, *args):
                pass
        server = ThreadingHTTPServer(('0.0.0.0', int(sys.argv[2])), Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(sys.argv[3], sys.argv[4])
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
    else:
        import http.client
        import ssl
        root, address = Path(sys.argv[2]), sys.argv[3]
        ctx = ssl.create_default_context(cafile=str(root/'business-cert'))
        conn, previous = None, None
        while True:
            command = root/'https-command'
            seq = command.read_text() if command.exists() else ''
            if not seq or seq == previous:
                time.sleep(.05)
                continue
            previous = seq
            port = None
            try:
                if conn is None:
                    conn = http.client.HTTPSConnection(address, 9443, context=ctx, timeout=2)
                    conn.connect()
                port = conn.sock.getsockname()[1]
                conn.request('GET', '/proof')
                response = conn.getresponse()
                ok = response.status == 200 and response.read() == b'axis-https-business-proof'
                result = dict(seq=int(seq), ok=ok, source_port=port)
            except (OSError, http.client.HTTPException) as error:
                result = dict(seq=int(seq), ok=False, source_port=port, error=type(error).__name__)
                if conn is not None:
                    conn.close()
                conn = None
            pending = root/'https-result.next'
            pending.write_text(json.dumps(result))
            pending.replace(root/'https-result')
