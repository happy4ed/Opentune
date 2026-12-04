"""A pretend company network: a proxy that wants a Basic sign-in and inspects HTTPS with its own root,
and a plain proxy that passes CONNECT through. For testing OpenTune's network settings only."""
import base64, http.server, select, socket, socketserver, ssl, sys, threading

CERTS = sys.argv[1]
INSPECT_PORT, PLAIN_PORT, TLS_PORT = 18080, 18081, 18443
GOOD = "Basic " + base64.b64encode(b"alice:secret").decode()

class Site(http.server.BaseHTTPRequestHandler):
    def do_HEAD(self):
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
    do_GET = do_HEAD
    def log_message(self, *a): pass

def tls_server():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", TLS_PORT), Site)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{CERTS}/fullchain.crt", f"{CERTS}/leaf.key")
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    srv.serve_forever()

def pipe(a, b):
    socks = [a, b]
    try:
        while True:
            r, _, _ = select.select(socks, [], [], 30)
            if not r: return
            for s in r:
                data = s.recv(65536)
                if not data: return
                (b if s is a else a).sendall(data)
    finally:
        a.close(); b.close()

def make_proxy(inspect):
    class Proxy(socketserver.StreamRequestHandler):
        def handle(self):
            head = b""
            while b"\r\n\r\n" not in head:
                chunk = self.connection.recv(4096)
                if not chunk: return
                head += chunk
            lines = head.split(b"\r\n\r\n")[0].decode().split("\r\n")
            method, target, _ = lines[0].split(" ", 2)
            headers = {l.split(":", 1)[0].lower(): l.split(":", 1)[1].strip() for l in lines[1:] if ":" in l}
            print(("inspect" if inspect else "plain"), method, target, "auth=" + ("yes" if "proxy-authorization" in headers else "no"), flush=True)
            if inspect and headers.get("proxy-authorization") != GOOD:
                self.connection.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="corp"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
                return
            if method != "CONNECT":
                self.connection.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"); return
            host, port = target.rsplit(":", 1)
            upstream = socket.create_connection(("127.0.0.1", TLS_PORT) if inspect else (host, int(port)), timeout=15)
            self.connection.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            pipe(self.connection, upstream)
    return Proxy

class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True; daemon_threads = True

threading.Thread(target=tls_server, daemon=True).start()
threading.Thread(target=Server(("127.0.0.1", PLAIN_PORT), make_proxy(False)).serve_forever, daemon=True).start()
print("ready", flush=True)
Server(("127.0.0.1", INSPECT_PORT), make_proxy(True)).serve_forever()
