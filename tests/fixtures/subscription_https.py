"""Ephemeral loopback HTTPS source with a private test CA, no external traffic."""
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import gzip
import os
import ssl
import subprocess
import zlib

os.umask(0o077)

def openssl(*args):
    subprocess.run(["openssl", *args], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

openssl("req", "-new", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-subj", "/CN=Eivro Test CA", "-keyout", "ca.key", "-out", "ca.crt", "-days", "1",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
openssl("req", "-new", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
        "-subj", "/CN=TEST", "-keyout", "leaf.key", "-out", "leaf.csr")
Path("extensions").write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n")
openssl("x509", "-req", "-in", "leaf.csr", "-days", "1", "-CA", "ca.crt", "-CAkey", "ca.key",
        "-CAcreateserial", "-out", "leaf.crt", "-extfile", "extensions")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        if self.path in ["/redirect", "/downgrade", "/userinfo"]:
            self.send_response(302)
            targets = {
                "/redirect": "/subscription",
                "/downgrade": "http://127.0.0.1/not-allowed",
                "/userinfo": "https://synthetic:private-token@localhost/denied"
            }
            self.send_header("Location", targets[self.path])
            self.end_headers()
            return
        data = b"x" * (2 * 1024 * 1024 + 1) if self.path == "/oversize" else b"trojan://synthetic@edge.example:443"
        body = zlib.compress(data) if self.path == "/deflate" else gzip.compress(data)
        if self.path == "/truncated":
            body = body[:-5]
        self.send_response(200)
        if self.path == "/html":
            self.send_header("Content-Type", "Text/HTML; charset=utf-8")
        self.send_header("Profile-Title", "Example")
        self.send_header("Content-Encoding", "deflate" if self.path == "/deflate" else "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

server = HTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("leaf.crt", "leaf.key")
server.socket = context.wrap_socket(server.socket, server_side=True)
print(server.server_port, flush=True)
server.serve_forever()
