#!/usr/bin/env python3
"""A small control plane for tests: mTLS, long-poll bundles, events. Not for production.

control_plane.py DIR CERT KEY [tls12] [stubborn]
  DIR/offers/<kind>-<sequence>   bundles to hand out
  DIR/requests                   one JSON line per request, with the client's identity
  tls12      offers TLS 1.2 only
  stubborn   ignores the sensor's list of refused bundles
"""
import hashlib
import json
import os
import ssl
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

DIR, CERT, KEY, *MODES = sys.argv[1:]


def next_bundle(query):
    refused = [] if "stubborn" in MODES else query.get("refused", [""])[0].split(",")
    for name in sorted(os.listdir(f"{DIR}/offers"), key=lambda n: -int(n.split("-")[1])):
        kind, sequence = name.split("-")
        body = open(f"{DIR}/offers/{name}", "rb").read()
        if int(sequence) > int(query[f"{kind}_after"][0]) and hashlib.sha256(body).hexdigest() not in refused:
            return body


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def setup(self):
        self.request.settimeout(5)
        self.request.do_handshake()
        self.request.settimeout(None)
        super().setup()

    def answer(self, status, body=b"", **note):
        identity = [v for k, v in self.request.getpeercert()["subjectAltName"] if k == "URI"]
        with open(f"{DIR}/requests", "a") as f:
            f.write(json.dumps({"path": self.path, "status": status, "from": identity,
                                "tls": self.request.version(), "time": time.time(), **note}) + "\n")
        self.send_response(status)
        if status != 204:
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        query = parse_qs(urlsplit(self.path).query)
        end = time.time() + 3
        while time.time() < end:
            if body := next_bundle(query):
                return self.answer(200, body, sha256=hashlib.sha256(body).hexdigest())
            time.sleep(0.02)
        self.answer(204)

    def do_POST(self):
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.answer(200, b"{}", **{"flows" if self.path == "/v1/telemetry" else "events": data})

    def log_message(self, *_):
        pass


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(CERT, KEY)
context.load_verify_locations(f"{DIR}/tls/ca.pem")
context.verify_mode = ssl.CERT_REQUIRED
if "tls12" in MODES:
    context.maximum_version = ssl.TLSVersion.TLSv1_2
server = ThreadingHTTPServer(("", 8443), Handler)
server.handle_error = lambda *_: None
server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
server.serve_forever()
