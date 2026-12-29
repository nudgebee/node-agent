"""Traffic for the kernel test: an HTTP and an HTTPS server, their clients, and a process to profile.

traffic.py server        serve HTTP on 8080 and HTTPS on 8443, and store the profiles the agent uploads
traffic.py client        GET /http, /https, /readv and /recvmsg once a second, on new connections
traffic.py load SECONDS  GET /load from parallel HTTPS clients on persistent connections
traffic.py burn          use some CPU, in burn_cpu()

Python's ssl module uses the system's libssl, so the HTTPS requests go through
the agent's OpenSSL probes.
"""
import gzip
import http.client
import http.server
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse

HOST = "127.0.0.1"
LOAD_CLIENTS = 8  # more than the VM has CPUs, so that they preempt each other
PROFILES_DIR = "/kerneltest/profiles"
PROFILED = ("nudgebee-node-agent.service", "kerneltest-burn.service")  # the ones init checks


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        for service in PROFILED:
            if query["container.id"][0].endswith("/" + service):
                # Not decoded any further: function names are plain strings in a pprof profile.
                with open(os.path.join(PROFILES_DIR, service), "ab") as f:
                    f.write(gzip.decompress(body))
        self.do_GET()

    def log_message(self, *args):
        pass


def server():
    os.makedirs(PROFILES_DIR, exist_ok=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/kerneltest/cert.pem", "/kerneltest/key.pem")
    https = http.server.ThreadingHTTPServer((HOST, 8443), Handler)
    # Shake hands on the first read, in the connection's own thread, and not in accept().
    https.socket = ctx.wrap_socket(https.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=https.serve_forever, daemon=True).start()
    http.server.ThreadingHTTPServer((HOST, 8080), Handler).serve_forever()


def connect(tls):
    if not tls:
        return http.client.HTTPConnection(HOST, 8080, timeout=20)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return http.client.HTTPSConnection(HOST, 8443, timeout=20, context=ctx)


def get(conn, path):
    conn.request("GET", path)
    conn.getresponse().read()


def get_in_pieces(path):
    """GET path, writing the request and reading the reply in several buffers per system call."""
    with socket.create_connection((HOST, 8080)) as s:
        request = [b"GET " + path.encode(), b" HTTP", b"/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"]
        reply = [bytearray(9), bytearray(4096)]  # the status is in the second one
        if path == "/readv":
            os.writev(s.fileno(), request)
            while os.readv(s.fileno(), reply):
                pass
        else:
            s.sendmsg(request)
            while s.recvmsg_into(reply)[0]:
                pass


def client():
    while True:
        try:
            for tls in (False, True):
                conn = connect(tls)
                try:
                    get(conn, "/https" if tls else "/http")
                finally:
                    conn.close()
            get_in_pieces("/readv")
            get_in_pieces("/recvmsg")
        except OSError as e:
            print(e, flush=True)  # the server may not be up yet
        time.sleep(1)


def load(seconds):
    for _ in range(LOAD_CLIENTS):
        if os.fork() == 0:
            conn = connect(True)
            deadline = time.monotonic() + seconds
            while time.monotonic() < deadline:
                get(conn, "/load")
            os._exit(0)
    # A client killed by a kernel crash, or one that failed, makes this fail too.
    statuses = [os.wait()[1] for _ in range(LOAD_CLIENTS)]
    sys.exit(1 if any(statuses) else 0)


def burn_cpu():
    for _ in range(20000):
        pass


def burn():
    while True:
        burn_cpu()
        time.sleep(0.01)


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "server":
        server()
    elif mode == "client":
        client()
    elif mode == "load":
        load(int(sys.argv[2]))
    elif mode == "burn":
        burn()
    else:
        sys.exit(__doc__)
