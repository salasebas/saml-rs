# /// script
# dependencies = ["requests-ecp==0.3.2"]
# ///
"""Run uv run interop/paos.py for HTTP without credentials.

Add --tls for TLS 1.3 with HTTP Basic and mutual TLS in separate logins.
OpenSSL 3 or later generates test certificates. One host runs both providers.
The host verifies credentials for its only account, alice@example.com.
"""

import argparse
import base64
import json
import secrets
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from typing import Union

from requests import PreparedRequest, Response
from requests.adapters import HTTPAdapter
from requests.auth import HTTPBasicAuth
from requests.exceptions import SSLError
from requests_ecp.ecp import authenticate

PAOS = "application/vnd.paos+xml"
SOAP = "text/xml; charset=utf-8"


def certificate(directory: Path, name: str, san: str, usage: str) -> tuple[str, str]:
    cert = str(directory / f"{name}.pem")
    key = str(directory / f"{name}.key")
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
            "-noenc", "-days", "1", "-subj", f"/CN={name}", "-addext", f"subjectAltName={san}",
            "-addext", f"extendedKeyUsage={usage}", "-addext", "basicConstraints=critical,CA:FALSE",
            "-keyout", key, "-out", cert,
        ],
        check=True,
    )
    return cert, key


class Loopback:
    def __init__(self, origin: str) -> None:
        self.routes = iter([("GET", "/private"), ("POST", "/soap"), ("POST", "/paos")])
        self.origin = origin
        self.adapter = HTTPAdapter()

    def send(self, request: PreparedRequest) -> Response:
        method, path = next(self.routes)
        if request.method != method or request.url != self.origin + path:
            raise ValueError(f"unexpected request: {request.method} {request.url}")
        if path != "/soap" and "Authorization" in request.headers:
            raise ValueError("IdP credentials sent to the SP")
        if not tls:
            return self.adapter.send(request, timeout=30)
        if path == "/private":
            try:
                self.adapter.send(request, timeout=30, verify=user_cert[0])
            except SSLError:
                pass
            else:
                raise ValueError("client accepted an untrusted server")
        if path == "/soap":
            invalid = request.copy()
            if auth:
                HTTPBasicAuth("alice@example.com", "wrong")(invalid)
            with self.adapter.send(invalid, timeout=30, verify=server_cert[0]) as rejected:
                if rejected.status_code != (401 if auth else 403):
                    raise ValueError(f"unexpected authentication result: {rejected.status_code}")
        cert = user_cert if path == "/soap" and not auth else None
        return self.adapter.send(request, timeout=30, verify=server_cert[0], cert=cert)


class Host(BaseHTTPRequestHandler):
    timeout = 30

    def do_GET(self) -> None:
        if self.path != "/private":
            self.send_error(404)
            return
        self.exchange([server.server_port, tls, self.headers["Accept"], self.headers["PAOS"]])

    def do_POST(self) -> None:
        expected = {"/soap": SOAP, "/paos": PAOS}.get(self.path)
        if not expected or self.headers.get("Content-Type") != expected:
            self.send_error(415)
            return
        if tls and self.path == "/soap":
            if auth:
                expected_auth = b"Basic " + base64.b64encode(f"alice@example.com:{password}".encode())
                if not secrets.compare_digest(self.headers.get("Authorization", "").encode(), expected_auth):
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="IdP"')
                    self.end_headers()
                    return
            elif not isinstance(self.connection, ssl.SSLSocket) or not self.connection.getpeercert():
                self.send_error(403)
                return
        size = int(self.headers["Content-Length"])
        if not 0 < size <= 1_000_000:
            self.send_error(413)
            return
        self.exchange(self.rfile.read(size).decode())

    def exchange(self, message: Union[list, str]) -> None:
        assert process.stdin and process.stdout
        print(json.dumps(message), file=process.stdin, flush=True)
        line = process.stdout.readline()
        if not line:
            self.send_error(500)
            return
        if self.path == "/paos":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            body = line
        else:
            status, headers, body = json.loads(line)
            self.send_response(status)
            for name, value in headers:
                self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body.encode())


parser = argparse.ArgumentParser()
parser.add_argument("--tls", action="store_true")
tls = parser.parse_args().tls
with TemporaryDirectory() as directory:
    if tls:
        server_cert = certificate(Path(directory), "server", "IP:127.0.0.1", "serverAuth")
        user_cert = certificate(Path(directory), "alice", "email:alice@example.com", "clientAuth")
    for mode in (["basic", "mtls"] if tls else ["http"]):
        with HTTPServer(("127.0.0.1", 0), Host) as server, subprocess.Popen(
            ["cargo", "run", "--locked", "--example", "paos", "--", "--stdio"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        ) as process:
            if not process.stdout or process.stdout.readline().strip() != "ready":
                raise RuntimeError("PAOS example failed to start")
            scheme = "https" if tls else "http"
            origin = f"{scheme}://127.0.0.1:{server.server_port}"
            auth = None
            if tls:
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.minimum_version = ssl.TLSVersion.TLSv1_3
                context.load_cert_chain(*server_cert)
                if mode == "basic":
                    password = secrets.token_urlsafe()
                    auth = HTTPBasicAuth("alice@example.com", password)
                else:
                    context.load_verify_locations(user_cert[0])
                    context.verify_mode = ssl.CERT_OPTIONAL
                server.socket = context.wrap_socket(server.socket, server_side=True)
            client = Loopback(origin)
            thread = Thread(target=server.serve_forever)
            thread.start()
            try:
                sp, idp, result = authenticate(client, auth, origin + "/soap", origin + "/private")
                for response, media in [(sp, PAOS), (idp, SOAP), (result, "text/plain")]:
                    if response.status_code != 200 or response.headers["Content-Type"] != media:
                        raise ValueError(f"unexpected response: {response.status_code} {response.headers}")
                if result.content.strip() != b"Authenticated alice@example.com":
                    raise ValueError(f"unexpected login result: {result.content!r}")
                if process.wait(timeout=5):
                    raise SystemExit(process.returncode)
                print(f"{mode} {result.text.strip()}" if tls else result.text.strip())
            finally:
                client.adapter.close()
                if process.poll() is None:
                    process.kill()
                server.shutdown()
                thread.join()
