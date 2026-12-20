"""Loopback peer for the provider_tls Rust test. Only stdin and stdout carry SAML to Rust."""

import base64
import http.client
import json
import secrets
import socket
import ssl
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from urllib.parse import urlsplit

from loopback_tls import certificate

SP = "sp.example.com"
IDP = "idp.example.com"
ROUTES = {
    (SP, "/artifact"): IDP,
    (IDP, "/artifact"): SP,
    (SP, "/slo/soap"): IDP,
    (IDP, "/slo/soap"): SP,
    (IDP, "/nameid"): SP,
    (SP, "/nameid"): IDP,
    (IDP, "/assertions"): SP,
}
SOAP = "text/xml; charset=utf-8"
allow_dispatch = False


class Host(BaseHTTPRequestHandler):
    timeout = 10

    def log_message(self, format: str, *args: object) -> None:
        pass

    def handle_exchange(self) -> None:
        if (
            not isinstance(self.connection, ssl.SSLSocket)
            or self.connection.version() != "TLSv1.3"
        ):
            raise RuntimeError("expected TLS 1.3")
        path = urlsplit(self.path)
        size = int(self.headers.get("Content-Length", "0"))
        if not 0 <= size <= 1_000_000:
            self.send_error(413)
            return
        data = self.rfile.read(size)
        peer = ROUTES[self.headers["Host"], path.path]
        if basic:
            if not secrets.compare_digest(
                self.headers.get("Authorization", ""), credentials[peer]
            ):
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="provider"')
                self.end_headers()
                return
        elif self.connection.getpeercert(binary_form=True) != pins[peer]:
            self.send_error(403)
            return
        if not allow_dispatch:
            raise RuntimeError("negative control reached SAML dispatch")
        if self.command == "POST":
            if self.headers["Content-Type"] != SOAP or "SOAPAction" not in self.headers:
                raise ValueError("invalid SOAP headers")
            message = data.decode()
        else:
            message = path.query
        print(json.dumps(message), flush=True)
        headers, body = json.loads(input())
        self.send_response(200)
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body.encode())

    do_GET = do_POST = handle_exchange


def exchange(url: str, headers: dict[str, str], body: str) -> str:
    global allow_dispatch
    target = urlsplit(url)
    host = target.netloc
    peer = ROUTES[host, target.path]
    if (
        target.scheme != "https"
        or bool(body) != (target.path != "/assertions")
        or target.fragment
    ):
        raise ValueError("unexpected binding URL or method")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.load_cert_chain(*servers[host])
    if not basic:
        for cert, _ in clients.values():
            context.load_verify_locations(cert)
        context.verify_mode = ssl.CERT_OPTIONAL

    with HTTPServer(("127.0.0.1", 0), Host) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        thread = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
        thread.start()

        def send(
            identity: str | None, name: str = host, trust: str = host
        ) -> tuple[int, str]:
            client = ssl.create_default_context(cafile=servers[trust][0])
            fields = headers.copy()
            if body and basic and "SOAPAction" in fields:
                fields["SOAPAction"] = '""'
            if identity:
                if basic:
                    fields["Authorization"] = credentials.get(
                        identity,
                        "Basic " + base64.b64encode(f"{peer}:wrong".encode()).decode(),
                    )
                else:
                    client.load_cert_chain(*clients[identity])
            conn = http.client.HTTPSConnection(host, timeout=10, context=client)
            try:
                with socket.create_connection(
                    ("127.0.0.1", server.server_port), timeout=10
                ) as raw:
                    conn.sock = client.wrap_socket(raw, server_hostname=name)
                    conn.auto_open = False
                    conn.request(
                        "POST" if body else "GET",
                        target.path + ("?" + target.query if target.query else ""),
                        body.encode(),
                        fields,
                    )
                    response = conn.getresponse()
                    if response.status == 200:
                        media = SOAP if body else "application/samlassertion+xml"
                        if (
                            response.getheader("Content-Type") != media
                            or response.getheader("Pragma") != "no-cache"
                            or "no-store" not in response.getheader("Cache-Control", "")
                        ):
                            raise ValueError("invalid response headers")
                    return response.status, response.read().decode()
            finally:
                conn.close()

        try:
            allow_dispatch = False
            for name, trust in [(peer, host), (host, peer)]:
                try:
                    send(None, name, trust)
                except ssl.SSLCertVerificationError as error:
                    if error.verify_code != (62 if name != host else 18):
                        raise
                else:
                    raise ValueError("accepted a wrong server identity or trust anchor")
            for identity in [None, host, "wrong"] if basic else [None, host]:
                status, _ = send(identity)
                if status != (401 if basic else 403):
                    raise ValueError(f"unexpected rejection status {status}")
            allow_dispatch = True
            status, result = send(peer)
            if status != 200:
                raise ValueError(f"unexpected status {status}")
            return result
        finally:
            server.shutdown()
            thread.join()


if sys.argv[1:] not in (["basic"], ["mtls"]):
    raise SystemExit("expected basic or mtls")
basic = sys.argv[1] == "basic"
with TemporaryDirectory() as directory:
    names = [SP, IDP]
    servers = {
        n: certificate(Path(directory), n, f"DNS:{n}", "serverAuth") for n in names
    }
    clients = {
        n: certificate(Path(directory), f"client-{n}", f"DNS:{n}", "clientAuth")
        for n in names
    }
    pins = {
        n: ssl.PEM_cert_to_DER_cert(Path(cert).read_text())
        for n, (cert, _) in clients.items()
    }
    credentials = {
        n: "Basic "
        + base64.b64encode(f"{n}:{secrets.token_urlsafe()}".encode()).decode()
        for n in names
    }
    for line in sys.stdin:
        print(json.dumps(exchange(*json.loads(line))), flush=True)
