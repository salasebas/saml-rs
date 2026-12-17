import base64
import ssl
import subprocess
import sys
import time
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread
from urllib.parse import urlencode
from xml.etree import ElementTree


def send(data: bytes) -> None:
    print(base64.b64encode(data).decode(), flush=True)


class ResolutionServer(HTTPServer):
    failure: BaseException | None = None

    def handle_error(self, request: object, client_address: object) -> None:
        self.failure = sys.exception()


class Resolution(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        paths.append(self.path)
        assert self.path == "/selected", self.path
        request = self.rfile.read(int(self.headers["Content-Length"]))
        assert ElementTree.fromstring(request).findtext(".//{*}Artifact") == artifact
        send(request)
        response = base64.b64decode(input())
        message = ElementTree.fromstring(response).find(".//{*}Response")
        if len(paths) == 1:
            assert message is not None
            assert message.findtext(".//{*}NameID") == "alice@example.com"
        else:
            assert message is None
        self.send_response(200)
        self.send_header("Content-Type", "text/xml; charset=utf-8")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def login(daemon: subprocess.Popen[bytes]) -> None:
    context = ssl.create_default_context(cafile="sp.crt")
    for attempt in range(3):
        if attempt == 2:
            daemon.terminate()
            daemon.wait(timeout=5)
            daemon = start_daemon()
        client = HTTPSConnection("localhost", context=context, timeout=15)
        client.request(
            "POST",
            "/Shibboleth.sso/SAML2/Artifact",
            urlencode({"SAMLart": artifact}),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        result = client.getresponse()
        body = result.read()
        cookies = [
            v.split(";")[0]
            for k, v in result.getheaders()
            if k.lower() == "set-cookie" and v.startswith("_shibsession_")
        ]
        assert paths == ["/selected"] * (1, 1, 2)[attempt], (result.status, body)
        if attempt == 0:
            assert result.status == 302 and cookies, (result.status, body)
            client.request("GET", "/private", headers={"Cookie": "; ".join(cookies)})
            assert client.getresponse().read() == b"authenticated\n"
        else:
            assert result.status == 500 and not cookies, result.status
            if attempt == 1:
                assert b"Rejecting replayed artifact" in body
        client.close()


def start_daemon() -> subprocess.Popen[bytes]:
    process = subprocess.Popen(["shibd", "-F"], stdout=sys.stderr)
    for _ in range(100):
        if Path("/run/shibboleth/shibd.sock").is_socket():
            return process
        time.sleep(0.05)
    raise RuntimeError("shibd did not start")


for role in ("idp", "sp"):
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost",
            "-keyout",
            f"{role}.key",
            "-out",
            f"{role}.crt",
        ],
        check=True,
        stderr=subprocess.DEVNULL,
    )
send(Path("idp.crt").read_bytes())
send(Path("idp.key").read_bytes())
Path("idp.xml").write_bytes(base64.b64decode(input()))
artifact = input()
paths: list[str] = []
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("idp.crt", "idp.key")
tls.load_verify_locations("sp.crt")
tls.verify_mode = ssl.CERT_REQUIRED
server = ResolutionServer(("127.0.0.1", 8443), Resolution)
server.socket = tls.wrap_socket(server.socket, server_side=True)
Thread(target=server.serve_forever, daemon=True).start()
try:
    daemon = start_daemon()
    subprocess.run(["apache2ctl", "start"], check=True, stdout=sys.stderr)
    login(daemon)
    server.shutdown()
    if server.failure is not None:
        raise server.failure
except Exception:
    for log in ("/var/log/shibboleth/shibd.log", "/var/log/apache2/error.log"):
        if Path(log).exists():
            print(Path(log).read_text()[-1800:], file=sys.stderr)
    raise
