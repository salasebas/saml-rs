# /// script
# dependencies = ["requests-ecp==0.3.2"]
# ///
"""Run the example through a loopback HTTP host with uv run interop/paos.py."""

import json
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Union

from requests import PreparedRequest, Response
from requests.adapters import HTTPAdapter
from requests_ecp.ecp import authenticate

PAOS = "application/vnd.paos+xml"
SOAP = "text/xml; charset=utf-8"


class Loopback:
    def __init__(self, origin: str) -> None:
        self.routes = iter([("GET", "/private"), ("POST", "/soap"), ("POST", "/paos")])
        self.origin = origin
        self.adapter = HTTPAdapter()

    def send(self, request: PreparedRequest) -> Response:
        method, path = next(self.routes)
        if request.method != method or request.url != self.origin + path:
            raise ValueError(f"unexpected request: {request.method} {request.url}")
        return self.adapter.send(request, timeout=30)


class Host(BaseHTTPRequestHandler):
    timeout = 30

    def do_GET(self) -> None:
        if self.path != "/private":
            self.send_error(404)
            return
        self.exchange([server.server_port, self.headers["Accept"], self.headers["PAOS"]])

    def do_POST(self) -> None:
        expected = {"/soap": SOAP, "/paos": PAOS}.get(self.path)
        if not expected or self.headers.get("Content-Type") != expected:
            self.send_error(415)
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


with HTTPServer(("127.0.0.1", 0), Host) as server, subprocess.Popen(
    ["cargo", "run", "--locked", "--example", "paos", "--", "--stdio"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
) as process:
    if not process.stdout or process.stdout.readline().strip() != "ready":
        raise RuntimeError("PAOS example failed to start")
    origin = f"http://127.0.0.1:{server.server_port}"
    client = Loopback(origin)
    thread = Thread(target=server.serve_forever)
    thread.start()
    try:
        sp, idp, result = authenticate(client, None, origin + "/soap", origin + "/private")
        for response, media in [(sp, PAOS), (idp, SOAP), (result, "text/plain")]:
            if response.status_code != 200 or response.headers["Content-Type"] != media:
                raise ValueError(f"unexpected response: {response.status_code} {response.headers}")
        if result.content.strip() != b"Authenticated alice@example.com":
            raise ValueError(f"unexpected login result: {result.content!r}")
        if process.wait(timeout=5):
            raise SystemExit(process.returncode)
        print(result.text.strip())
    finally:
        client.adapter.close()
        if process.poll() is None:
            process.kill()
        server.shutdown()
        thread.join()
