# /// script
# dependencies = ["requests-ecp==0.3.2"]
# ///
"""Run from the repository root with uv run interop/paos.py.

requests-ecp handles the SOAP headers, checks the ACS URL and forwards
the signed messages. Pipes replace HTTP. This checks the XML exchange
only, excluding HTTP negotiation, TLS and user authentication.
"""

import io
import json
import subprocess
from typing import IO

from requests import PreparedRequest, Response
from requests_ecp.ecp import authenticate
from urllib3 import HTTPResponse

RESOURCE = "https://sp.example.com/private"
IDP = "https://idp.example.com/soap"
ACS = "https://sp.example.com/paos"


class Providers:
    def __init__(self, writer: IO[str], reader: IO[str]) -> None:
        self.writer = writer
        self.reader = reader

    def send(self, request: PreparedRequest) -> Response:
        response = Response()
        response.status_code = 200
        if request.method == "POST" and request.url in (IDP, ACS):
            if not isinstance(request.body, bytes):
                raise ValueError("expected a SOAP envelope")
            print(json.dumps(request.body.decode()), file=self.writer, flush=True)
            if request.url == ACS:
                result = self.reader.readline().strip()
                if result != "Authenticated alice@example.com":
                    raise ValueError(f"unexpected login result: {result!r}")
                print(result)
                return response
        elif request.method != "GET" or request.url != RESOURCE:
            raise ValueError(f"unexpected request: {request.method} {request.url}")
        envelope = json.loads(self.reader.readline())
        response.raw = HTTPResponse(body=io.BytesIO(envelope.encode()), preload_content=False)
        return response


with subprocess.Popen(
    ["cargo", "run", "--locked", "--example", "paos", "--", "--stdio"],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    text=True,
) as process:
    assert process.stdin and process.stdout
    authenticate(Providers(process.stdin, process.stdout), None, IDP, RESOURCE)
    if process.wait():
        raise SystemExit(process.returncode)
