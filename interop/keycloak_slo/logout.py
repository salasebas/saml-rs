import base64
import html
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from http.cookiejar import CookieJar, DefaultCookiePolicy
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPCookieProcessor, Request, build_opener, urlopen

reply, soap, container = sys.argv[1:]
host = "http://127.0.0.1:8080"
realm = host + "/realms/saml-rs"
admin = host + "/admin/realms/saml-rs"


def login() -> str:
    browser = build_opener(
        HTTPCookieProcessor(
            CookieJar(DefaultCookiePolicy(secure_protocols=("http", "https")))
        )
    )
    page = browser.open(realm + "/protocol/saml/clients/trial").read().decode()
    action = html.unescape(re.findall(r'<form [^>]*action="([^"]+)"', page)[0])
    data = urlencode({"username": "alice", "password": "alice-password"}).encode()
    form = browser.open(action, data).read().decode()
    encoded = re.findall(r'name="SAMLResponse"\s+value="([^"]+)"', form)[0]
    assertion = ET.fromstring(base64.b64decode(html.unescape(encoded)))
    statement = assertion.find(".//{*}AuthnStatement")
    assert statement is not None
    return statement.attrib["SessionIndex"]


def logout() -> None:
    data = urlencode(
        {
            "client_id": "admin-cli",
            "grant_type": "password",
            "username": "admin",
            "password": "admin",
        }
    ).encode()
    token = json.load(
        urlopen(host + "/realms/master/protocol/openid-connect/token", data)
    )["access_token"]
    headers = {"Authorization": "Bearer " + token}
    user = json.load(
        urlopen(Request(admin + "/users?username=alice", headers=headers))
    )[0]
    urlopen(
        Request(admin + "/users/" + user["id"] + "/logout", b"", headers), timeout=20
    ).close()


def exchange(previous: bytes | None) -> bytes:
    session = login()
    responses: list[bytes] = []

    class Participant(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            assert self.path == urlsplit(soap).path
            body = self.rfile.read(int(self.headers["Content-Length"]))
            response = subprocess.check_output(
                [reply, soap, session], input=body, cwd="examples/axum-sp"
            )
            request = ET.fromstring(body).find(".//{*}LogoutRequest")
            result = ET.fromstring(response).find(".//{*}LogoutResponse")
            assert request is not None and result is not None
            assert result.attrib["InResponseTo"] == request.attrib["ID"]
            assert result.find("{*}Signature") is not None
            protocol = "{urn:oasis:names:tc:SAML:2.0:protocol}"
            status = result.find(f"{protocol}Status/{protocol}StatusCode")
            assert (
                status is not None
                and status.attrib["Value"]
                == "urn:oasis:names:tc:SAML:2.0:status:Success"
            )
            sent = previous or response
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(sent)))
            self.end_headers()
            self.wfile.write(sent)
            responses.append(response)

    with HTTPServer(("", 18550), Participant) as server, ThreadPoolExecutor() as pool:
        server.timeout = 15
        future = pool.submit(logout)
        server.handle_request()
        future.result()
    [response] = responses
    return response


first = exchange(None)
exchange(first)
logs = subprocess.check_output(
    ["docker", "logs", container], stderr=subprocess.STDOUT
).decode()
_, current, stale = logs.split(
    "backchannel logout to: http://localhost:3000/saml/metadata"
)
warning = "Logout response contains wrong 'inResponseTo' value"
assert "All clients have been logged out for user alice" in current
assert "WARN" not in current and "ERROR" not in current, current
assert warning in stale, stale
print("Keycloak completed the correlated exchange without warnings.")
print(f"Previous signed reply: {warning}")
