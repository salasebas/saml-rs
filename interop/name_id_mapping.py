"""Transport for tests/name_id_mapping.rs and an independent carrier SP."""

import base64
import ssl
import subprocess
from http.client import HTTPSConnection
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from xml.etree import ElementTree as ET

SCHEMA = Path.home() / (
    ".cache/saml-rs/implementations/python3-saml@v1.16.0/src/onelogin/saml2/"
    "schemas/saml-schema-protocol-2.0.xsd"
)
ASSERTION = "{urn:oasis:names:tc:SAML:2.0:assertion}"
CARRIER = "https://carrier.example.org"


def send(data: bytes) -> None:
    print(base64.b64encode(data).decode(), flush=True)


def receive() -> bytes:
    return base64.b64decode(input(), validate=True)


def validate(envelope: bytes) -> None:
    (message,) = ET.fromstring(envelope).findall("{http://schemas.xmlsoap.org/soap/envelope/}Body/*")
    subprocess.run(
        ["xmllint", "--nonet", "--noout", "--schema", SCHEMA, "-"],
        input=ET.tostring(message), check=True,
    )


def consume(encrypted: bytes) -> bytes:
    ciphertext = root / "encrypted.xml"
    ciphertext.write_bytes(encrypted)

    def decrypt(key: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            ["xmlsec1", "--decrypt", "--lax-key-search", "--enabled-key-data", "enc-key,rsa",
             "--privkey-pem", root / key, ciphertext],
            capture_output=True,
        )

    unrelated = decrypt("other.key")
    if unrelated.returncode == 0 or unrelated.stdout:
        raise ValueError("unrelated SP recovered plaintext")
    result = decrypt("carrier.key")
    if result.returncode:
        raise ValueError(result.stderr.decode())
    wrapper = ET.fromstring(result.stdout)
    (name,) = wrapper
    if wrapper.tag != ASSERTION + "EncryptedID" or name.tag != ASSERTION + "NameID":
        raise ValueError("expected a single mapped NameID")
    if name.attrib != {
        "Format": "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
        "NameQualifier": "https://idp.example.org",
        "SPNameQualifier": CARRIER,
    }:
        raise ValueError("unexpected format or provider pair")
    accounts = {"carrier-alice": b"shipment-42"}
    return accounts[name.text or ""]


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        data = self.rfile.read(int(self.headers["Content-Length"]))
        if self.path == "/map":
            validate(data)
            send(data)
            reply = receive()
        elif self.path == "/shipment":
            reply = consume(data)
        else:
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/xml" if self.path == "/map" else "text/plain")
        self.end_headers()
        self.wfile.write(reply)


def post(path: str, body: bytes) -> bytes:
    connection = HTTPSConnection("127.0.0.1", server.server_port, context=client, timeout=10)
    headers = {"Content-Type": "text/xml; charset=utf-8"}
    if path == "/map":
        headers["SOAPAction"] = "http://www.oasis-open.org/committees/security"
    try:
        connection.request("POST", path, body, headers)
        response = connection.getresponse()
        if response.status != 200:
            raise ValueError(response.status)
        return response.read()
    finally:
        connection.close()


with TemporaryDirectory() as directory, HTTPServer(("127.0.0.1", 0), Handler) as server:
    root = Path(directory)
    for name in ("server", "shop", "carrier", "other"):
        subprocess.run([
            "openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", f"/CN={name}", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", f"{name}.key", "-out", f"{name}.pem",
        ], cwd=root, check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "server.pem", root / "server.key")
    tls.load_verify_locations(root / "shop.pem")
    tls.verify_mode = ssl.CERT_REQUIRED
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    client = ssl.create_default_context(cafile=str(root / "server.pem"))
    client.load_cert_chain(root / "shop.pem", root / "shop.key")
    send(f"https://127.0.0.1:{server.server_port}/map".encode())
    cert = "".join((root / "carrier.pem").read_text().splitlines()[1:-1])
    send(f"""<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{CARRIER}">
      <SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
        <KeyDescriptor use="encryption"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#">
          <X509Data><X509Certificate>{cert}</X509Certificate></X509Data>
        </KeyInfo></KeyDescriptor>
        <AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
          Location="{CARRIER}/acs" index="0"/>
      </SPSSODescriptor>
    </EntityDescriptor>""".encode())
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    success = post("/map", receive())
    validate(success)
    send(success)
    if post("/shipment", receive()) != b"shipment-42":
        raise ValueError("mapped account did not resolve")
    send(post("/map", receive()))
    server.shutdown()
