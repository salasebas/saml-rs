# /// script
# requires-python = ">=3.12"
# dependencies = ["pysaml2==7.5.5"]
# ///
"""Run the Rust requester against PySAML2 on a private mutual TLS channel."""

import os
import ssl
import subprocess
import tempfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

from saml2 import BINDING_SOAP
from saml2.config import Config
from saml2.samlp import STATUS_REQUEST_DENIED
from saml2.server import Server
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256

MAIL = "urn:oid:0.9.2342.19200300.100.1.3"
GIVEN = "urn:oid:2.5.4.42"


class Handler(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers["Content-Length"]))
        query = aa.parse_attribute_query(body, BINDING_SOAP).message
        assert query.issuer.text == "https://sp.example"
        subject = query.subject.name_id.text
        expected = [MAIL] if subject in ("alice", "bob", "denied") else [MAIL, GIVEN]
        assert [attribute.name for attribute in query.attribute] == expected
        for attribute in query.attribute:
            assert attribute.name_format == "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
            assert not attribute.attribute_value
        if subject in ("denied", "both-denied"):
            response = aa.create_error_response(
                query.id,
                None,
                (STATUS_REQUEST_DENIED, "Release denied"),
                sign=True,
                sign_alg=SIG_RSA_SHA256,
                digest_alg=DIGEST_SHA256,
            )
        elif subject in ("bob", "neither"):
            response = aa._response(
                query.id, sign=True, sign_alg=SIG_RSA_SHA256, digest_alg=DIGEST_SHA256
            )
        else:
            mail = ["a@example.org", "b@example.org"]
            identity = {
                "alice": {"mail": mail},
                "both": {"givenName": ["Alice"], "mail": mail},
                "mail-only": {"mail": mail},
                "given-only": {"givenName": ["Alice"]},
            }[subject]
            response = aa.create_attribute_response(
                identity,
                query.id,
                None,
                query.issuer.text,
                name_id=query.subject.name_id,
                sign_response=True,
                sign_alg=SIG_RSA_SHA256,
                digest_alg=DIGEST_SHA256,
            )
        envelope = aa.apply_binding(BINDING_SOAP, response)["data"]
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.end_headers()
        self.wfile.write(envelope.encode())


with tempfile.TemporaryDirectory() as directory, HTTPServer(("127.0.0.1", 0), Handler) as http:
    root = Path(directory)
    for name in ("server", "client", "signing"):
        subprocess.run([
            "openssl", "req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-days", "1", "-subj", f"/CN={name}", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", f"{name}.key", "-out", f"{name}.pem",
        ], cwd=root, check=True, capture_output=True)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "server.pem", root / "server.key")
    tls.load_verify_locations(root / "client.pem")
    tls.verify_mode = ssl.CERT_REQUIRED
    http.socket = tls.wrap_socket(http.socket, server_side=True)
    endpoint = f"https://127.0.0.1:{http.server_port}/query"
    config = Config().load({
        "entityid": "https://aa.example",
        "metadata": {"inline": ['<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://sp.example"><SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><AssertionConsumerService index="0" Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://sp.example/acs"/></SPSSODescriptor></EntityDescriptor>']},
        "key_file": str(root / "signing.key"),
        "cert_file": str(root / "signing.pem"),
        "service": {"aa": {"endpoints": {"attribute_service": [(endpoint, BINDING_SOAP)]}}},
    })
    aa = Server(config=config, stype="aa")
    worker = Thread(target=http.serve_forever)
    worker.start()
    try:
        subprocess.run(
            ["cargo", "test", "--locked", "--test", "attribute_query", "--", "--ignored", "pysaml2"],
            env=dict(os.environ, AA_DIR=directory, AA_ENDPOINT=endpoint),
            check=True,
        )
    finally:
        http.shutdown()
        worker.join()
