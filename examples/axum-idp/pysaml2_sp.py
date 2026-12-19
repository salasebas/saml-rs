# /// script
# requires-python = "==3.13.18"
# dependencies = ["pysaml2==7.5.4", "flask==3.1.2"]
# ///
import os
import sys
from pathlib import Path
from secrets import token_hex
from urllib.request import urlopen

from flask import Flask, abort, redirect, request, session
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.attribute_converter import AttributeConverter
from saml2.client import Saml2Client
from saml2.config import SPConfig
from saml2.metadata import entity_descriptor
from saml2.response import StatusRequestDenied
from saml2.saml import NAME_FORMAT_UNSPECIFIED
from saml2.xmldsig import SIG_RSA_SHA256
from werkzeug.wrappers import Response

TLS = "--tls" in sys.argv
OFFSET = int(os.environ.get("SAML_CONTRACT_OFFSET", "0"))
PORT = 3100 + OFFSET
BASE = f"https://127.0.0.1:{13100 + OFFSET}" if TLS else f"http://127.0.0.1:{PORT}"
METADATA = f"http://127.0.0.1:{3101 + OFFSET}/metadata"
IDP = f"https://127.0.0.1:{13101 + OFFSET}/metadata" if TLS else METADATA
KEYS = Path(__file__).resolve().parents[2] / "tests/fixtures/key/sp"
config = SPConfig().load(
    {
        "entityid": f"{BASE}/metadata",
        "key_file": str(KEYS / "privkey.unencrypted.pkcs8.pem"),
        "cert_file": str(KEYS / "cert.unencrypted.pkcs8.cer"),
        "service": {
            "sp": {
                "endpoints": {
                    "assertion_consumer_service": [(f"{BASE}/acs", BINDING_HTTP_POST)]
                },
                "authn_requests_signed": True,
                "want_response_signed": True,
                "want_assertions_signed": True,
            }
        },
    }
)
if "metadata" in sys.argv[1:]:
    print(entity_descriptor(config))
    sys.exit()

attributes = AttributeConverter()
attributes.from_dict({"identifier": NAME_FORMAT_UNSPECIFIED, "fro": {"mail": "email"}})
config.attribute_converters.append(attributes)
with urlopen(METADATA, timeout=5) as metadata:
    config.metadata = config.load_metadata({"inline": [metadata.read().decode()]})
client = Saml2Client(config=config)
app = Flask(__name__)
app.secret_key = token_hex(32)
pending: dict[str, str] = {}


@app.get("/login")
def login() -> Response:
    session.clear()
    token = token_hex(16)
    request_id, info = client.prepare_for_authenticate(
        entityid=IDP,
        relay_state=token,
        binding=BINDING_HTTP_REDIRECT,
        sigalg=SIG_RSA_SHA256,
    )
    pending.clear()
    pending[token] = request_id
    session["relay"] = token
    return redirect(dict(info["headers"])["Location"])


@app.post("/acs")
def consume() -> Response:
    token = session.pop("relay", None)
    if not token or token != request.form["RelayState"] or token not in pending:
        abort(400)
    try:
        result = client.parse_authn_request_response(
            request.form["SAMLResponse"],
            BINDING_HTTP_POST,
            outstanding={pending.pop(token): "/me"},
        )
    except StatusRequestDenied:
        return Response("RequestDenied", status=403)
    if result is None:
        abort(400)
    session.update(name_id=result.name_id.text, mail=result.ava["email"])
    return redirect("/me", code=303)


@app.get("/me")
def identity() -> Response:
    if "name_id" not in session:
        return Response("No login", status=401)
    return Response(
        f"NameID: {session['name_id']}\nMail: {', '.join(session['mail'])}",
        mimetype="text/plain",
    )


app.run(host="127.0.0.1", port=PORT, threaded=False)
