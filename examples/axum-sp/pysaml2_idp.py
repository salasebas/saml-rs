# /// script
# requires-python = "==3.13.18"
# dependencies = ["pysaml2==7.5.4", "flask==3.1.2"]
# ///
import logging
import os
import sys
from pathlib import Path
from secrets import token_hex
from urllib.request import urlopen

from flask import Flask, abort, redirect, request, session
from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.authn_context import PASSWORD
from saml2.config import IdPConfig
from saml2.metadata import entity_descriptor
from saml2.saml import NAME_FORMAT_URI, NAMEID_FORMAT_EMAILADDRESS, NameID
from saml2.samlp import STATUS_REQUEST_DENIED
from saml2.server import Server
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256
from werkzeug.wrappers import Response

OFFSET = int(os.environ.get("SAML_CONTRACT_OFFSET", "0"))
PORT = 14981 + OFFSET
BASE = f"http://127.0.0.1:{PORT}"
SP = f"http://localhost:{14980 + OFFSET}/saml/metadata"
KEYS = Path(__file__).resolve().parent / "keys"
ALICE = "alice@example.com"
config = IdPConfig().load(
    {
        "entityid": f"{BASE}/metadata",
        "key_file": str(KEYS / "keycloak-realm-key.pem"),
        "cert_file": str(KEYS / "keycloak-realm-cert.pem"),
        "service": {
            "idp": {
                "endpoints": {
                    "single_sign_on_service": [
                        (f"{BASE}/sso", BINDING_HTTP_REDIRECT),
                        (f"{BASE}/sso", BINDING_HTTP_POST),
                    ],
                    "single_logout_service": [(f"{BASE}/slo", BINDING_HTTP_REDIRECT)],
                },
                "want_authn_requests_signed": True,
                "policy": {"default": {"name_form": NAME_FORMAT_URI}},
            }
        },
    }
)
if sys.argv[1:] == ["metadata"]:
    print(entity_descriptor(config))
    sys.exit()

with urlopen(SP, timeout=5) as metadata:
    config.metadata = config.load_metadata({"inline": [metadata.read().decode()]})
idp = Server(config=config)
app = Flask(__name__)
logging.getLogger("werkzeug").setLevel(logging.WARNING)
app.secret_key = token_hex(32)


@app.get("/session")
def current_user() -> str:
    return session.get("user", "Signed out")


@app.route("/sso", methods=["GET", "POST"])
def login() -> str:
    binding = BINDING_HTTP_REDIRECT if request.method == "GET" else BINDING_HTTP_POST
    data = request.args if request.method == "GET" else request.form
    message = idp.parse_authn_request(
        data["SAMLRequest"],
        binding,
        data["RelayState"],
        data.get("SigAlg"),
        data.get("Signature"),
    ).message
    if message.issuer.text != SP or message.destination != f"{BASE}/sso":
        abort(400)
    args = idp.response_args(message, [BINDING_HTTP_POST])
    session.update(
        request_id=message.id, acs=args["destination"], relay=data["RelayState"]
    )
    if "user" in session:
        return sign_in()
    return """
        <form method="post" action="/login">
          <button>Sign in as Alice</button>
          <button name="choice" value="unlinked">Unlinked</button>
          <button name="choice" value="deny">Decline</button>
        </form>"""


@app.post("/login")
def sign_in() -> str:
    destination = session.pop("acs")
    request_id = session.pop("request_id")
    choice = None if "user" in session else request.form.get("choice")
    if choice == "deny":
        response = idp.create_error_response(
            request_id,
            destination,
            (STATUS_REQUEST_DENIED, ""),
            sign=True,
            sign_alg=SIG_RSA_SHA256,
            digest_alg=DIGEST_SHA256,
        )
    else:
        user = "unknown@example.com" if choice == "unlinked" else session.get("user", ALICE)
        response = idp.create_authn_response(
            identity={"mail": ["alice.work@example.com"]},
            in_response_to=request_id,
            destination=destination,
            sp_entity_id=SP,
            name_id=NameID(text=user, format=NAMEID_FORMAT_EMAILADDRESS),
            authn={"class_ref": PASSWORD},
            sign_response=True,
            sign_assertion=True,
            sign_alg=SIG_RSA_SHA256,
            digest_alg=DIGEST_SHA256,
        )
        session["user"] = user
    return idp.apply_binding(
        BINDING_HTTP_POST,
        str(response),
        destination,
        session.pop("relay"),
        response=True,
    )["data"]


@app.get("/slo")
def logout() -> Response:
    data = request.args
    message = idp.parse_logout_request(
        data["SAMLRequest"],
        BINDING_HTTP_REDIRECT,
        data["RelayState"],
        data["SigAlg"],
        data["Signature"],
    ).message
    if (
        message.issuer.text != SP
        or message.destination != f"{BASE}/slo"
        or message.name_id.text != session.get("user")
    ):
        abort(400)
    session.clear()
    response = idp.create_logout_response(message, [BINDING_HTTP_REDIRECT])
    info = idp.apply_binding(
        BINDING_HTTP_REDIRECT,
        str(response),
        response.destination,
        data["RelayState"],
        response=True,
        sign=True,
        sigalg=SIG_RSA_SHA256,
    )
    return redirect(dict(info["headers"])["Location"])


app.run(host="127.0.0.1", port=PORT, threaded=False)
