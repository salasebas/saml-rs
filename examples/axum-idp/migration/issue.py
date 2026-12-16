import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from saml2 import BINDING_HTTP_POST, BINDING_HTTP_REDIRECT
from saml2.attribute_converter import AttributeConverter
from saml2.authn_context import PASSWORD
from saml2.config import IdPConfig
from saml2.pack import http_form_post_message
from saml2.saml import NAME_FORMAT_UNSPECIFIED, NAMEID_FORMAT_PERSISTENT, NameID
from saml2.server import Server
from saml2.xmldsig import DIGEST_SHA256, SIG_RSA_SHA256

EXAMPLE = Path(__file__).resolve().parents[1]
KEYS = EXAMPLE.parents[1] / "tests/fixtures/key/idp"
ISSUER = "http://127.0.0.1:35101/metadata"
metadata = subprocess.check_output(
    [sys.executable, EXAMPLE / "django-sp/sp.py", "--migration", "metadata"], text=True
)
config = IdPConfig().load(
    {
        "entityid": ISSUER,
        "key_file": str(KEYS / "provider_matrix_privkey.pkcs8.pem"),
        "cert_file": str(KEYS / "cert.cer"),
        "metadata": {"inline": [metadata]},
        "service": {
            "idp": {
                "endpoints": {
                    "single_sign_on_service": [
                        ("http://127.0.0.1:35101/sso", BINDING_HTTP_REDIRECT)
                    ]
                },
                "want_authn_requests_signed": True,
                "policy": {"default": {"name_form": NAME_FORMAT_UNSPECIFIED}},
            }
        },
    }
)
attributes = AttributeConverter()
attributes.from_dict(
    {"identifier": NAME_FORMAT_UNSPECIFIED, "to": {"mail": "mail", "groups": "groups"}}
)
config.attribute_converters.insert(0, attributes)
server = Server(config=config)
query = dict(parse_qsl(urlsplit(sys.argv[1]).query))
request = server.parse_authn_request(
    query["SAMLRequest"],
    relay_state=query["RelayState"],
    sigalg=query["SigAlg"],
    signature=query["Signature"],
)
if not request.verify():
    raise ValueError("Invalid AuthnRequest issue instant")
args = server.response_args(request.message, [BINDING_HTTP_POST])
response = server.create_authn_response(
    {"mail": ["alice@example.com"], "groups": ["staff", "reports"]},
    name_id=NameID(
        text="b527e1347f2a4c349f17d9b189a541b8",
        format=NAMEID_FORMAT_PERSISTENT,
        name_qualifier=ISSUER,
        sp_name_qualifier=args["sp_entity_id"],
    ),
    authn={"class_ref": PASSWORD},
    sign_response=True,
    sign_assertion=True,
    sign_alg=SIG_RSA_SHA256,
    digest_alg=DIGEST_SHA256,
    **args,
)
form = http_form_post_message(
    response, args["destination"], query["RelayState"], "SAMLResponse"
)
print(form["data"])
