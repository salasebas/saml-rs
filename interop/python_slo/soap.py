# /// script
# dependencies = ["pysaml2==7.5.5"]
# ///
import json
from pathlib import Path
from xml.etree import ElementTree

from saml2 import BINDING_HTTP_POST, BINDING_SOAP
from saml2 import saml, samlp, xmldsig
from saml2.client import Saml2Client
from saml2.config import SPConfig
from saml2.metadata import entity_descriptor
from saml2.saml import NameID
from saml2.samlp import STATUS_SUCCESS
from saml2.xmldsig import DIGEST_SHA512, SIG_RSA_SHA512

KEYS = Path("tests/fixtures/key/sp")
IDP = "https://idp.example.com/metadata"
SP = "https://sp.example.com"
config = SPConfig().load(
    {
        "entityid": f"{SP}/metadata",
        "key_file": str(KEYS / "privkey.unencrypted.pkcs8.pem"),
        "cert_file": str(KEYS / "cert.unencrypted.pkcs8.reissued.cer"),
        "only_use_keys_in_metadata": True,
        "metadata": {"inline": [json.loads(input())]},
        "service": {
            "sp": {
                "endpoints": {
                    "assertion_consumer_service": [(f"{SP}/acs", BINDING_HTTP_POST)],
                    "single_logout_service": [(f"{SP}/slo", BINDING_SOAP)],
                }
            }
        },
    }
)
client = Saml2Client(config=config)
request_id, request = client.create_logout_request(
    "https://idp.example.com/slo",
    IDP,
    name_id=NameID(text="alice@example.com"),
    session_indexes=["_session123"],
    sign=True,
    sign_alg=SIG_RSA_SHA512,
    digest_alg=DIGEST_SHA512,
)
envelope = client.apply_binding(BINDING_SOAP, request, sign=False)["data"]
print(json.dumps([str(entity_descriptor(config)), envelope]), flush=True)

reply, incoming = json.loads(input())
ElementTree.register_namespace("samlp", samlp.NAMESPACE)
ElementTree.register_namespace("saml", saml.NAMESPACE)
ElementTree.register_namespace("ds", xmldsig.NAMESPACE)
response = client.parse_logout_request_response(reply, BINDING_SOAP).response
assert response.signature.signed_info.signature_method.algorithm == SIG_RSA_SHA512
assert response.issuer.text == IDP
assert response.in_response_to == request_id
assert response.status.status_code.value == STATUS_SUCCESS

message = client.parse_logout_request(incoming, BINDING_SOAP).message
assert message.signature.signed_info.signature_method.algorithm == SIG_RSA_SHA512
assert message.issuer.text == IDP
assert message.name_id.text == "alice@example.com"
assert [index.text for index in message.session_index] == ["_session123"]
answer = client.create_logout_response(
    message, [BINDING_SOAP], sign=True, sign_alg=SIG_RSA_SHA512, digest_alg=DIGEST_SHA512
)
print(json.dumps(client.apply_binding(BINDING_SOAP, answer, sign=False)["data"]))
