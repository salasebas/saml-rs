# /// script
# dependencies = ["python3-saml==1.16.0", "xmlsec==1.3.18", "lxml==6.2.1", "isodate==0.7.2"]
# ///
from base64 import b64encode
from pathlib import Path
from urllib.parse import parse_qsl, quote
from zlib import compress

from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.utils import OneLogin_Saml2_Utils

keys = Path("tests/fixtures/key/sp")
request = b"""<samlp:LogoutRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
    xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_lowercase" Version="2.0"
    IssueInstant="2026-01-01T00:00:00Z" Destination="https://idp.example.com/slo">
    <saml:Issuer>https://sp.example.com/metadata</saml:Issuer>
    <saml:NameID>alice@example.com</saml:NameID>
</samlp:LogoutRequest>"""
message = b64encode(compress(request, wbits=-15)).decode()
algorithm = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
escape = OneLogin_Saml2_Utils.escape_url
signed = f"SAMLRequest={escape(message, True)}&RelayState=%2fhome&SigAlg={escape(algorithm, True)}"
signature = OneLogin_Saml2_Utils.sign_binary(
    signed, (keys / "privkey.unencrypted.pkcs8.pem").read_text()
)
query = f"{signed}&Signature={quote(b64encode(signature), safe='')}"

settings = {
    "sp": {
        "entityId": "https://receiver.example.com",
        "assertionConsumerService": {"url": "https://receiver.example.com/acs"},
    },
    "idp": {
        "entityId": "https://signer.example.com",
        "singleSignOnService": {"url": "https://signer.example.com/sso"},
        "x509cert": (keys / "cert.unencrypted.pkcs8.cer").read_text(),
    },
}

for raw in (query, query.replace("%2fhome", "%2Fhome")):
    data = dict(parse_qsl(raw))
    for options in ({}, {"lowercase_urlencoding": True}, {"validate_signature_from_qs": True}):
        auth = OneLogin_Saml2_Auth({"query_string": raw, **options}, settings)
        print(options, auth.validate_request_signature(data))
Path("tests/fixtures/interop/python3-saml-1.16.0/lowercase.query").write_text(query + "\n")
