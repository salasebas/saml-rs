# /// script
# dependencies = ["python3-saml==1.16.0", "xmlsec==1.3.18", "lxml==6.2.1", "isodate==0.7.2"]
# ///
import json
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from onelogin.saml2.auth import OneLogin_Saml2_Auth
from onelogin.saml2.idp_metadata_parser import OneLogin_Saml2_IdPMetadataParser

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"
OLD = FIXTURES / "key/sp"
NEW = FIXTURES / "interop/shibboleth-idp-5.2.3"
OLD_CERT = (OLD / "cert.unencrypted.pkcs8.cer").read_text()
NEW_CERT = (NEW / "idp-signing-cert.pem").read_text()
BASE = "https://sp.example.com"
overlap, retired = [
    OneLogin_Saml2_IdPMetadataParser.parse(xml)["idp"] for xml in json.loads(input())
]
assert overlap["x509certMulti"]["signing"][1:] == [retired["x509cert"]]
assert overlap["x509certMulti"]["signing"][0] != retired["x509cert"]


def auth(
    idp: dict, new: bool, url: str = "", publish_both: bool = False
) -> OneLogin_Saml2_Auth:
    key = NEW / "idp-signing-key.pem" if new else OLD / "privkey.unencrypted.pkcs8.pem"
    sp = {
        "entityId": f"{BASE}/metadata",
        "assertionConsumerService": {"url": f"{BASE}/acs"},
        "singleLogoutService": {"url": f"{BASE}/slo"},
        "x509cert": NEW_CERT if new else OLD_CERT,
        "privateKey": key.read_text(),
    }
    if publish_both:
        sp["x509certNew"] = NEW_CERT
    return OneLogin_Saml2_Auth(
        {
            "https": "on",
            "http_host": "sp.example.com",
            "script_name": "/slo",
            "get_data": dict(parse_qsl(urlsplit(url).query)),
        },
        {
            "strict": True,
            "sp": sp,
            "idp": idp.copy(),
            "security": {
                "logoutRequestSigned": True,
                "logoutResponseSigned": True,
                "wantMessagesSigned": True,
            },
        },
    )


print(
    json.dumps(
        [
            auth(overlap, False, publish_both=True)
            .get_settings()
            .get_sp_metadata()
            .decode(),
            auth(retired, True).get_settings().get_sp_metadata().decode(),
        ]
    ),
    flush=True,
)
for new in (False, True):
    initiator = auth(overlap, new)
    print(json.dumps(initiator.logout(name_id="alice@example.com")), flush=True)
    request, response = json.loads(input())
    for url, kind, request_id in (
        (request, "request", None),
        (response, "response", initiator.get_last_request_id()),
    ):
        receiver = auth(overlap, new, url)
        reply = receiver.process_slo(keep_local_session=True, request_id=request_id)
        assert not receiver.get_errors(), receiver.get_last_error_reason()
        if kind == "request":
            print(json.dumps(reply), flush=True)
        refreshed = auth(retired, new, url)
        refreshed.process_slo(keep_local_session=True, request_id=request_id)
        if new:
            assert not refreshed.get_errors(), refreshed.get_last_error_reason()
        else:
            assert f"invalid_logout_{kind}_signature" in refreshed.get_errors()
