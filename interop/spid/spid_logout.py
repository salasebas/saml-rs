import zlib
from base64 import b64decode, b64encode
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlencode, urlsplit

import requests
from catalog import BASE, METADATA, deliver, login, prepare, session_state
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from lxml import etree
from public_sp import ASSERTION, PROTOCOL
from spid_sp_test.idp.settings import SAML2_IDP_CONFIG
from spid_sp_test.response import saml_rnd_id

IDP = "https://localhost:8443"
SLO = BASE + "/saml/slo"
ALGORITHM = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
STATUS = "urn:oasis:names:tc:SAML:2.0:status:"


def verify_request(location: str, name: str, index: str) -> tuple[str, str]:
    url = urlsplit(location)
    query, signature = url.query.split("&Signature=")
    fields = parse_qs(query, strict_parsing=True)
    if list(fields) != ["SAMLRequest", "RelayState", "SigAlg"] or fields["SigAlg"] != [
        ALGORITHM
    ]:
        raise ValueError("Unexpected logout query")
    cert = x509.load_pem_x509_certificate(Path("/tmp/public.crt").read_bytes())
    public_key = cert.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey) or public_key.key_size < 2048:
        raise ValueError("Expected an RSA key of at least 2048 bits")
    public_key.verify(
        b64decode(unquote(signature), validate=True),
        query.encode(),
        padding.PKCS1v15(),
        hashes.SHA256(),
    )
    request = etree.fromstring(
        zlib.decompress(b64decode(fields["SAMLRequest"][0]), -15)
    )
    (issuer,) = request.findall(ASSERTION + "Issuer")
    (subject,) = request.findall(ASSERTION + "NameID")
    if (
        request.tag != PROTOCOL + "LogoutRequest"
        or url._replace(query="").geturl() != IDP + "/samlsso"
        or request.get("Destination") != IDP + "/samlsso"
        or issuer.text != METADATA
        or issuer.attrib
        or not name
        or (subject.text or "").strip() != name
        or subject.get("Format")
        != "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
        or subject.get("NameQualifier") != IDP
        or request.findtext(PROTOCOL + "SessionIndex") != index
        or not index
    ):
        raise ValueError("Unexpected logout request or session")
    return request.attrib["ID"], fields["RelayState"][0]


def reply(case: str, request_id: str, relay: str) -> str:
    root = etree.Element(
        PROTOCOL + "LogoutResponse",
        ID=saml_rnd_id(),
        Version="2.0",
        Destination=SLO,
        IssueInstant=datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        InResponseTo=saml_rnd_id() if case == "wrong-id" else request_id,
    )
    issuer = etree.SubElement(root, ASSERTION + "Issuer")
    issuer.text = IDP
    if case == "qualified":
        issuer.set("Format", "urn:oasis:names:tc:SAML:2.0:nameid-format:entity")
        issuer.set("NameQualifier", IDP)
    status = etree.SubElement(root, PROTOCOL + "Status")
    code = etree.SubElement(
        status,
        PROTOCOL + "StatusCode",
        Value=STATUS + ("Requester" if case == "partial" else "Success"),
    )
    if case == "partial":
        etree.SubElement(code, PROTOCOL + "StatusCode", Value=STATUS + "PartialLogout")
    payload = zlib.compress(etree.tostring(root), wbits=-15)
    query = urlencode(
        {"SAMLResponse": b64encode(payload), "RelayState": relay, "SigAlg": ALGORITHM},
        quote_via=quote,
    )
    path = SAML2_IDP_CONFIG["key_file"]
    if not isinstance(path, str):
        raise TypeError("Missing IdP key path")
    key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise TypeError("Expected an RSA signing key")
    signature = key.sign(query.encode(), padding.PKCS1v15(), hashes.SHA256())
    if case == "bad-signature":
        signature = bytes([signature[0] ^ 1]) + signature[1:]
    return SLO + "?" + query + "&Signature=" + quote(b64encode(signature), safe="")


def signed_out(browser: requests.Session, old_cookie: str) -> None:
    if session_state(browser) != "absent":
        raise RuntimeError("Browser still authenticated")
    home = requests.get(
        BASE,
        cookies={"__Host-sp_session": old_cookie},
        verify="/tmp/sp.crt",
        allow_redirects=False,
        timeout=5,
    )
    if home.status_code != 303 or home.headers.get("Location") != "/login":
        raise RuntimeError("Old session still usable")


def logout(metadata: etree._Element) -> None:
    seen: set[str] = set()
    for case in ("success", "bad-signature", "wrong-id", "partial", "qualified"):
        with requests.Session() as browser:
            check = login(browser, metadata, "1", seen)
            _, xml = prepare(check, "1")
            acs = deliver(browser, check, xml)
            if acs.status_code != 303 or session_state(browser) != "active":
                raise RuntimeError("Logout requires a real session")
            cookie = browser.cookies["__Host-sp_session"]
            start = browser.post(
                BASE + "/logout",
                headers={"Origin": BASE},
                allow_redirects=False,
                timeout=5,
            )
            if start.status_code != 303:
                raise RuntimeError("Logout did not redirect")
            assertion = etree.fromstring(xml.encode())
            (name,) = assertion.findall(".//" + ASSERTION + "NameID")
            (statement,) = assertion.findall(".//" + ASSERTION + "AuthnStatement")
            request_id, relay = verify_request(
                start.headers["Location"],
                (name.text or "").strip(),
                statement.attrib["SessionIndex"],
            )
            signed_out(browser, cookie)
            url = reply(case, request_id, relay)
            response = browser.get(url, allow_redirects=False, timeout=5)
            signed_out(browser, cookie)
            if case in ("success", "qualified"):
                if response.status_code != 200 or "Signed out." not in response.text:
                    raise RuntimeError("Expected signed logout completion")
            elif response.status_code != 403 or response.text != "Request refused.\n":
                raise RuntimeError(f"Expected logout refusal for {case}")
            print("logout", case, response.status_code, "session absent")
            if case == "success":
                replay = browser.get(url, allow_redirects=False, timeout=5)
                signed_out(browser, cookie)
                if replay.status_code != 400 or replay.text != "Bad request.\n":
                    raise RuntimeError("Expected consumed logout state")
                print("logout replay", replay.status_code, "session absent")
    print(
        "logout participant Redirect signature verified issuer missing-Format-and-NameQualifier"
    )
    print("logout participant POST blocked Redirect-only")
    print("logout authority Redirect POST SOAP blocked no-request-handler")
