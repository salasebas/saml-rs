import subprocess
from base64 import b64decode
from pathlib import Path

import requests
from cryptography import x509
from lxml import etree
from spid_sp_test.compliant_certificates import check_certificate

DS = "{http://www.w3.org/2000/09/xmldsig#}"
SP_CERT = "/tmp/public.crt"

MD = "{urn:oasis:names:tc:SAML:2.0:metadata}"
SPID = "{https://spid.gov.it/saml-extensions}"
PROTOCOL = "{urn:oasis:names:tc:SAML:2.0:protocol}"
ASSERTION = "{urn:oasis:names:tc:SAML:2.0:assertion}"


def verify_signature(xml: bytes, element: str, certificate: str) -> None:
    subprocess.run(
        [
            "xmlsec1", "--verify",
            "--enabled-key-data", "key-name",
            "--pubkey-cert-pem", certificate,
            "--id-attr:ID", element, "-",
        ],
        input=xml,
        check=True,
        capture_output=True,
    )


def verify_metadata(metadata: bytes, root: etree._Element) -> None:
    (signature,) = root.findall(f"{DS}Signature")
    (reference,) = signature.findall(f"{DS}SignedInfo/{DS}Reference")
    if not root.get("ID") or reference.get("URI") != "#" + root.get("ID"):
        raise ValueError("Expected a reference to the metadata root")
    verify_signature(metadata, "EntityDescriptor", SP_CERT)
    changed = metadata.replace(b"spid@example.org", b"other@example.org", 1)
    if changed == metadata:
        raise ValueError("Missing signed contact email")
    for xml, cert in [(changed, SP_CERT), (metadata, "/tmp/sp.crt")]:
        try:
            verify_signature(xml, "EntityDescriptor", cert)
        except subprocess.CalledProcessError as error:
            if b"FAIL" not in error.stderr:
                raise
        else:
            raise ValueError("Accepted changed metadata or an unrelated HTTPS key")

    role = root.find(f"{MD}SPSSODescriptor")
    (signing,) = role.findall(f"{MD}KeyDescriptor[@use='signing']")
    expected = x509.load_pem_x509_certificate(Path(SP_CERT).read_bytes())
    for parent in (signature, signing):
        (cert,) = parent.findall(f"{DS}KeyInfo/{DS}X509Data/{DS}X509Certificate")
        if x509.load_der_x509_certificate(b64decode(cert.text)) != expected:
            raise ValueError("Published certificate differs from the SP credential")

    checks = check_certificate(SP_CERT, "Public")
    failures = [row for row in checks if row["result"] != "success"]
    if not checks or failures:
        raise ValueError(f"Public SP certificate checks failed: {failures}")
    organization = root.find(f"{MD}Organization")
    for oid, value in {
        "2.5.4.3": organization.findtext(f"{MD}OrganizationDisplayName"),
        "2.5.4.10": organization.findtext(f"{MD}OrganizationName"),
        "2.5.4.83": root.get("entityID"),
        "2.5.4.97": "PA:IT-" + root.findtext(f"{MD}ContactPerson/{MD}Extensions/{SPID}IPACode"),
    }.items():
        (attribute,) = expected.subject.get_attributes_for_oid(x509.ObjectIdentifier(oid))
        if attribute.value != value:
            raise ValueError(f"SP certificate subject {oid} differs from metadata")
    print("certificate total", len(checks), "passed", len(checks), "failed 0")


def verify(metadata: bytes, request: bytes, level: str) -> None:
    verify_signature(request, "AuthnRequest", SP_CERT)
    root = etree.fromstring(metadata)
    verify_metadata(metadata, root)
    login = etree.fromstring(request)
    role = root.find(f"{MD}SPSSODescriptor")
    acs = login.get("AssertionConsumerServiceIndex")
    service = login.get("AttributeConsumingServiceIndex")
    if (
        acs != "0"
        or service != "1"
        or "AssertionConsumerServiceURL" in login.attrib
        or "ProtocolBinding" in login.attrib
    ):
        raise ValueError("Expected indexed POST ACS 0 and attribute service 1")
    (endpoint,) = role.findall(f"{MD}AssertionConsumerService[@index='{acs}']")
    if (
        endpoint.get("Location"),
        endpoint.get("Binding"),
        endpoint.get("isDefault"),
    ) != (
        "https://localhost/saml/acs",
        "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST",
        "true",
    ):
        raise ValueError("Selected ACS does not match the live POST endpoint")
    response = requests.post(
        endpoint.get("Location"),
        data={"SAMLResponse": ""},
        verify="/tmp/sp.crt",
        allow_redirects=False,
        timeout=5,
    )
    if (response.status_code, response.text) != (400, "Bad request.\n"):
        raise ValueError("Selected ACS did not reject a form without RelayState")
    (attributes,) = role.findall(f"{MD}AttributeConsumingService[@index='{service}']")
    if [item.get("Name") for item in attributes.findall(f"{MD}RequestedAttribute")] != [
        "email"
    ]:
        raise ValueError("Selected service must request only email")
    (contact,) = root.findall(f"{MD}ContactPerson[@contactType='other']")
    (extensions,) = contact.findall(f"{MD}Extensions")
    if (
        extensions.findtext(f"{SPID}IPACode") != "testpa"
        or extensions.findtext(f"{SPID}Public") != ""
    ):
        raise ValueError("Missing public SPID contact extensions")
    (policy,) = login.findall(f"{PROTOCOL}NameIDPolicy")
    if (
        policy.get("Format") != "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
        or "AllowCreate" in policy.attrib
    ):
        raise ValueError("Expected transient NameID without AllowCreate")
    (context,) = login.findall(f"{PROTOCOL}RequestedAuthnContext")
    (reference,) = context.findall(f"{ASSERTION}AuthnContextClassRef")
    if (reference.text, context.get("Comparison"), login.get("ForceAuthn")) != (
        f"https://www.spid.gov.it/SpidL{level}",
        "minimum",
        None if level == "1" else "true",
    ):
        raise ValueError(f"Unexpected authentication policy for SpidL{level}")
