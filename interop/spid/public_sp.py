import subprocess

import requests
from lxml import etree

MD = "{urn:oasis:names:tc:SAML:2.0:metadata}"
SPID = "{https://spid.gov.it/saml-extensions}"
PROTOCOL = "{urn:oasis:names:tc:SAML:2.0:protocol}"
ASSERTION = "{urn:oasis:names:tc:SAML:2.0:assertion}"


def verify(metadata: bytes, request: bytes, level: str) -> None:
    subprocess.run(
        [
            "xmlsec1",
            "--verify",
            "--trusted-pem",
            "/tmp/sp.crt",
            "--pubkey-cert-pem",
            "/tmp/sp.crt",
            "--id-attr:ID",
            "AuthnRequest",
            "-",
        ],
        input=request,
        check=True,
    )
    root = etree.fromstring(metadata)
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
