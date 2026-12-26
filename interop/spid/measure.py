import logging
import os
import time
from base64 import b64encode
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import requests
from catalog import BASE, LOGIN, METADATA, catalog
from lxml import etree
from public_sp import verify
from spid_logout import logout
from spid_sp_test import AbstractSpidCheck
from spid_sp_test.authn_request import SpidSpAuthnReqCheck, get_authn_request
from spid_sp_test.metadata import SpidSpMetadataCheck
from spid_sp_test.response import SpidSpResponseCheck, saml_rnd_id
from spid_sp_test.responses.settings import DEFAULT_RESPONSE, RESPONSE_TESTS

logging.disable(logging.CRITICAL)


class Report(AbstractSpidCheck):
    """Keep IDs before AbstractSpidCheck.handle_error drops them."""

    def handle_result(self, level: str, title: str, *args: Any, **kwargs: Any) -> None:
        position = len(self.results)
        super().handle_result(level, title, *args, **kwargs)
        if len(self.results) > position:
            self.results[position]["method"] = kwargs["method"]
            self.results[position]["test_id"] = kwargs.get("test_id")


class Metadata(Report, SpidSpMetadataCheck):
    pass


class Request(Report, SpidSpAuthnReqCheck):
    pass


def report(phase: str, results: list[dict]) -> None:
    counts = Counter()
    for index, row in enumerate(results, 1):
        status = {"success": "passed", "failure": "failed", "blocked": "blocked"}[
            row["result"]
        ]
        counts[status] += 1
        ids = ",".join(row["test_id"] or []) or "-"
        print(phase, index, status, row["method"], ids)
    print(
        phase,
        "total",
        len(results),
        "passed",
        counts["passed"],
        "failed",
        counts["failed"],
        "skipped",
        0,
        "blocked",
        counts["blocked"],
    )


def responses(md: Metadata) -> None:
    blocked = []
    seen = set()
    for case in RESPONSE_TESTS:
        with requests.Session() as session:
            check = SpidSpResponseCheck(
                metadata_etree=md.doc,
                authn_request_url=LOGIN,
                requests_session=session,
                request_method="GET",
                test_names=[case],
            )
            try:
                check.test_profile_spid_sp()
            except KeyError as error:
                issuer = check.authnreq_etree.find("Issuer")
                if (
                    error.args != ("NameQualifier",)
                    or issuer is None
                    or "NameQualifier" in issuer.attrib
                ):
                    raise
                relay = check.authn_request_data["RelayState"]
                request_id = check.authnreq_attrs["ID"]
                if (
                    not session.cookies.get(f"__Host-saml_pending_{relay}")
                    or not request_id
                    or request_id in seen
                ):
                    raise RuntimeError("Missing or reused pending login") from error
                seen.add(request_id)
                blocked.append(
                    {
                        "result": "blocked",
                        "method": "Issuer/@NameQualifier",
                        "test_id": [case],
                    }
                )
            else:
                raise RuntimeError(
                    f"Case {case} passed the generation barrier. Reassess ACS scoring."
                )
    report("response", blocked)


def control(case: str) -> None:
    with requests.Session() as browser:
        browser.verify = "/tmp/sp.crt"
        data = get_authn_request(LOGIN, requests_session=browser)
        request = etree.fromstring(data["SAMLRequest_xml"])
        signer = SpidSpResponseCheck()
        expiry = datetime.now(UTC) + timedelta(minutes=5)
        signer.authnreq_attrs = request.attrib
        signer.response_attrs = dict(
            DEFAULT_RESPONSE,
            ResponseID=saml_rnd_id(),
            AssertionID=saml_rnd_id(),
            AuthnRequestID=request.get("ID"),
            IssueInstant=request.get("IssueInstant"),
            AuthnIstant=request.get("IssueInstant"),
            NotOnOrAfter=expiry.strftime("%Y-%m-%dT%H:%M:%SZ"),
            AssertionConsumerURL=BASE + "/saml/acs",
            Audience=METADATA,
            SessionIndex=saml_rnd_id(),
            NameID="test-user",
        )
        template = signer.load_test(case)
        xml = signer.sign(template.render(), key_file=template.private_key)
        acs = browser.post(
            BASE + "/saml/acs",
            data={
                "RelayState": data["RelayState"],
                "SAMLResponse": b64encode(xml.encode()),
            },
            allow_redirects=False,
            timeout=5,
        )
        home = browser.get(BASE, allow_redirects=False, timeout=5)
        observed = (acs.status_code, home.status_code, "__Host-sp_session" in browser.cookies)
        if case == "1":
            if (
                observed != (303, 200, True)
                or etree.HTML(home.content).xpath("normalize-space(//strong)")
                != "test-user"
            ):
                raise RuntimeError(f"Trusted login failed {observed}")
        elif observed != (403, 303, False) or home.headers["Location"] != "/login":
            raise RuntimeError(f"Unexpected untrusted login outcome {observed}")
        print(
            "control",
            case,
            "ACS",
            acs.status_code,
            "home",
            home.status_code,
            "session",
            observed[2],
        )


def main() -> None:
    for _ in range(50):
        if requests.get(METADATA, verify="/tmp/sp.crt", timeout=3).status_code == 200:
            break
        time.sleep(0.1)
    else:
        raise RuntimeError("Axum did not serve metadata")

    md = Metadata(metadata_url=METADATA)
    md.load()
    md.test_profile_spid_sp_public()
    report("metadata", md.results)
    req = Request(metadata=md.metadata, authn_request_url=LOGIN)
    req.load()
    if level := os.environ.get("SPID_LEVEL"):
        verify(md.metadata, req.authn_request_decoded, level)
    req.test_profile_spid_sp()
    report("request", req.results)
    if level:
        if os.environ.get("SPID_ACS") == "strict":
            catalog(md.doc, replay=True)
            return
        if level == "1":
            catalog(md.doc)
            logout(md.doc)
            return
        with requests.Session() as session:
            generator = SpidSpResponseCheck(
                metadata_etree=md.doc,
                authn_request_url=LOGIN,
                requests_session=session,
                request_method="GET",
            )
            generator.do_authnrequest()
            if generator.response_attrs["Audience"] != METADATA:
                raise RuntimeError("SPID generator selected the wrong SP audience")
        return
    responses(md)
    control("1")
    control("4")


if __name__ == "__main__":
    main()
