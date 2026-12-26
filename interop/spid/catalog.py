from base64 import b64encode
from collections import Counter

import requests
from lxml import etree
from saml2.sigver import XmlsecError
from spid_sp_test.response import SpidSpResponseCheck
from spid_sp_test.responses.settings import RESPONSE_TESTS

BASE = "https://localhost"
METADATA = BASE + "/saml/metadata"
LOGIN = BASE + "/login/post"
ACS = BASE + "/saml/acs"


def login(
    browser: requests.Session, metadata: etree._Element, case: str, seen: set[str]
) -> SpidSpResponseCheck:
    browser.verify = "/tmp/sp.crt"
    check = SpidSpResponseCheck(
        metadata_etree=metadata,
        authn_request_url=LOGIN,
        requests_session=browser,
        request_method="GET",
        test_names=[case],
    )
    check.do_authnrequest()
    relay = check.authn_request_data["RelayState"]
    request_id = check.authnreq_attrs["ID"]
    if (
        not relay
        or not browser.cookies.get(f"__Host-saml_pending_{relay}")
        or not request_id
        or request_id in seen
    ):
        raise RuntimeError("Missing or reused pending login")
    seen.add(request_id)
    if check.response_attrs["Audience"] != METADATA or check.acs_url != ACS:
        raise RuntimeError("Unexpected audience or ACS")
    return check


def session_state(browser: requests.Session) -> str:
    home = browser.get(BASE, allow_redirects=False, timeout=5)
    if (
        home.status_code == 200
        and browser.cookies.get("__Host-sp_session")
        and etree.HTML(home.content).xpath("normalize-space(//strong)")
    ):
        return "active"
    if (
        home.status_code == 303
        and home.headers.get("Location") == "/login"
        and "__Host-sp_session" not in browser.cookies
    ):
        return "absent"
    return f"inconsistent-{home.status_code}"


def prepare(check: SpidSpResponseCheck, case: str) -> tuple[str, str]:
    check.load_user_attributes()
    template = check.load_test(case)
    codes = template.conf["status_codes"]
    expected = "accept" if codes == [200] else "either" if 200 in codes else "refuse"
    xml = check.sign(
        template.render(user_attrs=check.user_attrs),
        key_file=template.private_key,
        cert_file=template.response_attrs.get("X509Certificate"),
    )
    xml = check.post_xml(xml, RESPONSE_TESTS[case])
    return expected, xml


def deliver(
    browser: requests.Session, check: SpidSpResponseCheck, xml: str
) -> requests.Response:
    return browser.post(
        ACS,
        data={
            "RelayState": check.authn_request_data["RelayState"],
            "SAMLResponse": b64encode(xml.encode()),
        },
        allow_redirects=False,
        timeout=5,
    )


def catalog(metadata: etree._Element, *, replay: bool = False) -> None:
    seen: set[str] = set()
    counts = Counter()
    for case in RESPONSE_TESTS:
        with requests.Session() as browser:
            expected = "unknown"
            stage = "login"
            status = "-"
            try:
                check = login(browser, metadata, case, seen)
                stage = "generator"
                expected, xml = prepare(check, case)
                stage = "transport"
                pending = browser.cookies.copy()
                response = deliver(browser, check, xml)
                status = str(response.status_code)
                stage = "home"
                state = session_state(browser)
            except (
                requests.RequestException,
                XmlsecError,
                etree.Error,
                KeyError,
                RuntimeError,
                ValueError,
            ) as error:
                print(
                    "catalog",
                    case,
                    "blocked",
                    expected,
                    "ACS",
                    status,
                    stage,
                    type(error).__name__,
                    "session unknown",
                )
                counts["blocked"] += 1
                continue
            if (
                response.status_code == 303
                and response.headers.get("Location") == BASE + "/"
                and state == "active"
            ):
                outcome = "accept"
            elif (
                response.status_code == 403
                and response.text == "Request refused.\n"
                and state == "absent"
            ):
                outcome = "refuse"
            else:
                outcome = "application-error"
            if outcome == "application-error":
                result = "blocked"
            elif expected in (outcome, "either"):
                result = "passed"
            else:
                result = "failed"
            print(
                "catalog",
                case,
                result,
                expected,
                "ACS",
                status,
                outcome,
                "session",
                state,
            )
            counts[result] += 1
            if replay:
                browser.cookies = pending
                retry = deliver(browser, check, xml)
                if (
                    retry.status_code != 400
                    or retry.text != "Bad request.\n"
                    or session_state(browser) != "absent"
                ):
                    raise RuntimeError(f"Pending login reused for {case}")
    print(
        "catalog total",
        counts.total(),
        "passed",
        counts["passed"],
        "failed",
        counts["failed"],
        "blocked",
        counts["blocked"],
    )
