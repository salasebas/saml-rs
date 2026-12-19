# Measure the Axum SP against SPID

Run this command from the repository root with Docker and BuildKit.

```sh
interop/spid/check
```

The command builds the unpublished [Axum SP](../../examples/axum-sp)
with RustCrypto and runs the suite in disposable containers with only
loopback networking. [CI](../../.github/workflows/spid.yml) fails on a
failed control, an exception, or any difference from the saved rows.
For strict L2 and L3, CI checks only the catalog totals.

All 111 response IDs blocked in the [baseline](baseline.txt) reach the
public L1 ACS. The [generic ACS](catalog.txt) matches 90 expectations.
The [strict ACS](#strict-acs-with-a-public-login) matches all 111 at each
level. Compared with L1, L2 refuses case 94 and L3 refuses 94 and 95.
[Logout](#logout-with-a-live-session) runs separately with the public L1 request and generic ACS.

These local results do not certify a deployment. Before onboarding,
replace the test keys and synthetic identity, register production endpoints,
configure federation trust and key rotation, and verify session revocation
across instances. Check that the IdP signs both the response and assertion
and supports the example's limited logout flow.

## Public SP fixture

After the generic run, the same command starts a separate Axum process for
each level. To inspect one run, set `SPID_LEVEL` to `1`, `2`, or `3`.

```sh
image=$(docker build -q -f interop/spid/Dockerfile .)
docker run --rm --network none -e SPID_LEVEL=1 "$image"
```

Without that variable, Axum uses the original routes and settings.
With it, both login routes serve a POST form. The [fixture](../../examples/axum-sp/src/spid.rs)
selects the default POST ACS at index 0 and the email attribute service at
index 1. The [local checks](public_sp.py) resolve both indexes and verify
the original request with xmlsec1 and the SP certificate. Each public run
posts a form without `RelayState` to the selected ACS and checks for the
handler's HTTP 400 response. This probe does not score a response case.

| Configuration | Metadata passed | Request passed |
| --- | ---: | ---: |
| Generic | 33/48 | 31/42 |
| Indexed services | 44/56 | 31/41 |
| Plus organization and contact | 68/75 | 31/41 |
| Signed public SP, SpidL1 | 78/78 | 47/47 |
| Signed public SP, SpidL2 or SpidL3 | 78/78 | 49/49 |

The middle two rows record intermediate measurements. The command compares
the final runs with [metadata](public-metadata.txt), [L1](request-l1.txt)
and [L2 and L3](request-l2-l3.txt) row by row. No checks skipped or blocked
in these two phases. Each public run starts a fresh login and checks that
the response generator selects the SP entity ID as its audience.
With the generic ACS, L2 and L3 stop there. L1 runs the
[response catalog](#generic-acs-with-a-public-login) and then checks
[logout](#logout-with-a-live-session). The [strict ACS](#strict-acs-with-a-public-login)
runs the catalog at all three levels.

- Baseline metadata rows 28, 35 and 36 now pass. Eight new rows check the
  attribute service. Three index checks replace six URL and binding checks.
  Three checks replace the missing attribute index failure at request row 36.
- Metadata rows 29, 37 to 39 and 46 no longer fail. The organization adds
  11 rows. Email, contact type and extensions add eight net rows.
- Request rows 38 to 42 no longer fail. The context adds six rows and L2
  and L3 add two more for `ForceAuthn`. Metadata gains a transient format check.
- The [SPID issuer](issuer.md) makes request rows 16 to 20 pass. The
  checker supplies no IDs for those rows.
- Signing raises the public metadata score from 69/76 to 78/78. The seven
  failures disappear. The [signed branch](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/metadata.py#L329-L431)
  drops 1.7.2, adds an unnumbered check and 1.7.6, and reuses 1.7.4 and
  1.7.5 for different checks. The suite repeats schema check 1.0.0.
  The generic ACS does not enforce the returned authentication level.

### Metadata signature and certificate

[AgID requires a signed descriptor](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/metadata.rst#L218-L229)
with RSA of at least 2048 bits and SHA-256 or stronger. Axum adds the contact
extensions and a root ID, then signs once with RSA-SHA256. It verifies the
result against the configured SP certificate before serving the signed bytes.
`ServiceProvider::signed_metadata_xml` signs the original descriptor, so the
fixture calls `bergshamra` on the completed XML instead.

The [public SP certificate rules](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/metadata.rst#L31-L113)
permit a self-signed seal. Each public run creates a one-day RSA-2048 key
pair for metadata and requests. The certificate uses policy
`1.3.76.16.4.2.1`, country `IT` and locality `Roma`. The fixture compares
the subject's common name, organization, URI and `PA:IT-testpa` identifier
with the display name, organization, entity ID and IPA code in the XML.
Nginx uses a separate localhost key. The suite supplies the IdP keys.

The [suite](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/metadata.py#L922-L933)
runs certificate checks only in production mode. The fixture runs its
[certificate validator](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/metadata.py#L245-L275)
separately after matching both published certificates to the local SP file.
All 36 checks pass. xmlsec1 verifies the original bytes with the SP key
and rejects a changed contact email and the HTTPS key. The offline run
excludes IPA registration, production endpoint checks and federation trust.

### Profile choices

[AgID metadata](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/metadata.rst#L235-L329)
requires the default ACS, Italian organization and one public contact of
type `other`. The writer emits the company but has no contact extension
field and requires a `mailto:` URI. The [checker](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/metadata_public.py#L123-L156)
expects a bare mailbox. The fixture inserts that mailbox and the qualified
`IPACode` and `Public` elements around the company in the unsigned descriptor.
The organization and IPA code are synthetic. The offline check cannot
confirm registration or a match to a production certificate.

[AgID login rules](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/single-sign-on.rst#L45-L83)
allow four comparisons and permit stronger authentication. The fixture
uses `minimum` for all levels and forces authentication only above L1.
The [transient policy](../../docs/conformance/web-browser-sso-generation.md)
omits `AllowCreate` under Core §3.4.1.1 and erratum E14.

## Generic baseline

The [baseline](baseline.txt) was measured at `1197be54e18819cab3409313a6e20dddd9425209` with
[italia/spid-sp-test 1.2.18](https://github.com/italia/spid-sp-test/tree/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8).
This local public SP check does not certify a deployment.

| Phase | Total | Passed | Failed | Skipped | Blocked |
| --- | ---: | ---: | ---: | ---: | ---: |
| Metadata | 48 | 33 | 15 | 0 | 0 |
| AuthnRequest | 42 | 31 | 11 | 0 | 0 |
| Response | 111 | 0 | 0 | 0 | 111 |

The first two phases count results emitted by the strict checks. Each row
gives the phase, ordinal, outcome, method and upstream IDs. A dash means
the tool supplies no ID. Some checks share IDs or report several together.
The runner preserves them before the tool drops them on errors.
Checks that emit no result contribute nothing to the totals.
The response phase counts entries in `RESPONSE_TESTS` by their actual keys.

| Classification | Rows | Cause |
| --- | --- | --- |
| SPID | Metadata 6 to 12, 35 to 36 | Unsigned metadata and no explicit default ACS at index zero |
| Application setup | Metadata 28 to 29, 37 to 39, 46 | No attribute service, organization, contact email or public contact extensions |
| SPID | Request 16 to 20 | Issuer lacks Format and NameQualifier |
| Application setup | Request 36, 38 to 42 | No attribute service index, default NameID policy instead of transient without AllowCreate, no requested authentication context |
| Tooling | All response IDs | The generator reads the missing Issuer NameQualifier before it builds the audience |
| General SAML | None identified | These results alone establish no general SAML defect |

## What reaches the ACS

The runner uses the [public metadata checks](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/metadata.py#L922-L933)
and the [CLI fallback](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/bin/spid_sp_test#L24-L32)
to the standard SPID request and response checks for `spid-sp-public`.
The generic baseline excludes production certificate checks and optional extras.
The [Dockerfile](Dockerfile) pins the tool archive, including its IdP and
alternate signing keys. The bundled IdP certificate expired in March 2025.
Only this fixture trusts its metadata directly. Never deploy these keys.

Nginx terminates HTTPS at `https://localhost` with a fresh one-day TLS
certificate. Axum serves `/saml/metadata`, `/login/post`, `/saml/acs`,
`/logout` and `/saml/slo`. The tool accepts HTTP 200 or 302 for login.
The POST form returns 200 while `/login` returns 303. The generic baseline does not score logout.

Each response case starts a new login with its own cookie jar. The runner
checks the pending cookie and unique request ID. The [official generator](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/response.py#L186-L205)
stops before signing or posting. The runner leaves the request intact and
stops for review if generation becomes possible.

Two independent controls supply the known SP audience directly to the
suite's templates and signer. Neither counts toward the official score.
Template 1 with the trusted key returns 303, sets the session cookie and
shows the test user at `/`. Template 4 with the alternate key returns 403,
sets no session cookie and leaves `/` redirecting to login. A missing
pending cookie, HTTP 400 or server error cannot satisfy the refusal check.

## Generic ACS with a public login

The generic request blocks all 111 cases. The public L1 request supplies
the issuer qualifier and service indexes before signing. The same Axum ACS
handles both configurations. The [L1 results](catalog.txt) record 90 matches,
21 mismatches and no blocked cases. All 21 mismatches opened a session when
the catalog expected refusal. These are differences from the SPID test
expectations. The run adds no SPID response policy.

Each row gives the ID, result, expected outcome, ACS status, observed
outcome and session state. The [runner](catalog.py) uses the pinned
[generator and post-signing steps](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/response.py#L411-L452)
with a fresh cookie jar and pending login per ID. It reads the allowed
statuses after the [level adjustments](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/responses/response_mods.py#L9-L31).
Case 103 permits either outcome.

The runner checks the ACS before following any redirect. Acceptance needs
a 303 to the home page, a session cookie and a user at `/`. Refusal needs
Axum's 403, no session cookie and a redirect from `/` to `/login`.
A missing pending login, generation error, transport error, HTTP 400 or
500, or inconsistent session blocks the case. The two baseline controls
and all logout logins stay outside these totals.

## Strict ACS with a public login

Use the same image and request level to compare the two policies.

```sh
docker run --rm --network none -e SPID_LEVEL=1 "$image"
docker run --rm --network none -e SPID_LEVEL=1 -e SPID_ACS=strict "$image"
```

The second run requires signatures on both the response and the assertion.
[AgID permits an unsigned response](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/single-sign-on.rst#L145-L167).
This fixture requires its signature to authenticate the response issuer
and time. It can refuse an otherwise conforming IdP. The generic ACS
keeps its original signature policy.

Compare the [generic L1 rows](catalog.txt) with the [strict L1 rows](strict.txt).
Each row counts once, including case 73 in the conditions group.

| Checks | Generic matches | Strict matches | Newly refused IDs |
| --- | ---: | ---: | --- |
| Issuers and subject | 9/19 | 19/19 | 28, 30, 45 to 49, 70 to 72 |
| Times, conditions and authentication | 26/34 | 34/34 | 14, 39, 40, 73, 74, 76, 92, 97 |
| Signatures, structure and session | 55/58 | 58/58 | 3, 98, 99 |

The [pinned suite](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/responses/settings.py#L109-L1010)
defines these expectations. The [library](../../docs/conformance/web-browser-sso-acceptance.md)
checks signatures, issuer identity, correlation, destination, status,
bearer confirmation, audience values, time syntax, validity and replay.
The [fixture](../../examples/axum-sp/src/spid/acs.rs) checks the accepted
session before the handler creates a local session.

- 27 to 31, 41 to 49 and 68 to 72 require both issuers. Only the response
  can omit entity Format, as in 31. The [transient subject](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/single-sign-on.rst#L179-L202)
  needs an IdP qualifier. This fixture recognizes only the IdP entity ID.
- 11 to 15, 36 to 40 and 110 cover issuance. The fixture keeps the exact
  IssueInstant from its own signed POST form. It accepts both issue times
  from request through receipt, inclusive, with five minutes of clock
  skew at each end. This local policy matches the library's default
  tolerance. [Case 40](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/responses/templates/case-40.xml)
  uses 2099. Issuance after the request alone is valid. Case 110 accepts
  fractional seconds.
- 63 to 66 and 73 to 82 cover bearer expiry and Conditions. The fixture
  requires both bounds and an audience restriction. [Case 73](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/responses/templates/case-73.xml)
  removes the restriction alone.
- 88 to 90 and 92 to 97 require an authentication statement and a known
  [SPID level at least as high as requested](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/single-sign-on.rst#L62-L83).
  Cases 94 to 96 exercise L1 to L3 against each minimum. The fixture
  requires SessionIndex only for an L1 request and refuses it otherwise.
- 1 succeeds. 2 to 5, 100, xsw1 to xsw8 and xslt must fail signature or
  structure checks. 8 to 10 and 32 to 35 cover IDs, versions and assertion
  presence. 16 to 21, 51 to 62, 83 and 85 to 87 require correlation,
  destination, bearer confirmation and the SP audience.
- 22 to 24 and 26 refuse missing or invalid status. 104 to 108 and 111
  return the application's refusal page for IdP errors 19 to 23 and 25.
  The runner checks session state and HTTP status, not localized text.
- [Attribute statements](https://github.com/italia/spid-regole-tecniche/blob/1e83863c1e643001bc484d9cbe9ed7e03558c9a0/single-sign-on.rst#L205-L220)
  are optional. An empty statement fails 98. The fixture also requires
  a value element for each attribute per 99. Case 103 allows either
  outcome. Case 109 accepts an omitted attribute NameFormat.

After each strict result the runner resends the same response with the
original pending cookie and no session cookie. The handler takes the
pending login before validation. The second POST must return 400 and
leave the browser signed out, even after an initial refusal.

## Logout with a live session

[AgID session rules](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-logout.rst#L7-L21)
associate the global session with L1. For each [logout check](spid_logout.py),
a fresh case 1 login opens a real Axum session. The runner acts as the IdP
with the suite key. It does not exercise a remote IdP or global fan-out.

[AgID table 1](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-logout.rst#L63-L90)
requires the SP to close its session before it sends the request.
The runner checks the browser and retries the old cookie before the reply
and after each [outcome](logout.txt). Neither can access the home page.

- The runner verifies the RSA-SHA256 signature over the original Redirect
  query and matches the transient NameID, IdP qualifier and session index
  to the login. The [AgID request text](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-logout.rst#L156-L168)
  calls for an XML Signature element. Redirect signs the query under
  [Bindings §3.4](../../docs/conformance/single-logout.md). The SP issuer
  lacks the required Format and NameQualifier. The [issuer exception](issuer.md)
  covers login only.
- Signed success returns 200 with either the generic issuer or the
  [AgID response issuer](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-logout.rst#L181-L196).
  A bad signature, a signed wrong InResponseTo with the right RelayState,
  and [Requester with PartialLogout](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-logout.rst#L125-L132)
  each return 403. Replaying success returns 400 because the
  [handler](../../examples/axum-sp/src/handlers.rs) consumes pending state.
- The [example routes](../../examples/axum-sp/src/lib.rs) start logout
  over Redirect only. Participant POST is blocked. The example has no
  handler for a session authority's LogoutRequest, so IdP-initiated
  Redirect, POST and SOAP are blocked. These limits apply to the example.
