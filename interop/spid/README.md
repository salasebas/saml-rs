# Measure the Axum SP against SPID

Run this command from the repository root with Docker and BuildKit.

```sh
interop/spid/check
```

The command builds the unpublished [Axum SP](../../examples/axum-sp)
with RustCrypto and runs the suite in a disposable container with only
loopback networking. It prints the totals and exits zero when the controls
pass and every row matches [baseline.txt](baseline.txt). A difference,
an unexpected exception or a failed control stops the check. Review even
improvements before replacing the baseline.

## Results

Measured at `1197be54e18819cab3409313a6e20dddd9425209` with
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
Production certificate checks and optional extra checks are outside this run.
The [Dockerfile](Dockerfile) pins the tool archive, including its IdP and
alternate signing keys. The bundled IdP certificate expired in March 2025.
Only this fixture trusts its metadata directly. Never deploy these keys.

Nginx terminates HTTPS at `https://localhost` with a fresh one-day SP
certificate. Axum serves `/saml/metadata`, `/login/post`, `/saml/acs`,
`/logout` and `/saml/slo`. The tool accepts HTTP 200 or 302 for login.
The POST form returns 200 while `/login` returns 303. Logout is available
but unscored.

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
