# Check Django sign-in with the Axum IdP

Use only the local test accounts. The signing keys are public fixtures.
The servers trust local metadata over HTTP, and the account buttons do
not check credentials.

## Run both decisions

Install the repository's Rust toolchain, Bash, Node.js 24 with npm, and
[uv](https://docs.astral.sh/uv/). Keep ports 3100 and 3101 free. Run
one Axum IdP example at a time. From the repository root, run

```sh
examples/axum-idp/check-django
```

The script builds the IdP and uses the shared Playwright setup to install
the locked Node dependencies and Chromium. On Linux, pass `--with-deps`
to install Chromium's system dependencies. This can require root access.
uv installs Python 3.14.10 if needed and syncs the local virtual environment
with [the pinned packages](requirements.txt).

Playwright pipes the SP metadata into Axum. Django reads the IdP certificate
and SSO endpoint from the local IdP metadata. Chromium starts at `/login`.
Axum verifies the signed Redirect request before it offers the accounts.

1. Playwright selects **Use carol@example.com**. The browser posts the response to
   `/acs`. python3-saml checks the response and assertion signatures in
   strict mode. Django matches the request ID and RelayState against the
   session, maps NameID to the username and `mail` to the email field,
   and logs the user in. A separate request to `/me` checks the authenticated
   user and both fields. Carol shares `carol@example.com` as NameID and
   `carol.work@example.com` as `mail` so a swapped mapping fails.
2. Playwright selects **Decline** in a fresh browser context. The test expects HTTP 403
   and an anonymous user at `/me`. Treat the reported status as diagnostic
   only. python3-saml checks the response status before the signature.

## Reset and CI cost

Playwright stops both servers on exit. Django runs migrations against
an in-memory SQLite database at startup. Stopping Django discards users
and sessions. Rerun the command to start with an empty database.
Delete `examples/axum-idp/django-sp/.venv` to remove the Python environment.
The Playwright browser, Node dependencies, uv cache, and Cargo build
remain available for other runs.

The check runs on demand outside Cargo tests and CI. A separate CI job
would need one Chromium worker, the Rust build, Node, uv, Python, and
seven Python packages, including binary wheels for lxml and xmlsec.
On macOS with warm caches, the command took 2.6 seconds. A cold runner
must also download Chromium and compile the IdP. The check needs no
database service, Docker, external account, or PySAML2.

## Why use python3-saml directly?

The [django-allauth SAML provider](https://docs.allauth.org/en/latest/socialaccount/providers/saml.html)
supports request signing and attribute mapping. It also routes logins by
organization and manages social accounts. This example has one IdP and
checks Django's own user and session. Using
[python3-saml](https://github.com/SAML-Toolkits/python3-saml/tree/v1.16.0)
directly keeps that mapping visible. The example must therefore handle
request correlation and user creation itself.
