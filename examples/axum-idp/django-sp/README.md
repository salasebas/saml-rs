# Check Django sign-in with the Axum IdP

Run locally only. The signing keys are public, and the test accounts
require no credentials.

Install the repository's Rust toolchain, Bash, Node.js 24 with npm, and
[uv](https://docs.astral.sh/uv/). Leave ports 3100 and 3101 free.
Run the check from the repository root.

```sh
examples/axum-idp/check-django
```

On Linux, add `--with-deps` to install Chromium's system dependencies.
This may require root access.

The example uses python3-saml directly to map attributes to a Django
user without django-allauth's organization routes or social accounts.
Playwright checks both outcomes in separate Chromium sessions.

- **Sign in.** After Django validates the signed response, `/me` returns
  `carol@example.com` as the username and `carol.work@example.com` as the email.
- **Decline.** Django returns HTTP 403. A subsequent request to `/me`
  confirms the user is anonymous.

## Cleanup and CI cost

Playwright stops both servers on exit. Each run starts with an empty
in-memory SQLite database. To remove the Python environment, delete
`examples/axum-idp/django-sp/.venv`.

The check runs outside Cargo tests and CI. It took 2.6 seconds on macOS
with warm caches. A fresh CI runner must also build the IdP and install
Chromium, Node dependencies, Python 3.14.10, and the [pinned packages](requirements.txt).
