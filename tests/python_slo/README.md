# Redirect logout during signing certificate rotation

Run this test from the repository root with Cargo and uv installed.
uv runs Python 3.14 and installs the dependencies pinned in [peer.py](peer.py).

```sh
cargo test --test python_slo -- --ignored
```

The saml-rs IdP and the python3-saml 1.16.0 SP each start logout and
answer the other's request. They exchange metadata and signed HTTP-Redirect
URLs over pipes. The test uses synthetic keys and a synthetic user.
It trusts the local metadata and disables replay caching so it can check
each signed message against two snapshots.

Both peers publish the old signing certificate first and the new one
second. The IdP uses `with_additional_signing_certificate`. The SP uses
`x509certNew`. Each verifier then loads fresh metadata with only the new
certificate. Both peers gave the same results for both message types.

| Signing key | Certificates in metadata | LogoutRequest | LogoutResponse |
| --- | --- | --- | --- |
| Old | Old, new | Accepted | Accepted |
| New | Old, new | Accepted | Accepted |
| Old | New | Signature rejected | Signature rejected |
| New | New | Accepted | Accepted |

The [python-social-auth SAML backend](https://github.com/python-social-auth/social-core/blob/f3e3ba3e64a25137a323ebc0d0d7df42a1dfcec2/social_core/backends/saml.py#L307-L313)
supports multiple IdP certificates and
[calls `process_slo`](https://github.com/python-social-auth/social-core/blob/f3e3ba3e64a25137a323ebc0d0d7df42a1dfcec2/social_core/backends/saml.py#L1077-L1091).
During [key rollover](https://github.com/SAML-Toolkits/python3-saml/blob/v1.16.0/README.md#sp-key-rollover),
checking only the first certificate would break logout as soon as the
sender switched to the new key.
