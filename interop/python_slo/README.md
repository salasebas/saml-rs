# HTTP-Redirect logout with python3-saml

## Signing certificate rotation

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

## Lowercase percent escapes

[PowerDNS-Admin](https://github.com/PowerDNS-Admin/PowerDNS-Admin/blob/89bb5a1c19effa3da10a966abeb91e9e10897e47/powerdnsadmin/services/saml.py#L82-L93)
passes the original query to OneLogin to preserve the signed bytes.
Bindings §3.4.4.1 requires the verifier to put the parameters in binding
order and keep their original URL-encoded values. Changing `%2f` to `%2F`
changes the signed bytes even though both decode to `/`.

Run the Rust test from the repository root. It reads the signed fixture
without Python. To regenerate the fixture and compare OneLogin's signature
verifier, run the second command.

```sh
cargo test --test python_slo redirect_logout_verifies_the_original_percent_escapes
uv run --python 3.14 interop/python_slo/lowercase.py
```

The script signs a synthetic `LogoutRequest` with RSA-SHA256 and the test SP
key. It then changes only `RelayState=%2fhome` to `RelayState=%2Fhome`.
The parameter order and signature stay fixed. The Rust IdP calls
`receive_slo`. The Python SP uses the same certificate as its IdP trust
anchor and checks only the detached signature with `validate_request_signature`.

| Verifier | Original | Changed |
| --- | --- | --- |
| saml-rs | Accepted | Rejected |
| python3-saml 1.16.0 default | Rejected | Rejected |
| `lowercase_urlencoding=True` | Accepted | Accepted |
| `validate_signature_from_qs=True` with `query_string` | Accepted | Rejected |

[OneLogin](https://github.com/SAML-Toolkits/python3-saml/blob/v1.16.0/src/onelogin/saml2/auth.py#L702-L711)
re-encodes decoded values by default.
[Its encoder](https://github.com/SAML-Toolkits/python3-saml/blob/v1.16.0/src/onelogin/saml2/utils.py#L72-L88)
uses uppercase escapes unless the caller selects lowercase.
[The raw query path](https://github.com/SAML-Toolkits/python3-saml/blob/v1.16.0/src/onelogin/saml2/auth.py#L546-L559)
preserves the spelling of each value.
