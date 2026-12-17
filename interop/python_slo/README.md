# Single Logout with Python service providers

## Signing certificate rotation

Run this test from the repository root with Cargo and uv installed.
uv runs Python 3.14 and installs the dependencies pinned in [peer.py](peer.py).

```sh
cargo test --test python_slo redirect_logout_during_signing_key_rotation -- --ignored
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

## Omitted NameID format

[python-social-auth](https://github.com/python-social-auth/social-core/blob/26d5f2211e77f21eece9224c83adc9a7f5e0731a/social_core/backends/saml.py#L1077-L1084)
passes the saved name and session index to OneLogin without a format or
qualifiers. With the [default SP settings](https://github.com/SAML-Toolkits/python3-saml/blob/v1.16.0/src/onelogin/saml2/settings.py#L285),
python3-saml 1.16.0 omits `Format`. A configured SP format can supply a
different default. [OneLogin also omits an explicit `unspecified`](https://github.com/SAML-Toolkits/python3-saml/blob/v1.16.0/src/onelogin/saml2/logout_request.py#L74-L99).

To repeat the qualified case in a disposable checkout, use the keys and
settings from [signing certificate rotation](#signing-certificate-rotation).
In [peer.py](peer.py), replace the line that prints `initiator.logout(...)`
with the following code inside the loop.

```python
    from onelogin.saml2.constants import OneLogin_Saml2_Constants

    url = initiator.logout(
        name_id="alice@example.com",
        name_id_format=OneLogin_Saml2_Constants.NAMEID_UNSPECIFIED,
        nq="https://idp.example.com/metadata",
        spnq="https://sp.example.com/metadata",
    )
    print(json.dumps(url), flush=True)
```

In [the Rust test](../../tests/python_slo.rs), insert these checks after
`let received = receive(&both)?;`. Run `cargo test --test python_slo redirect_logout_during_signing_key_rotation -- --ignored`.

```rust,ignore
let id = received.message().name_id().ok_or("missing NameID")?;
assert_eq!(id.format(), None);
let stored = NameId::new("alice@example.com")
    .with_format(saml_rs::NameIdFormat::Unspecified)
    .with_name_qualifier("https://idp.example.com/metadata")
    .with_sp_name_qualifier("https://sp.example.com/metadata");
assert!(id.strongly_matches(&stored));
assert!(!id.strongly_matches(&stored.with_name_qualifier("https://other.example.com")));
```

With either signing key, the Rust IdP accepted the signed request.
The identifier matched the stored session's explicit `unspecified` format
only with matching qualifiers. Changing just `NameQualifier` prevented
the match. The original unqualified request also failed to match that
qualified session.

This checks the identifier within one SP's sessions. The application
handles session indexes. In the opposite direction, the Rust SP uses
`matches_sp_session` to check the issuer, identifier, and indexes together.

## Signed SOAP logout with PySAML2

Run from the repository root with uv and `xmlsec1` on `PATH`.
The test uses Python 3.14 and [PySAML2 7.5.5](soap.py).

```sh
cargo test --locked --test python_slo signed_soap_logout_with_pysaml2 -- --ignored
```

[djangosaml2 calls `global_logout`](https://github.com/IdentityPython/djangosaml2/blob/5e8d80a26659799df7811494905c21806a96cacf/djangosaml2/views.py#L769).
PySAML2 [prefers SOAP](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/config.py#L146-L149)
when the IdP advertises it. Its [logout path](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/client.py#L262-L355)
uses `logout_requests_signed`, which [defaults to false](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/client_base.py#L163).
The test explicitly signs both Python messages with RSA-SHA512 and SHA-512
as in [PySAML2's request example](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/tests/test_50_server.py#L2301-L2312).

The peers exchange metadata and SOAP envelopes over pipes. They use the
synthetic keys in `tests/fixtures/key` and the reissued SP certificate.
The Rust IdP selects RSA-SHA512 and uses `SoapChannel::unattested()`.
The Python SP trusts only keys from metadata.

With xmlsec1 1.3.13, PySAML2 rejected the Rust reply by default.
[PySAML2 serializes the SOAP body again](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/soap.py#L119-L150)
[before signature verification](https://github.com/IdentityPython/pysaml2/blob/v7.5.5/src/saml2/entity.py#L1438-L1451).
ElementTree replaced `samlp`, `saml`, and `ds` with numbered prefixes.
That changed the signed XML and xmlsec1 reported `REFERENCE`.
To reproduce the failure, omit the three `register_namespace` calls
in the Python script and rerun the command.

Registering the Rust prefixes in the Python process preserved the signature.
Both peers verified the other's request and accepted a signed success reply.
The SP compared `InResponseTo` with its request ID. The IdP passed the
pending request to `finish_slo`. The Rust-only SOAP round trips cover
both initiators but cannot detect changes in Python's serialization.
