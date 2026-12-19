# The Italian SPID login issuer

For an Italian SPID login, use the [conformance exception](../../docs/standards-conformance.md#implement-the-level)
only on the request you send to the SPID peer.

```rust
use saml_rs::StartSso;

let options = StartSso::post().spid_issuer();
```

Pass these options to `ServiceProvider::start_sso`. The
[Axum fixture](../../examples/axum-sp/src/spid.rs) uses the equivalent
`Login::spid_issuer()`. Both write the explicit entity format and use the
SP metadata entity ID for the issuer text and `NameQualifier` before signing.
AgID permits a URI attributable to the SP. Using the entity ID also gives
the response generator the correct audience.

The option leaves the binding and signing policy unchanged. Other peers
may reject this issuer. Logout and inbound validation retain their defaults.

## Which requirement conflicts

AgID requires the sender's metadata `entityID` as the issuer text, an explicit
`urn:oasis:names:tc:SAML:2.0:nameid-format:entity` format, and a
`NameQualifier` URI attributable to the sender. The rule covers the SP's
[AuthnRequest](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-sign-on.rst#L53-L56)
and either party's
[LogoutRequest](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-logout.rst#L156-L159)
and [LogoutResponse](https://github.com/italia/spid-regole-tecniche/blob/002bf87a6f7f89b84349fcadfe59d29aff30b98e/single-logout.rst#L191-L194).
The subject's `NameID` has separate rules.

[SAML Core](https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf)
§2.2.5 defaults an issuer to the entity format. Whether explicit or implicit,
§8.3.6 forbids `NameQualifier`, `SPNameQualifier`, and `SPProvidedID` for that
format. [SAML Profiles](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf)
§§4.1.4.1, 4.4.4.1, and 4.4.4.2 permit either spelling of the format.

The [login](../../src/sp/authn_request.rs) and [logout](../../src/logout/rendering.rs)
writers emit the entity ID without attributes by default. The [outbound logout check](../../src/xml/profile.rs)
also rejects a qualified issuer. Shibboleth SP 3.6.1 follows the same default
in `shibsp/handler/impl/SAML2SessionInitiator.cpp` lines 686 to 713,
`SAML2LogoutInitiator.cpp` lines 519 to 520, and `SAML2Logout.cpp` lines 670 to 672.
A configured login template can supply its own issuer. That capability
does not change the Core requirement.

## What the tools measure

Run `interop/spid/check` from the repository root. The
[request check](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/authn_request.py#L771-L837)
in spid-sp-test 1.2.18 supplies no IDs for these rows.

| Request rows | [Generic](baseline.txt) | [Public SP](README.md#public-sp-fixture) | Check |
| --- | --- | --- | --- |
| 13 to 15 | Pass | Pass | One issuer, nonempty text, and equality with the metadata entity ID |
| 16 to 18 | Fail | Pass | Present, nonempty `Format` equal to the entity format |
| 19 to 20 | Fail | Pass | Present, nonempty `NameQualifier` |

The checker does not compare the qualifier with the entity ID. The
[response generator](https://github.com/italia/spid-sp-test/blob/cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8/src/spid_sp_test/response.py#L200-L240)
uses the qualifier as the audience. The public runs verify that value. L1 also
[measures the ACS](README.md#generic-acs-with-a-public-login). In the generic baseline, the lookup blocks all
111 cases before signing or posting to the ACS. The blocked IDs are 1 to 5,
`xsw1` to `xsw8`, `xslt`, 8 to 24, 26 to 49, 51 to 66, 68 to 83, 85 to 90,
92 to 100, and 103 to 111. The [two controls](README.md#what-reaches-the-acs)
supply the audience separately. [Logout results](logout.txt) are separate.

[SPID SAML Check](https://github.com/italia/spid-saml-check/blob/c2717505a740f599459527cd562cb7e81e31d9a3/Dockerfile#L40-L41)
installs spid-sp-test 1.2.17 for its
[request checks](https://github.com/italia/spid-saml-check/blob/c2717505a740f599459527cd562cb7e81e31d9a3/src/server/lib/utils.js#L150-L178).
[Both versions](https://github.com/italia/spid-sp-test/compare/04b41a0259ffefd2b464fc9ef9ca7ec9f7c5333d...cf172c5d17cc7ef7d2364d5f1417d7e9dda1ebc8)
have the same request and response modules. SAML Check's own
[response API](https://github.com/italia/spid-saml-check/blob/c2717505a740f599459527cd562cb7e81e31d9a3/src/server/api/response.js#L58-L95)
defaults the audience to the SP metadata entity ID when the session has
both the request and metadata. The baseline measures only the Python generator.
