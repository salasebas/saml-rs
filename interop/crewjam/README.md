# Exchange SimpleSign login forms with crewjam

Run this command from the checkout root with Go 1.25 or later. The first
run downloads the modules pinned in [go.mod](go.mod).

```sh
cargo test --locked --test crewjam -- --ignored --nocapture
```

The [Rust test](../../tests/crewjam.rs) starts [the Go peer](main.go) locally.
Both use the same Rust metadata for each role and the synthetic keys in
[tests/fixtures/key](../../tests/fixtures/key). The SP uses the reissued
certificate for the unencrypted PKCS#8 key. The Go SP sets
`IgnoreCertificateExpiry` because the IdP fixture certificate expired in 2018.

## Why run both peers

On 2026-12-16, [eduGAIN metadata](https://mds.edugain.org/edugain-v2.xml)
listed SimpleSign ACS index 2 for both `sp.ngren.edu.ng` and
`filesender.ngren.edu.ng`. This shows advertised support. It gives no
traffic counts.

[Shibboleth SP 3](https://shibboleth.atlassian.net/wiki/spaces/SP3/pages/2067400007)
and [IdP 5](https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199511587/ProtocolsAndInterfaces)
list SimpleSign login endpoints. The [crewjam v0.6.3 middleware](https://github.com/crewjam/saml/blob/v0.6.3/samlsp/new.go#L127-L139)
offers SimpleSign through `Binding` and `UseSimpleSignResponse`. By default
it prefers Redirect for requests and asks for POST responses.

The [Rust round trip](../../tests/provider_clock.rs) checks correlation.
It cannot detect two Rust peers that agree on the wrong bytes to sign.
Run the live check after changes to form encoding or signatures. Each SP
creates a fresh request ID, so a saved response cannot complete this login.

## Observed result

Both logins passed with crewjam v0.6.3. Both IdPs required signed requests.
Each SP requested a SimpleSign response and a signed assertion. Each
receiver recovered the exact UTF-8 bytes of `é +%2F&x=y`, including the
literal percent escape. Both SPs accepted the response for the original
request ID and returned `alice`.

- The Go IdP called `Validate` and [SimpleSignBinding](https://github.com/crewjam/saml/blob/v0.6.3/simplesign_idp.go#L96-L145).
  Rust's `finish_login` reported a detached RSA-SHA256 signature and XML
  signatures on the response and the consumed assertion.
- Rust's `receive_login` authenticated the Go request. The Rust IdP issued
  the requested transient NameID. Go's [ParseResponse](https://github.com/crewjam/saml/blob/v0.6.3/service_provider.go#L1573-L1587)
  verified the detached signature and [checked the signed assertion](https://github.com/crewjam/saml/blob/v0.6.3/service_provider.go#L1962-L1976).
