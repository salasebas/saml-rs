# Security policy

`saml-rs` implements SAML 2.0 Service Provider and Identity Provider flows.
XML cryptography (signature verification, encryption, C14N) is delegated to
`bergshamra` behind the default `crypto-bergshamra` feature.

## How to report a vulnerability

Report a suspected vulnerability in private, through the
[private vulnerability reporting form](https://github.com/salasebas/saml-rs/security/advisories/new).

## Supported versions

Until 1.0, only the latest minor release receives security fixes. A fix that
needs a breaking change ships in a new minor release, with a migration guide.

## Scope

See the [SAML security controls](docs/security-controls.md) for receipt paths,
regression tests, and operator responsibilities.

Security-sensitive behaviour includes:

- SAML signature verification and signed-reference selection
- metadata key selection and signed metadata
- issuer, audience, destination, recipient, bearer confirmation, time window,
  `InResponseTo`, and replay checks
- XML-Enc decryption and RSA-v1.5 key transport
- DOCTYPE and XXE rejection
- panics that received messages or metadata can cause
- limits on the CPU and memory that received messages or metadata can use,
  such as the XML parsing limits and the HTTP-Redirect DEFLATE output limit
- escaping of values in generated XML and in generated HTML forms

How a fix for one of these is tested is in
[Contributing](CONTRIBUTING.md#how-to-change-saml-behaviour).
