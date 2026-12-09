# Security policy

`saml-rs` implements SAML 2.0 Service Provider and Identity Provider flows.
XML cryptography (signature verification, encryption, C14N) is delegated to
`bergshamra` behind the default `crypto-bergshamra` feature.

## How to report a vulnerability

Report a suspected vulnerability in private.

1. Use GitHub Security Advisories for this repository when that channel is
   enabled.
2. Until then, open a minimal public issue that does not include exploit
   details, and ask for a private disclosure channel.

## Supported versions

Until 1.0, only the latest minor release receives security fixes. A fix that
needs a breaking change ships in a new minor release, with a migration guide.

## Scope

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
