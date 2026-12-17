# Replay a signed node-saml logout request

Run the offline check from the repository root.

```sh
cargo test --offline --locked --test single_logout_conformance node_saml_redirect
```

[Passport-SAML 5.1.1](https://github.com/node-saml/passport-saml/blob/v5.1.1/src/strategy.ts#L231-L241)
passes `req.user` to node-saml on logout. With a session index and both
qualifiers in that profile, [node-saml 5.2.0](https://github.com/node-saml/node-saml/blob/v5.2.0/src/saml.ts#L825-L839)
writes `samlp:LogoutRequest` and declares `saml2p` on `SessionIndex`.
Both prefixes refer to the SAML protocol namespace.

The Rust IdP authenticated the Redirect signature and returned the persistent
NameID `pairwise-alice` with the IdP and SP entity IDs as `NameQualifier`
and `SPNameQualifier`, respectively. It returned one session index,
`_node_session`.

## Refresh the query

Use Node.js 26 and pnpm 11.6.0 in a disposable checkout. [The generator](capture.cjs)
uses a synthetic profile and signs with RSA-SHA256 and the test key
`tests/fixtures/key/sp/privkey.unencrypted.pkcs8.pem`. The Rust SP metadata
supplies the matching certificate. The request has no `NotOnOrAfter`,
and the default IdP policy sets no maximum age.

```sh
peer=$(mktemp -d)
echo '{"private":true,"dependencies":{"@node-saml/passport-saml":"5.1.1"}}' > "$peer/package.json"
printf 'overrides:\n  "@node-saml/node-saml": "5.2.0"\n' > "$peer/pnpm-workspace.yaml"
npx --yes pnpm@11.6.0 --dir "$peer" install --ignore-scripts
NODE_PATH="$peer/node_modules" node interop/node-saml/capture.cjs > tests/fixtures/interop/node-saml-5.2.0/logout.query
cargo test --offline --locked --test single_logout_conformance node_saml_redirect
```
