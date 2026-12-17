# Check saved account keys with Shibboleth SP

Before replacing an IdP, compare the account key your application receives
with the key it saved. A successful login can leave the key empty.

The [Django migration](../../examples/axum-idp/migration/README.md) checks a
database row for one SP. Here two independent Shibboleth SPs use Apache's
`REMOTE_USER` as the lookup key. The [Rust IdP](../../examples/shibboleth/main.rs)
reuses two synthetic persistent values for the same person, one per SP.
It sends a third saved value to A as `eduPersonTargetedID` in a separate
login with an unspecified subject format. Use this deprecated attribute
only to test existing links.

[Shibboleth SP 3.5.0](https://packages.debian.org/trixie/libapache2-mod-shib)
[maps both sources](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/configs/attribute-map.xml#L44-L52)
to `persistent-id`. The same [mappings remain in 3.6.1](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.6.1/configs/attribute-map.xml#L44-L52).
The decoder can supply missing qualifiers. The check reads both qualifiers
and the value from the signed XML first, then compares the key from a fresh
session with the saved key. No higher-priority user attributes are present.

## Run from the repository root

Use Docker and Rust with default features. Build the image before signing
so the responses stay fresh. The containers use HTTP on isolated loopback
and trust only the example metadata with the repository's public test key.

```sh
(set -e
docker build -q -t shib-account interop/shibboleth-accounts
work=$(mktemp -d)
cargo run --locked --example shibboleth -- "$work/data"
for site in a b; do
  docker run --rm --network none -v "$work/data:/data:ro" shib-account "$site"
done)
```

Expect these results with Debian's `3.5.0+dfsg-2+deb13u2` package.

```text
a subject 200 https://idp.example.com/metadata!https://a.example.org/shibboleth!Xq7Ac92p
a attribute 200 https://idp.example.com/metadata!https://a.example.org/shibboleth!Vn9Kp62m
a previous-creator 200
b subject 200 https://idp.example.com/metadata!https://b.example.org/shibboleth!Yt4Bj83s
```

The control keeps A's subject value and SP qualifier but names a different
creator in `NameQualifier`. The default [attribute policy](https://codeberg.org/Shibboleth/cpp-sp/src/tag/3.5.0/configs/attribute-policy.xml#L62-L65)
filters out the identifier because the creator differs from the issuer.
Apache still serves the protected page. If this happens, stop the migration
and [agree on an account mapping](../../site/src/content/docs/guides/identity-provider-sso.md#keep-persistent-identifiers-when-you-replace-shibboleth-idp)
with the SP before switching traffic.
