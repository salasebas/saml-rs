# Check repeated attribute names with Laravel

Use distinct attribute names if a Laravel application must tell two sets of
roles apart. The saml-rs IdP sends two `role` attributes in one signed login
response. The `basic` attribute holds `auditor`. The `unspecified` attribute
holds `viewer`.

[OneLogin PHP 4.6.0](https://github.com/SAML-Toolkits/php-saml/blob/4.6.0/src/Saml2/Response.php#L891-L948)
groups values by `Name` alone. With `allowRepeatAttributeName` off, the
[Laravel ACS](https://github.com/scaler-tech/laravel-saml2/blob/2.7.2/src/Auth.php#L132-L147)
throws a duplicate-name error before the application gets a user.
With it on, [Saml2User::getAttributes()](https://github.com/scaler-tech/laravel-saml2/blob/2.7.2/src/Saml2User.php#L58-L61)
returns both values under one key. The application cannot recover the
`NameFormat` of each value from that map.

## Run the check

Use Rust and Docker from the repository root. The commands install
[Scaler Tech's Laravel integration](https://packagist.org/packages/scaler-tech/laravel-saml2),
the successor to [24Slides](https://packagist.org/packages/24slides/laravel-saml2).
They use the package's ACS and user object directly, without a web server
or database. Use the repository's public test key only for local tests.

```sh
work=$(mktemp -d)
cp examples/laravel/check.php "$work/"
cp tests/fixtures/key/sp/cert.unencrypted.pkcs8.cer "$work/idp.cer"
docker run --rm -v "$work:/app" composer:2.11.4 require --no-plugins --no-scripts --no-interaction \
  scaler-tech/laravel-saml2:2.7.2 onelogin/php-saml:4.6.0
cargo run --locked --example laravel | docker run --rm -i -v "$work:/app:ro" composer:2.11.4 php check.php
```

The check verifies both formats in the XML. It then submits the same response
to two independent consumers. Expect this output on PHP 8.5.13.

```text
off: Found an Attribute element with duplicated Name
on: {"role":["auditor","viewer"]}
```
