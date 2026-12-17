#!/usr/bin/env bash
set -euo pipefail
docker build -t saml-rs-sp:2.5.6 interop/simplesamlphp
work=$(mktemp -d)
trap 'rm -f "$work/request"; rmdir "$work"' EXIT
mkfifo "$work/request"
keys="$PWD/tests/fixtures/key"
cargo run --locked --example simplesamlphp < "$work/request" |
  docker run --rm -i --network none \
    -v "$keys/idp/cert.cer:/app/cert/idp.cer:ro" \
    -v "$keys/sp/cert.unencrypted.pkcs8.cer:/app/cert/sp.cer:ro" \
    -v "$keys/sp/privkey.unencrypted.pkcs8.pem:/app/cert/sp.pem:ro" \
    saml-rs-sp:2.5.6 > "$work/request"
