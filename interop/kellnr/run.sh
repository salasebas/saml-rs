#!/usr/bin/env bash
set -euo pipefail
umask 077
trial=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
echo "Temporary checkout: $work"
mkdir "$work/saml"
git -C "$trial/../.." archive 210b643c978ed0a74c45c0f30f063116bad9125e | tar -x -C "$work/saml"
cd "$work"
gh repo clone kellnr/kellnr app -- --revision=a0540a99e352492136d7e4ff3d3e541c91c149d3 --depth=1
cd app
git apply "$trial/routes.patch"
cargo add -p kellnr-web-ui --path ../saml
cp "$trial/trial.rs" crates/web-ui/src/
mkdir -p crates/embedded-resources/static
for role in sp idp; do
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=$role" \
        -keyout "crates/web-ui/src/$role.key" -out "crates/web-ui/src/$role.crt"
done
run_flow() (
    local flow=$1
    echo "Testing $flow"
    if [[ $flow == adapter ]]; then
        cargo add -p kellnr-web-ui --path ../saml/crates/saml-rs-axum
    fi
    cp "$trial/$flow.rs" crates/web-ui/src/sp.rs
    cargo build -p kellnr --no-default-features
    mkdir "$flow"
    cd "$flow"
    env -i PATH="$PATH" HOME="$HOME" KELLNR_REGISTRY__DATA_DIR="$PWD/data" \
        KELLNR_LOCAL__IP=127.0.0.1 KELLNR_LOCAL__PORT=17853 \
        KELLNR_ORIGIN__HOSTNAME=127.0.0.1 KELLNR_ORIGIN__PORT=17853 \
        KELLNR_SETUP__ADMIN_PWD=localtrial ../target/debug/kellnr start >server.log 2>&1 &
    server=$!
    trap 'kill "$server" 2>/dev/null || true' EXIT
    api=http://127.0.0.1:17853/api/v1
    for _ in {1..60}; do
        kill -0 "$server"
        if curl -fs "$api/auth/state" >/dev/null && test -f data/db.sqlite; then break; fi
        sleep 1
    done
    kill -0 "$server"
    rg -q 'Kellnr has been started on http://127.0.0.1:17853/' server.log
    curl -fsS -c admin.cookies --json '{"user":"admin","pwd":"localtrial"}' "$api/auth/login"
    curl -fsS -b admin.cookies --json '{"name":"alice","pwd1":"localalice","pwd2":"localalice"}' "$api/users"
    curl -fsS -b admin.cookies -X POST "$api/auth/logout"
    bash "$trial/check.sh" "$flow"
)

run_flow direct
run_flow adapter
