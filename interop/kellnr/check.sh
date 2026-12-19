#!/usr/bin/env bash
set -euo pipefail

flow=$1
origin=http://127.0.0.1:17853
api=$origin/api/v1
session="kellnr-$$"
browser() { agent-browser --session "$session" "$@"; }
trap 'browser close' EXIT

check_access() {
    local user=$1 status=$2 count=$3
    browser eval 'Promise.all([fetch("/api/v1/auth/state").then(r=>r.json()),fetch("/api/v1/users/me/tokens").then(r=>r.status)])' |
        jq -e --arg user "$user" --argjson status "$status" '
            .[0].user == $user and .[0].is_logged_in == ($user != "") and
            .[0].is_admin == false and .[1] == $status'
    test "$(sqlite3 -readonly data/db.sqlite 'SELECT count(*) FROM session')" = "$count"
    test "$(sqlite3 -readonly data/db.sqlite 'SELECT user.name FROM session JOIN user ON user.id=session.user_fk')" = "$user"
    echo "user=${user:-anonymous} tokens=$status sessions=$count"
}

login() {
    browser cookies set scenario "$1" --path /
    browser open "$origin/saml/login"
    if [[ $flow == direct ]]; then
        browser click "input[type=submit]" --observe
    fi
    browser wait --url "$api/auth/idp"
    if [[ $1 == allow ]]; then
        callback=$(browser eval 'new URLSearchParams(new FormData(document.forms[0])).toString()' | jq -er '. | select(contains("SAMLResponse="))')
        flow_cookies=$(browser cookies get --json | jq -er '
            .data.cookies | map(select(.name != "scenario")) |
            select(length > 0) | map("\(.name)=\(.value)") | join("; ")')
    fi
    browser click 'input[type=submit]' --observe
}

check_refusal() {
    login "$1"
    browser wait --url "$origin/saml/acs"
    test "$(browser eval 'performance.getEntriesByType("navigation")[0].responseStatus')" = "$2"
    echo "$1 callback=$2"
    check_access '' 401 0
}

check_cookie() {
    test "$(curl -sS -o /dev/null -w '%{http_code}' -b "$cookie" "$api/users/me/tokens")" = "$1"
    echo "saved cookie tokens=$1"
}

browser open "$api/auth/state"
check_access '' 401 0
check_refusal deny 403
check_refusal unlinked 401
login allow
browser wait --url "$api/auth/state"
check_access alice 200 1
cookie=$(browser cookies get --json | jq -er '
    .data.cookies[] | select(.name == "kellnr_session_id" and (.value | length > 0)) | "\(.name)=\(.value)"')
check_cookie 200
test "$(browser eval 'fetch("/api/v1/auth/logout",{method:"POST"}).then(r=>r.status)')" = 200
check_access '' 401 0
check_cookie 401
replay=$(curl -sS -o /dev/null -w '%{http_code}' -b "$flow_cookies" --data "$callback" "$origin/saml/acs")
echo "replayed callback=$replay"
test "$replay" = 400
check_access '' 401 0
