#!/usr/bin/env bash
set -euo pipefail

api=http://127.0.0.1:17853/api/v1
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
    browser open "$api/auth/trial/$1"
    browser click 'input[type=submit]' --observe
    browser wait --url "$api/auth/idp"
    browser click 'input[type=submit]' --observe
}

browser open "$api/auth/state"
check_access '' 401 0
login deny
browser wait --url "$api/auth/acs"
test "$(browser eval 'performance.getEntriesByType("navigation")[0].responseStatus')" = 403
check_access '' 401 0
login allow
browser wait --url "$api/auth/state"
check_access alice 200 1
test "$(browser eval 'fetch("/api/v1/auth/logout",{method:"POST"}).then(r=>r.status)')" = 200
check_access '' 401 0
