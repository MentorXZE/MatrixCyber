#!/bin/sh
# CyberSift - CLI smoke tests. SPDX-License-Identifier: MIT
set -u

BIN=${1:-./build/cybersift}
fails=0
checks=0

ok() {
    checks=$((checks + 1))
}

fail() {
    echo "  FAIL: $1"
    fails=$((fails + 1))
}

run_ok() {
    desc=$1
    shift
    ok
    if ! "$@" >/dev/null 2>&1; then
        fail "$desc (unexpected exit status)"
    fi
}

json_ok() {
    desc=$1
    shift
    ok
    if ! "$@" >/dev/null 2>&1; then
        fail "$desc (command failed)"
        return
    fi
    if command -v python3 >/dev/null 2>&1; then
        if ! "$@" 2>/dev/null | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null; then
            fail "$desc (invalid JSON)"
        fi
    fi
}

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

echo "CLI smoke tests: $BIN"

run_ok "--version" "$BIN" --version
run_ok "--help" "$BIN" --help

ok
"$BIN" --version | grep -q "CyberSift" || fail "--version output"

ok
"$BIN" nonsense >/dev/null 2>&1
[ $? -eq 2 ] || fail "unknown command should exit 2"

json_ok "system info --json" "$BIN" system info --json
json_ok "system config --json" "$BIN" system config --json
json_ok "system processes --json" "$BIN" system processes --json
json_ok "system listening --json" "$BIN" system listening --json
json_ok "system fds --json" "$BIN" system fds --json
json_ok "network interfaces --json" "$BIN" network interfaces --json
json_ok "network dns localhost --json" "$BIN" network dns localhost --json
json_ok "password generate --json" "$BIN" password generate --length 24 --count 2 --json

ok
printf 'password123\n' | "$BIN" password audit --stdin --json >/dev/null 2>&1 ||
    fail "password audit --stdin"

ok
"$BIN" password audit --stdin < /dev/null >/dev/null 2>&1
[ $? -eq 2 ] || fail "password audit without input should exit 2"

printf 'hello cybersift\n' > "$TMP/sample.txt"
json_ok "file hash --json" "$BIN" file hash "$TMP/sample.txt" --json
json_ok "file permissions --json" "$BIN" file permissions "$TMP/sample.txt" --json

ok
"$BIN" file integrity "$TMP" --create --manifest "$TMP/m.tsv" >/dev/null 2>&1 ||
    fail "integrity create"
ok
"$BIN" file integrity "$TMP" --manifest "$TMP/m.tsv" >/dev/null 2>&1 ||
    fail "integrity verify"

cat > "$TMP/auth.log" <<'EOF'
Nov 30 10:01:02 host sshd[101]: Failed password for root from 203.0.113.9 port 55123 ssh2
Nov 30 10:01:03 host sshd[101]: Failed password for invalid user admin from 203.0.113.9 port 55124 ssh2
Nov 30 10:01:04 host sshd[101]: Failed password for root from 203.0.113.9 port 55125 ssh2
Nov 30 10:01:05 host sshd[101]: Failed password for root from 203.0.113.9 port 55126 ssh2
Nov 30 10:01:06 host sshd[101]: Failed password for root from 203.0.113.9 port 55127 ssh2
Nov 30 10:01:07 host sshd[101]: Failed password for root from 203.0.113.9 port 55128 ssh2
Nov 30 10:01:08 host sshd[101]: Accepted password for deploy from 203.0.113.9 port 55200 ssh2
EOF
ok
"$BIN" logs analyze --file "$TMP/auth.log" --json |
    grep -q '"success_after_failure":true' ||
    fail "log analysis missed success-after-failure"
json_ok "logs analyze --json" "$BIN" logs analyze --file "$TMP/auth.log" --json

json_ok "web url --json" "$BIN" web url 'https://example.com/login?next=/home' --json
json_ok "vulnerability inventory --json" "$BIN" vulnerability inventory --json

ok
"$BIN" system info --report "$TMP/report.txt" >/dev/null 2>&1
[ -s "$TMP/report.txt" ] || fail "report file was not written"

ok
"$BIN" help file >/dev/null 2>&1 || fail "module help"

echo "  $checks check(s), $fails failure(s)"
[ "$fails" -eq 0 ] || exit 1
exit 0
