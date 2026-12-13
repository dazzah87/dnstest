#!/usr/bin/env bats
# Tests for dnsperftest.sh against stub dig/kdig/curl/ping (see tests/stubs).
# Run with: bats tests
# BASH_UNDER_TEST selects the shell that runs the script (default /bin/bash, 3.2 on macOS).

setup() {
  ROOT="$(cd "$BATS_TEST_DIRNAME/.." && pwd)"
  SCRIPT="$ROOT/dnsperftest.sh"
  SH="${BASH_UNDER_TEST:-/bin/bash}"
  export PATH="$ROOT/tests/stubs:$PATH"
  export NO_COLOR=1
  export DNSPERF_RESOLV_CONF="$ROOT/tests/fixtures/resolv.conf"
  export STUB_STATE="$BATS_TEST_TMPDIR"
  export STUB_LOG="$BATS_TEST_TMPDIR/queries.log"
}

perf() { run "$SH" "$SCRIPT" "$@"; }

# Name of the provider in table row N (1 = first data row).
row() { printf '%s\n' "$output" | awk -v n="$1" '/^Provider/ {h=NR} h && NR==h+n {print $1; exit}'; }

@test "help and version exit 0" {
  perf --help
  [ "$status" -eq 0 ]
  [[ $output == *"--no-system"* ]]
  perf --version
  [ "$status" -eq 0 ]
  [[ $output == *"2.4.0"* ]]
}

@test "invalid arguments exit 2" {
  perf --repeat 0;   [ "$status" -eq 2 ]
  perf bogus;        [ "$status" -eq 2 ]
  perf --sort x;     [ "$status" -eq 2 ]
  perf check juuri;  [ "$status" -eq 2 ]
}

@test "fastest resolver first, failing resolvers last and rated Unreliable" {
  perf --no-ip
  [ "$status" -eq 0 ]
  [ "$(row 1)" = Cloudflare ]
  [ "$(row 2)" = System ]
  [[ $(printf '%s\n' "$output" | grep '^Google ') == *Unreliable* ]]
  [[ $(printf '%s\n' "$output" | grep '^Quad9 ') == *timeout* ]]
  last=$(printf '%s\n' "$output" | awk '/^Provider/ {h=1; next} h && NF==0 {exit} h {l=$1} END {print l}')
  [ "$last" = Quad9 ]
}

@test "slowest sort: slowest reliable first, unreliable last" {
  perf --no-ip --sort slowest
  [ "$(row 1)" = OpenDNS ]
  rows=$(printf '%s\n' "$output" | awk '/^Provider/ {h=1; next} h && NF==0 {exit} h {print $1}')
  [ "$(printf '%s\n' "$rows" | tail -n2 | tr '\n' ' ')" = "Google Quad9 " ]
}

@test "a resolver that never answered is rated Unreliable" {
  perf --no-ip csv
  [[ $(printf '%s\n' "$output" | grep '^Quad9,') == *,timeout,Unreliable,* ]]
}

@test "--repeat: more than 10% failed queries makes a resolver Unreliable" {
  # AdGuard times out on the first of 3 queries per domain: 33% failed, but every domain answered
  STUB_FLAKY=1 perf --quick csv --repeat 3
  line=$(printf '%s\n' "$output" | grep '^AdGuard-DNS,')
  [[ $line == *,Unreliable,* ]]
  [[ $line != *timeout* ]]
}

@test "summary names the fastest reliable resolver and the system resolver" {
  perf --no-ip
  # apple.com answers 10 ms on the first call, so the average is 11.80
  [[ $output == *"Fastest reliable resolver: Cloudflare (1.1.1.1): 11.80ms, Excellent, validates DNSSEC, no ECS"* ]]
  [[ $output == *"Your current resolver:     System (192.0.2.53): 25.00ms, Very good"* ]]
}

@test "ECS: Strict only for a real answer" {
  perf --no-ip csv
  [[ $(printf '%s\n' "$output" | grep '^ControlD,') == *,n/a ]]   # NOERROR without answer
  [[ $(printf '%s\n' "$output" | grep '^Cloudflare,') == *,Strict ]]
  [[ $(printf '%s\n' "$output" | grep '^Google,') == *,Sent ]]
  [[ $(printf '%s\n' "$output" | grep '^OpenDNS,') == *,n/a ]]
}

@test "DNSSEC test names use <random>-<option>" {
  perf --no-ip
  grep -Eq ' [0-9a-f]{8}-badsig\.test-alg13\.dnscheck\.tools TXT$' "$STUB_LOG"
  grep -Eq ' [0-9a-f]{8}\.test-alg15\.dnscheck\.tools TXT$' "$STUB_LOG"
  ! grep -q ' badsig-' "$STUB_LOG"
  [[ $output != *"Cloudflare (1.1.1.1):"$'\n'"  -"* ]]
  [[ $output == *"OpenDNS (208.67.222.222):"* ]]
}

@test "--repeat with an even count uses the mean of the middle values" {
  # apple.com on 1.1.1.1 answers 10, then 50 ms: median 30
  perf --quick csv --repeat 2
  [ "$(printf '%s\n' "$output" | grep '^Cloudflare,' | cut -d, -f4)" = 30.00 ]
}

@test "--repeat uses the median" {
  # apple.com on 1.1.1.1 answers 10, 50, 12 ms: median 12, mean would be 24
  perf --quick csv --repeat 3
  line=$(printf '%s\n' "$output" | grep '^Cloudflare,')
  [ "$(echo "$line" | cut -d, -f4)" = 12.00 ]
}

@test "JSON has metadata, failed count and DNSSEC state" {
  perf --no-ip json
  [ "$status" -eq 0 ]
  printf '%s\n' "$output" > "$BATS_TEST_TMPDIR/out.json"
  run python3 - "$BATS_TEST_TMPDIR/out.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
assert d["version"] == "2.4.0" and d["statistic"] == "median" and d["repeat"] == 1
r = {x["provider"]: x for x in d["results"]}
assert r["Cloudflare"]["failed"] == 0 and r["Cloudflare"]["dnssec"] == "pass"
assert r["Google"]["failed"] == 9 and r["Google"]["rating"] == "Unreliable"
assert r["OpenDNS"]["dnssec"] == "fail"
assert r["Quad9"]["dnssec"] == "inconclusive"
assert r["System"]["ip"] == "192.0.2.53"
assert r["Quad9"]["failed_queries"] == 10
PY
  [ "$status" -eq 0 ]
}

@test "JSON with --quick: DNSSEC n/a" {
  perf --quick json
  printf '%s\n' "$output" > "$BATS_TEST_TMPDIR/out.json"
  run python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); assert all(x["dnssec"]=="n/a" for x in d["results"])' "$BATS_TEST_TMPDIR/out.json"
  [ "$status" -eq 0 ]
}

@test "system resolver: --no-system, already listed, link-local ignored" {
  perf --quick csv --no-system
  [[ $output != *System* ]]
  DNSPERF_RESOLV_CONF="$ROOT/tests/fixtures/resolv-listed.conf" perf --quick csv
  [[ $output != *System* ]]
  perf --quick csv
  [[ $output == *"System,192.0.2.53,"* ]]
  [[ $output != *fe80* ]]
}

@test "--quick hides the Privacy column and IP lookup" {
  perf --quick
  [[ $output != *Privacy* ]]
  [[ $output != *"public IP"* ]]
}

@test "public IP lookup shows IPv4 and handles a failed IPv6 lookup" {
  perf --no-audit
  [[ $output == *"IPv4: 203.0.113.5 (Example ISP)"* ]]
  [[ $output == *"IPv6: Not available"* ]]
}

@test "check mode: OK, FAIL and SKIP, exit 1 on failure" {
  run "$SH" "$SCRIPT" check -4
  [ "$status" -eq 1 ]
  [[ $output == *"DoT   FAIL"* ]]
  [[ $output == *"DoQ   SKIP"* ]]
  [[ $output == *"Result: 8 passed, 1 failed, 0 warning(s), 3 skipped"* ]]
}

@test "check mode: single server passes" {
  run "$SH" "$SCRIPT" check -4 ctif
  [ "$status" -eq 0 ]
  [[ $output == *"ctif.hagezi.org"* ]]
  [[ $output != *"root.hagezi.org"* ]]
}

@test "check mode: exit 1 when every protocol was skipped" {
  STUB_KDIG_UNSUPPORTED=1 run "$SH" "$SCRIPT" check -4 root
  [ "$status" -eq 1 ]
  [[ $output == *"No test could be run"* ]]
}

@test "malformed resolv.conf entries are ignored" {
  touch "$BATS_TEST_TMPDIR/a:b:c"
  cd "$BATS_TEST_TMPDIR"
  DNSPERF_RESOLV_CONF="$ROOT/tests/fixtures/resolv-malformed.conf" perf --quick all csv
  [[ $output != *System* ]]
  [[ $output != *pwned* ]]
}

@test "system resolver already listed: no extra row, summary points to it" {
  # resolv.conf: 8.8.8.8 (listed as Google) first, 192.168.1.1 second
  DNSPERF_RESOLV_CONF="$ROOT/tests/fixtures/resolv-google.conf" perf --quick
  [[ $output != *"System "* ]]
  [[ $output != *192.168.1.1* ]]
  [[ $output == *"Your current resolver:     Google (8.8.8.8)"* ]]
}

@test "system resolver behind systemd-resolved: resolvectl with port and SNI" {
  DNSPERF_RESOLV_CONF="$ROOT/tests/fixtures/resolv-stub.conf" perf --quick all csv
  [[ $output == *"System,192.0.2.54,"* ]]
  [[ $output == *"System-v6,2001:db8::53,"* ]]
}

@test "system resolver on macOS: scutil --dns" {
  unset DNSPERF_RESOLV_CONF
  PATH="$ROOT/tests/stubs-darwin:$PATH" perf --quick csv
  [[ $output == *"System,192.0.2.60,"* ]]
  [ "$(printf '%s\n' "$output" | grep -c '^System')" -eq 1 ]
}
