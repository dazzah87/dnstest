# dnstest

[![CI](https://github.com/dazzah87/dnstest/actions/workflows/ci.yml/badge.svg)](https://github.com/dazzah87/dnstest/actions/workflows/ci.yml)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)

`dnsperftest.sh` is a Bash script that benchmarks popular public DNS resolvers from your location.
It measures the latency for a set of well-known domains, rates each resolver, checks whether it
sends your client subnet (ECS) to authoritative servers and audits its DNSSEC validation.
A second mode, `check`, tests the [HaGeZi DNS](https://github.com/hagezi/dns-servers) servers
over Do53, DoT, DoH and DoQ.

Based on dnsperftest by HaGeZi (see [hagezi/dns-servers – Test scripts](https://github.com/hagezi/dns-servers#test-scripts)).

Runs on macOS and Linux.

## Quick start

```sh
curl -fsSL https://raw.githubusercontent.com/dazzah87/dnstest/main/dnsperftest.sh | bash
```

Pass options after `bash -s --`:

```sh
curl -fsSL https://raw.githubusercontent.com/dazzah87/dnstest/main/dnsperftest.sh | bash -s -- all --repeat 3
```

Piping a script into `bash` runs whatever is on `main` at that moment. The safer way is to
download a released version, read it, then run it:

```sh
curl -fsSLO https://raw.githubusercontent.com/dazzah87/dnstest/v2.4.0/dnsperftest.sh
less dnsperftest.sh
chmod +x dnsperftest.sh
./dnsperftest.sh
```

Replace `v2.4.0` with the release you want (see [Releases](https://github.com/dazzah87/dnstest/releases)).

## Privacy

By default the benchmark contacts these third parties:

| What | Who learns it | Turn off |
|------|---------------|----------|
| Your public IPv4/IPv6 address | addr.tools and ipinfo.io | `--no-ip` |
| A TXT query for `o-o.myaddr.l.google.com` via every tested resolver (ECS check) | the resolvers and Google | `--no-audit` |
| Queries for random names under `dnscheck.tools` via every tested resolver (DNSSEC audit) | the resolvers and dnscheck.tools | `--no-audit` |

Every tested resolver, including your current one, also sees the test domain queries.
`--quick` skips everything except those latency queries.

## Requirements

| Tool | Needed for | Install |
|------|------------|---------|
| `bash` 3.2 or newer | everything | preinstalled |
| `dig` (or `drill`) | benchmark | macOS: preinstalled · Debian/Ubuntu: `sudo apt install dnsutils` · Fedora: `sudo dnf install bind-utils` |
| `kdig` | `check` mode | macOS: `brew install knot` · Debian/Ubuntu: `sudo apt install knot-dnsutils` |
| `curl` | public IP lookup (optional) | preinstalled on most systems |
| `timeout` | enforcing `--timeout` with `drill` (optional) | GNU coreutils |

## Benchmark

```
./dnsperftest.sh [ipv4|ipv6|all] [table|csv|tsv|json] [options]
```

| Option | Meaning |
|--------|---------|
| `ipv4` / `ipv6` / `all` | which resolver addresses to test (default: `ipv4`) |
| `table` / `csv` / `tsv` / `json` | output format (default: `table`) |
| `--sort fastest\|slowest` | sort by average latency (default: `fastest`) |
| `--repeat N` | run every query N times (default: 1) |
| `--timeout SEC` | per-query timeout in seconds (default: 2) |
| `--quick` | latency only: skip the DNSSEC audit, ECS check and IP lookup |
| `--no-audit` | skip the DNSSEC audit and ECS check |
| `--no-ip` | skip the public IP lookup (it contacts addr.tools and ipinfo.io) |
| `--no-system` | do not add the resolver your system currently uses |

Example output (shortened, illustrative values):

```
Provider      IP              amazon   apple    ...  Average  Rating      Privacy
Cloudflare    1.1.1.1         12.00ms  11.00ms  ...  11.80ms  Excellent   Strict
HaGeZi-Root   188.34.161.210  18.00ms  19.00ms  ...  18.40ms  Excellent   Strict
System        192.168.1.1     25.00ms  24.00ms  ...  25.10ms  Very good   Strict
Google        8.8.8.8         24.00ms  error    ...  23.10ms  Unreliable  Sent

Fastest reliable resolver: Cloudflare (1.1.1.1): 11.80ms, Excellent, validates DNSSEC, no ECS
Your current resolver:     System (192.168.1.1): 25.10ms, Very good, validates DNSSEC, no ECS
```

- **System** is the resolver your computer uses right now (from `scutil --dns` on macOS,
  `/etc/resolv.conf` or `resolvectl` on Linux), so you can see whether switching is worth it.
  If it is already in the list (e.g. 1.1.1.1), no extra row is added and the summary points to
  that row; `--no-system` leaves it out.
- Each domain column shows the **median** of its successful queries, which matters with
  `--repeat`: a single slow outlier no longer distorts the value.
- **Average** is the mean of those values over the domains that resolved.
- **Rating** follows the reference values printed below the table (Excellent < 20 ms,
  Very good 20–50 ms, OK 50–100 ms, Average 100–120 ms, Slow 120–200 ms, Very slow > 200 ms).
  A resolver is rated **Unreliable** if a domain never answered (`error` or `timeout`) or if
  more than 10% of its queries failed (relevant with `--repeat`). Unreliable resolvers are
  listed after all reliable ones.
- **Privacy** is `Strict` if no EDNS Client Subnet is passed on, `Sent` if part of your subnet
  is shared, and `n/a` if the test query got no usable answer.
- The **DNSSEC audit** queries signed test zones from [dnscheck.tools](https://dnscheck.tools)
  (ECDSA P-256, ECDSA P-384, Ed25519) with valid, invalid, expired and missing signatures.
  A validating resolver must resolve the valid zone and reject the others.

### JSON output

`json` prints one object with the run's metadata and a list of results:

```json
{
  "version": "2.4.0",
  "timestamp": "2026-12-13T18:30:00Z",
  "mode": "ipv4",
  "repeat": 1,
  "timeout": 2,
  "statistic": "median",
  "results": [
    {"provider":"Cloudflare","ip":"1.1.1.1","results":{"amazon.de":12.0,"...":11.0},
     "average":11.8,"failed":0,"failed_queries":0,"rating":"Excellent","privacy":"Strict","dnssec":"pass"}
  ]
}
```

`failed` is the number of domains without any successful answer, `failed_queries` the number of
failed queries over all passes. `dnssec` is `pass`, `fail`,
`inconclusive` or `n/a` (audit skipped).

## HaGeZi DNS check

```
./dnsperftest.sh check [-4|-6] [-v] [root|wurzn|ctif ...]
```

Tests each HaGeZi server over Do53, DoT, DoH and DoQ: name resolution, DNSSEC validation,
blocking (ctif is threat-only and must not block the ad test domain) and ping latency.
`-4` / `-6` limit the test to one address family, `-v` prints every single query.
DoH and DoQ need a recent `kdig` built with HTTP/2 and QUIC support; otherwise they show `SKIP`.

## Tests

The tests run the script against stub versions of `dig`, `kdig`, `curl` and `ping`
in `tests/stubs`, so they need no network. Install [bats](https://github.com/bats-core/bats-core)
and run:

```sh
bats tests
```

CI runs ShellCheck and the tests on Linux and on macOS with the system Bash 3.2.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | ok |
| 1 | a test failed, or no resolver or protocol could be tested |
| 2 | invalid arguments |
| 3 | missing dependency |

Set `NO_COLOR=1` to disable colored output.

## Credits and license

Based on dnsperftest by HaGeZi: `dnsperftest.sh` and `hagezi-dns-check.sh` from
[hagezi/dns-servers](https://github.com/hagezi/dns-servers#test-scripts), which build on
[dnsperftest](https://github.com/cleanbrowsing/dnsperftest) by CleanBrowsing.
Licensed under the [GNU General Public License v3.0](LICENSE).
