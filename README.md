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
curl -s https://raw.githubusercontent.com/dazzah87/dnstest/main/dnsperftest.sh | bash
```

Pass options after `bash -s --`:

```sh
curl -s https://raw.githubusercontent.com/dazzah87/dnstest/main/dnsperftest.sh | bash -s -- all --repeat 3
```

Or download it and run it locally:

```sh
curl -sO https://raw.githubusercontent.com/dazzah87/dnstest/main/dnsperftest.sh
chmod +x dnsperftest.sh
./dnsperftest.sh
```

To run a fixed version instead of the latest commit, replace `main` in the URL with a release tag,
for example `v2.2.0`.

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

Example output (shortened, illustrative values):

```
Provider      IP              amazon   apple    ...  Average  Rating      Privacy
Cloudflare    1.1.1.1         12.00ms  11.00ms  ...  11.80ms  Excellent   Strict
HaGeZi-Root   188.34.161.210  18.00ms  19.00ms  ...  18.40ms  Excellent   Strict
Google        8.8.8.8         24.00ms  error    ...  23.10ms  Unreliable  Sent
```

- **Average** is the mean over the domains that resolved.
- **Rating** follows the reference values printed below the table (Excellent < 20 ms,
  Very good 20–50 ms, OK 50–100 ms, Average 100–120 ms, Slow 120–200 ms, Very slow > 200 ms).
  A resolver where at least one domain failed (`error` or `timeout`) is rated **Unreliable**
  and listed after all fully working resolvers.
- **Privacy** is `Strict` if no EDNS Client Subnet is passed on, `Sent` if part of your subnet
  is shared, and `n/a` if the test query got no usable answer.
- The **DNSSEC audit** queries signed test zones from [dnscheck.tools](https://dnscheck.tools)
  (ECDSA P-256, ECDSA P-384, Ed25519) with valid, invalid, expired and missing signatures.
  A validating resolver must resolve the valid zone and reject the others.

## HaGeZi DNS check

```
./dnsperftest.sh check [-4|-6] [-v] [root|wurzn|ctif ...]
```

Tests each HaGeZi server over Do53, DoT, DoH and DoQ: name resolution, DNSSEC validation,
blocking (ctif is threat-only and must not block the ad test domain) and ping latency.
`-4` / `-6` limit the test to one address family, `-v` prints every single query.
DoH and DoQ need a recent `kdig` built with HTTP/2 and QUIC support; otherwise they show `SKIP`.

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
