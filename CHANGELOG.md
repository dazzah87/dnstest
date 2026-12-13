# Changelog

## 2.4.0 - 2026-12-13

### Changed
- "Unreliable" now also covers flaky resolvers: more than 10% failed queries (e.g. 2 of 3
  timeouts with `--repeat 3`) makes a resolver Unreliable even if every domain answered at least
  once. Resolvers that never answered are now rated Unreliable too (was `-`).
- JSON results have a new `failed_queries` field.
- A valid DNSSEC test zone that does not resolve counts as inconclusive (`?`), not as
  "does not validate DNSSEC".

### Fixed
- System resolver: if your primary resolver is already in the list (e.g. 8.8.8.8), the secondary
  one is no longer shown as "System"; the summary points to the listed row instead.
- System resolver behind systemd-resolved: `resolvectl` entries with port or DoT name
  (`1.1.1.1:853#one.one.one.one`, `[2001:db8::53]:853`) are recognised.
- CI: the exit-code checks for invalid arguments could pass even if two of three failed.
- README pointed to an outdated version.

### Tests
- 23 tests (was 16): flaky resolvers, even-count median, full `--sort slowest` order, ECS NOERROR
  without answer, JSON with `--quick`, `scutil --dns` on macOS, `resolvectl`, listed system resolver.

## 2.3.1 - 2026-12-13

### Security
- IPv6 addresses of the system resolver are validated strictly; malformed `resolv.conf`,
  `scutil` or `resolvectl` entries can no longer reach the table, CSV/JSON or the terminal.
- The nameserver list is no longer subject to filename (glob) expansion.
- Extended DNS error text from servers is stripped of control characters in `check -v`.
- `--help` and the README list which third parties the benchmark contacts and how to turn it off.
- README: `curl -fsSL` (no HTML error pages piped into bash) and a download-and-inspect path
  pinned to a release tag.
- CI: `actions/checkout` pinned to a commit SHA, `persist-credentials: false`, job timeouts and
  a concurrency group.

## 2.3.0 - 2026-12-13

### Added
- The resolver your system currently uses is tested as "System" (macOS: `scutil --dns`,
  Linux: `/etc/resolv.conf`, or `resolvectl` behind systemd-resolved). `--no-system` turns it off.
- Summary below the table: the fastest reliable resolver and, for comparison, your current one.
- Test suite (bats) with stub `dig`, `kdig`, `curl` and `ping`; runs in CI on Linux and macOS
  (Bash 3.2).

### Changed
- Domain values are the median of the successful queries instead of the mean, so outliers
  with `--repeat` no longer distort them.
- **JSON output is now an object** with `version`, `timestamp`, `mode`, `repeat`, `timeout`,
  `statistic` and a `results` list. Each result also has `failed` (domains without an answer)
  and `dnssec` (`pass`, `fail`, `inconclusive`, `n/a`). Scripts that read the old top-level
  array need to read `.results` instead.

## 2.2.0 - 2026-12-13

### Fixed
- A resolver that failed most domains could rank first and be rated "Excellent", because the
  average only counts successful queries. Resolvers with a failed domain are now rated
  "Unreliable" and always listed after the fully working ones (also with `--sort slowest`).
- Privacy showed "Strict" for resolvers that answered the ECS test with SERVFAIL, REFUSED or
  NXDOMAIN. It now needs a real answer; otherwise it shows `n/a`.
- DNSSEC audit test names now use the documented dnscheck.tools order `<random>-<option>`
  (e.g. `1a2b3c4d-badsig.test-alg13.dnscheck.tools`).
- A DNSSEC audit that did not finish was reported as "all responses authenticated".
- `dig` "connection refused" / "network unreachable" no longer count as a timeout;
  `drill` timeouts now show as `timeout` instead of `error`.
- Check mode: `check juuri` was accepted but tested nothing and exited 0.
- Check mode: the block test passed for ctif when the query failed; failures are now reported
  with their status.
- Check mode: a bogus DNSSEC zone that got no response gave WARN instead of FAIL.
- Check mode: OS errors such as "Address family not supported" were shown as SKIP
  ("not supported by this kdig build") instead of FAIL.
- Check mode exits with 1 when every protocol was skipped.
- HTTP error pages from addr.tools / ipinfo.io could be shown as IP address or provider.

### Changed
- `PATH` is extended instead of replaced, so tools from Homebrew, MacPorts, Nix or `~/.local/bin`
  are found.
- The Privacy column and ECS legend are hidden with `--quick` / `--no-audit`.
- A note is printed when `--timeout` cannot be enforced (`drill` without `timeout`).
- The help shows `dnsperftest.sh` instead of `bash` when the script is piped into bash.
- The temporary directory is checked; Ctrl-C clears the progress line; TERM exits with 143.
- Fewer subprocesses in the measuring loop and in check mode (Bash regex instead of awk/grep/sed).
- GPL-3.0 license header and `LICENSE` file added; README rewritten; ShellCheck CI added.
