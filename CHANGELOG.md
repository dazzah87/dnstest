# Changelog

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
