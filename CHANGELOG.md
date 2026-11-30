# Changelog

All notable changes to CyberSift are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [1.0.1] - 2026-11-30

### Added

- `install.sh` one-command installer (`--user` for a no-sudo install) that
  builds, installs and checks the result.
- `make install` now also provides `cyberShift` and `cybershift` command names
  as shortcuts to `cybersift`, so a case mix-up cannot end in
  "command not found".
- Release workflow that builds and attaches a Linux `.deb` package and a
  Windows `cybershift.exe` to GitHub Releases on `v*` tags.
- `make deb` builds a Debian/Ubuntu/Mint package (`cybershift_<version>_<arch>.deb`)
  with the three command names, the advisory database and copyright file.
- Windows `.exe` launcher (`windows/launcher.c`) that runs CyberSift inside
  WSL 2, installing it there on first run. A native Windows build is not
  possible: the checks rely on `/proc`, dpkg, `/etc/shadow` and Linux auth logs.
- `windows/Install-CyberSift.ps1` and `windows/CyberSift.cmd` as a script-based
  fallback for setting up and starting the WSL version.

### Changed

- README rewritten as a short quick-start with a command cheat sheet and WSL 2
  instructions for Windows.

## [1.0.0] - 2026-11-30

First public release.

### Added

- Core CLI with module/command dispatch, colour-coded severity output,
  per-command help, version information, JSON output and report files.
- Unified findings engine with severity ranking, remediation guidance and
  per-severity summary counts.
- Network module: interface enumeration, local host discovery (ARP plus TCP
  probes), TCP connect port scanning, service/banner detection, DNS record
  queries, connectivity diagnostics and optional libpcap packet capture.
- System module: system information, process inspection with anomaly flags,
  open file descriptor inspection, listening service detection with process
  attribution, permission auditing, SUID/SGID discovery, nineteen security
  configuration checks and a combined audit.
- Vulnerability module: dpkg software inventory, CVE lookup through the NVD
  API with a local database fallback, Debian-style version comparison,
  advisory matching and CVSS-based prioritisation.
- Password module: entropy and strength scoring with dictionary, leetspeak,
  keyboard-walk, date and username detection, crack-time estimation, wordlist
  auditing and CSPRNG-based password generation.
- File module: SHA-256 hashing, integrity manifest creation and verification,
  permission audits and suspicious metadata detection.
- Web module: HTTP security header analysis with a letter grade, TLS
  certificate/protocol inspection, URL structure analysis and a combined web
  audit.
- Log module: authentication log analysis with brute-force, user-enumeration,
  success-after-failure and hourly-anomaly detection.
- Sample advisory database in `data/advisories.tsv`.
- Unit tests for SHA-256, JSON parsing, version comparison/CVSS, password
  analysis, URL/CIDR/port parsing, plus a CLI smoke test suite.
- GitHub Actions CI for minimal and full (OpenSSL + libpcap) builds.
- Documentation: usage, architecture, module reference, security policy,
  contribution guidelines, issue and pull request templates.

### Notes

- Advisory matches indicate a version in the affected range; they are not
  exploit confirmations. Distribution backports must be verified separately.
- Package inventory supports dpkg-based distributions.
