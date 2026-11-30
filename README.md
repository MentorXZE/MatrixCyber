# CyberSift

[![CI](https://github.com/MentorXZE/MatrixCyber-9/actions/workflows/ci.yml/badge.svg)](https://github.com/MentorXZE/MatrixCyber-9/actions/workflows/ci.yml)

**Advanced Linux Security Toolkit** — a modular, dependency-light command-line
toolkit for authorized system and network security assessment, written in
C11 for Linux.

```
CyberSift v1.0.0
Advanced Linux Security Toolkit
```

CyberSift brings network inspection, host hardening checks, vulnerability
intelligence, password auditing, file integrity monitoring, web configuration
review and authentication-log analysis into one consistent CLI with
colour-coded severity levels, JSON output and report generation.

> **Authorized use only.** CyberSift is intended for systems you own or have
> explicit written permission to test. See [docs/SECURITY.md](docs/SECURITY.md).

---

## Features

| Module | What it does |
| --- | --- |
| **network** | Interface enumeration, local host discovery, TCP connect scanning, service/banner detection, DNS records, connectivity diagnostics, optional libpcap capture |
| **system** | System information, process inspection, open file descriptors, listening sockets, permission audits, SUID/SGID discovery, kernel/service configuration checks and a combined audit |
| **vulnerability** | dpkg software inventory, CVE lookup through the NVD API, local advisory matching with Debian version comparison and CVSS severity prioritisation |
| **password** | Strength and entropy analysis, dictionary/leetspeak/pattern detection, crack-time estimation, CSPRNG password generation |
| **file** | SHA-256 hashing, integrity manifests (create/verify), permission audits, suspicious metadata detection |
| **web** | HTTP security-header review with grading, TLS certificate and protocol inspection, URL structure analysis, combined web audit |
| **logs** | Authentication log parsing, brute-force and user-enumeration detection, success-after-failure correlation, hourly anomaly detection |

All findings carry a severity (INFO, LOW, MEDIUM, HIGH, CRITICAL), a detail
line, and — where applicable — a concrete remediation step.

## Requirements

- Linux (tested on Linux Mint, Ubuntu, Debian and Kali; any modern glibc
  distribution with `/proc` should work)
- GCC with C11 support and GNU Make
- No mandatory third-party libraries

Optional build-time features (detected automatically, with graceful runtime
messages when absent):

| Feature | Dependency | Enables |
| --- | --- | --- |
| HTTPS, TLS inspection, NVD lookups | OpenSSL (`libssl-dev`) | `web tls`, HTTPS targets, `vulnerability cve` |
| Live packet capture | libpcap (`libpcap-dev`) | `network capture` |

## Build

```sh
git clone https://github.com/MentorXZE/MatrixCyber-9.git
cd MatrixCyber-9
make
```

Install optional dependencies for full functionality:

```sh
# Debian / Ubuntu / Mint / Kali
sudo apt install libssl-dev libpcap-dev
make clean && make
```

Useful targets:

```sh
make info      # show compiler and detected optional features
make test      # unit tests + CLI smoke tests
sudo make install   # installs to /usr/local/bin and /usr/local/share/cybersift
sudo make uninstall
make clean
```

Force optional features off or on (useful for reproducible builds):

```sh
make WITH_OPENSSL=0 WITH_PCAP=0
make WITH_OPENSSL=1 WITH_PCAP=1
```

The binary is built at `build/cybersift`.

## Quick start

```sh
cybersift --help
cybersift system info
cybersift system audit
cybersift network interfaces
cybersift network ports 192.168.1.10 --ports 1-1024 --yes
cybersift network scan 192.168.1.0/24 --yes
cybersift network dns example.com
cybersift password generate --length 24
cybersift file hash /bin/ls
cybersift file integrity /etc --create --manifest etc.manifest
cybersift vulnerability inventory
cybersift vulnerability match --db data/advisories.tsv
cybersift vulnerability cve CVE-2021-44228
cybersift web headers https://example.com
cybersift web tls example.com
cybersift web config https://example.com
cybersift logs analyze
```

Run `cybersift help <module>` or `cybersift help <module> <command>` for
per-command usage.

### Example output

```
$ cybersift system info
CyberSift Advanced Linux Security Toolkit

== System information ==
  Hostname               workstation
  Distribution           Linux Mint 22.3
  Kernel                 6.14.0-37-generic
  Architecture           x86_64
  CPU                    Intel(R) Pentium(R) CPU G2020 @ 2.90GHz
  CPU cores              2
  Memory                 3.7 GiB total, 2.2 GiB available
  Uptime                 23 hours, 31 minutes
  Load average           0.50 0.54 0.65
  Privileges             unprivileged user
```

## JSON output, reports and automation

Every command supports machine-readable output and a tee'd report file:

```sh
cybersift system audit --json
cybersift system audit --json --report audit.json
cybersift network ports 10.0.0.5 --ports 22,80,443 --json
```

- `--json` also skips interactive confirmation prompts, so scans can run in
  scripts.
- `--report FILE` writes a copy of everything printed, in the same format.
- Findings are always emitted under a `findings` array with `severity`,
  `severity_rank`, `title`, `detail`, `remediation` and `reference`, plus a
  `summary` object with per-severity counts.

Exit codes: `0` success, `2` usage error, `3` runtime error, `4` operation
denied (for example a declined confirmation).

## Privileges

CyberSift runs as an unprivileged user and clearly reports reduced coverage.

| Capability | Needed for |
| --- | --- |
| root / `CAP_NET_RAW` | `network capture` |
| root (recommended) | full `system audit`, `/etc/shadow` checks, mapping every socket/FD to its process |
| `adm` group or root | reading `/var/log/auth.log` on some distributions |

No module performs destructive actions. Scans and captures require explicit
confirmation unless `--yes` is passed (JSON mode implies non-interactive).

## Architecture

```
src/
  main.c            entry point
  cli/              argument parsing, dispatch, help
  core/             output/colors/JSON emission, findings engine
  utils/            strings, filesystem, SHA-256, JSON parser, HTTP client, RNG
  system/           info, processes, fds, listening, permissions, suid, config, audit
  network/          interfaces, discovery, ports, services, dns, diagnostics, capture
  vulnerability/    inventory, CVE lookup, advisory matching, version comparison
  password/         strength analysis, generation
  files/            hashing, integrity, permissions, metadata
  web/              headers, TLS, URL analysis, combined audit
  logs/             authentication log analysis
include/
  cybersift.h       core context, options, output and findings API
  utils.h           shared utility API
  modules/          per-module public headers
tests/              unit tests and CLI smoke tests
docs/               usage, architecture, module and security documentation
data/               sample advisory database
```

Design notes and extension guidance: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
Per-module purpose, data sources, dependencies and security considerations:
[docs/MODULES.md](docs/MODULES.md).

## Testing

```sh
make test
```

Runs five C unit suites (SHA-256 vectors, JSON parser, Debian version
comparison/CVSS, password analysis, URL/CIDR/port parsing) and a CLI smoke
suite that exercises JSON output, integrity manifests, log analysis and error
paths. CI runs the matrix of minimal and full builds on GitHub Actions.

## Accuracy and limitations

CyberSift aims to be useful without overstating what it knows:

- **Advisory matching is not a vulnerability confirmation.** Distro vendors
  backport fixes without changing upstream versions; a match means "review
  required". Maintain `advisories.tsv` for your environment.
- **Package inventory uses dpkg.** It targets Debian-based distributions
  (Debian, Ubuntu, Mint, Kali), as specified for this project.
- **Port scanning is a TCP connect scan.** It identifies open ports and
  common services; it does not fingerprint versions like a full scanner.
- **Log analysis understands common sshd/sudo/PAM formats.** Journald-only
  systems need the log exported first (`journalctl -o short-iso > auth.log`).
- **TLS checks require OpenSSL at build time.** Without it, the command fails
  with an actionable message instead of pretending to work.

## Contributing

Bug reports, fixes and new modules are welcome. Read
[CONTRIBUTING.md](CONTRIBUTING.md) and the security policy in
[docs/SECURITY.md](docs/SECURITY.md).

## License

MIT — see [LICENSE](LICENSE). Change history in [CHANGELOG.md](CHANGELOG.md).
