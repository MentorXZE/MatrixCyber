# Module reference

Each section states the module's purpose, the data sources it reads, its
dependencies and the security considerations that shaped the implementation.

## Network security (`network`)

**Purpose.** Understand local connectivity and what a remote host exposes.

**Data sources.** `getifaddrs`, `/sys/class/net/*/statistics`,
`/proc/net/route`, `/proc/net/arp`, `/etc/resolv.conf`, DNS resolver
(`libresolv`), raw TCP sockets, optional libpcap.

**Commands.**

- `interfaces` — addresses, MAC, netmask, traffic counters.
- `discover CIDR` — ARP-triggered neighbour discovery plus parallel TCP probes
  on common ports. Refuses ranges larger than /16 and requires `--all` above
  /20; asks for confirmation.
- `ports HOST` — non-blocking TCP connect scan with a batched poll loop; the
  default set covers 1-1024 plus common high ports.
- `services HOST` — open-port detection followed by bounded banner reads
  (HTTP HEAD is used for web ports).
- `dns NAME` — A, AAAA, CNAME, MX, NS, TXT and PTR records with TTLs.
- `diag` — default route, resolver configuration, DNS resolution and outbound
  TCP latency.
- `capture` — packet metadata summary through libpcap with an optional BPF
  port filter.

**Security considerations.** Scanning is active: confirmation is required,
JSON mode is non-interactive, and nothing is sent beyond TCP handshakes and
short protocol probes. Discovery and capture never alter remote state.
Capture requires root/`CAP_NET_RAW`, refuses to run without it, and prints
packet metadata only (no payload dumping). All addresses are decoded with
`inet_ntop`; there is no shell involvement anywhere.

## System security (`system`)

**Purpose.** Inventory the local host and find hardening gaps.

**Data sources.** `uname`, `/etc/os-release`, `/proc/*`, `/sys/fs`,
`/etc/ssh/sshd_config`, `/etc/shadow`, `/etc/login.defs`, `/etc/sudoers`,
filesystem metadata.

**Commands.**

- `info` — kernel, distribution, CPU, memory, load, uptime, privileges.
- `processes` — `/proc` inspection with flags for deleted executables,
  temporary-directory execution, world-writable binaries and `memfd`
  execution.
- `fds [PID]` — descriptor classification and deleted-but-open file detection.
- `listening` — parses `/proc/net/{tcp,tcp6,udp,udp6}` and maps sockets to
  processes via `/proc/*/fd` inode matching.
- `permissions [PATH]` — world-writable files, non-sticky world-writable
  directories, SUID/SGID and dangling symlinks.
- `suid [PATH]` — SUID/SGID discovery with interpreter/world-writable
  escalation findings and an allowlist to keep noise low.
- `config` — nineteen checks (ASLR, kptr/dmesg restrictions, IP forwarding,
  SYN cookies, rp_filter, redirects, source routing, SUID core dumps, shadow
  permissions, passwordless accounts, SSH root/password/empty-password policy,
  firewall visibility, /etc world-writability, sudo NOPASSWD, password aging,
  MAC status, /tmp sticky bit).
- `audit` — combines configuration, SUID and listening exposure.

**Security considerations.** Inspection is read-only. Unreadable files produce
an `UNKNOWN` result and an explanatory note instead of a guess — CyberSift
never reports a failed check it could not perform. Process findings are
heuristic indicators, not verdicts.

## Vulnerability assessment (`vulnerability`)

**Purpose.** Relate installed software to known vulnerabilities.

**Data sources.** `/var/lib/dpkg/status`, the NVD 2.0 REST API (HTTPS),
a local TSV advisory database.

**Commands.**

- `inventory` — installed package names, versions and architectures.
- `match` — compares inventory against advisories using Debian version rules
  (epoch, upstream, revision, `~` ordering).
- `cve CVE-YYYY-NNNN` — NVD lookup with CVSS metrics, CWE, references and
  severity; falls back to the local database when NVD is unreachable.

**Security considerations.** CVE identifiers are strictly validated before a
URL is built, so no user input can alter the request target. The API key comes
from `NVD_API_KEY`, is rejected if it contains line breaks, and is never
printed. Advisory matches are labelled as review indications with an explicit
warning that vendors backport fixes; the tool does not claim a host is
exploitable.

## Password security (`password`)

**Purpose.** Evaluate password strength without handling secrets carelessly.

**Data sources.** User input (hidden prompt, `--stdin`, or a wordlist file), a
built-in common-password list, `getrandom()`.

**Commands.**

- `audit` — length, character classes, entropy, dictionary/leetspeak match,
  keyboard walks, sequences, years, predictable suffixes and username
  inclusion; produces a score, rating, crack-time estimate and advice.
  Wordlist mode reports per-entry scores and never prints the password value.
- `generate` — CSPRNG output that guarantees one character per selected class
  and is shuffled with Fisher–Yates; entropy is reported.

**Security considerations.** Terminal echo is disabled for interactive input;
in JSON and wordlist output no plaintext password is ever emitted. Plaintext
buffers are scrubbed best-effort after analysis. Crack times assume a
10¹⁰ guesses/second offline attacker and are estimates, not guarantees.

## File security (`file`)

**Purpose.** Verify integrity, permissions and suspicious metadata.

**Data sources.** Filesystem metadata (`lstat`, `stat`), file contents for
hashing, a user-selected manifest file.

**Commands.**

- `hash PATH...` — SHA-256 (own FIPS 180-4 implementation), size, mode, owner,
  mtime and a lightweight content-type classification.
- `integrity PATH` — creates or verifies a tab-separated manifest
  (`sha256 size mode relative-path`). Reports modified, missing and new files.
- `permissions PATH` — mode/ownership analysis for one path.
- `metadata PATH` — hidden or temporary-directory executables, double
  extensions, invisible Unicode controls in filenames, world-writable
  executables, non-root SUID/SGID and recently modified SUID binaries.

**Security considerations.** Hashing streams in 64 KiB chunks and never loads
whole files into memory. The manifest excludes itself and stores relative
paths so it can be verified after relocation. Integrity verification is
read-only; creating a manifest writes exactly one file inside (or beside) the
selected path.

## Web security (`web`)

**Purpose.** Review HTTP hardening and TLS configuration.

**Data sources.** HTTP/HTTPS responses (own client with OpenSSL), TLS
handshakes, the URL string itself.

**Commands.**

- `headers URL` — HSTS, CSP (including `unsafe-inline`/wildcards),
  X-Frame-Options/CSP frame-ancestors, nosniff, Referrer-Policy,
  Permissions-Policy, COOP/CORP, cookie flags, CORS policy, version-disclosing
  headers, transport security; produces an A–F grade.
- `tls HOST[:PORT]` — subject/issuer, validity window and remaining days,
  hostname match, chain trust, key type/size, signature algorithm and TLS
  1.0/1.1/1.2/1.3 acceptance.
- `url URL` — scheme, userinfo, IP literals, internationalised host names,
  traversal tokens, parameter count and sensitive parameter names.
- `config URL` — URL + headers + TLS in one report with a single findings set.

**Security considerations.** The client sends a single request with a fixed
User-Agent and never follows redirects automatically or sends credentials.
Certificate verification results are reported, not bypassed silently; the TLS
version probe intentionally lowers the security level only for diagnostic
handshakes. HTTPS support requires an OpenSSL-enabled build and otherwise
fails with instructions.

## Log analysis (`logs`)

**Purpose.** Detect authentication attacks and suspicious activity on the
host.

**Data sources.** `/var/log/auth.log`, `/var/log/secure` or `--file`.

**Commands.**

- `analyze` — failed and successful logins, invalid usernames, sudo events,
  per-source aggregation, brute force, enumeration, success-after-failure,
  direct root logins and hourly failure spikes.

**Security considerations.** Logs are opened read-only. Parsing tolerates
unknown lines and reports how many were unrelated. Findings that would imply
compromise are phrased as indicators requiring investigation. Journald-only
systems are told how to export logs instead of being given a false negative.
