# Usage guide

```
cybersift <module> <command> [options] [arguments]
cybersift help [module [command]]
cybersift --version
```

## Global options

| Option | Meaning |
| --- | --- |
| `-j`, `--json` | Emit one machine-readable JSON document; disables prompts |
| `--no-color` | Disable ANSI colours (also honours `NO_COLOR`) |
| `-v`, `--verbose` | More detail where supported (e.g. every descriptor) |
| `-y`, `--yes` | Assume yes for confirmation prompts |
| `--timeout N` | Network timeout in seconds (default 10) |
| `--report FILE` | Tee all printed output to FILE |
| `-h`, `--help` | Help (global or per command) |
| `-V`, `--version` | Version information |

Module options:

| Option | Used by |
| --- | --- |
| `--ports SPEC` | `network ports`, `network services`, `network capture` (`22,80,1000-1010`) |
| `--iface IF` | `network capture` |
| `--file PATH` | `password audit` (wordlist), `logs analyze` (log file) |
| `--stdin` | `password audit` (read one line from stdin) |
| `--username NAME` | `password audit` (detect username reuse) |
| `--manifest PATH` | `file integrity` |
| `--create` | `file integrity` (write baseline) |
| `--db PATH` | `vulnerability cve` / `match` (advisory database) |
| `--depth N` | `file metadata`, `file integrity`, `system permissions`, `system suid`, `system audit` |
| `--length N` | `password generate` |
| `--count N` | `password generate`, `network capture` |
| `--all` | Full inventory, large discovery ranges, ambiguous characters in generated passwords, kernel threads in process listing |

Exit codes: `0` success, `2` usage error, `3` runtime error, `4` denied
(confirmation declined or missing privilege).

## system

```sh
cybersift system info
cybersift system info --json
cybersift system processes                 # user processes, sorted by RSS
cybersift system processes --all           # include kernel threads
cybersift system fds 4711                  # one process
cybersift system fds --verbose             # every descriptor of every process
cybersift system listening
cybersift system permissions /etc          # default path is /etc, depth 3
cybersift system permissions /home --depth 4
cybersift system suid /usr/bin
cybersift system config
cybersift system audit
```

Notes:

- `listening` shows `(*)` for sockets bound to all interfaces and requires
  root to attribute every socket to a process.
- `config` prints every check with `PASS`, `FAIL`, `WARN` or `UNKNOWN`.
  `UNKNOWN` means the data could not be read (usually privileges), not that
  the setting is wrong.

## network

```sh
cybersift network interfaces
cybersift network scan 192.168.1.0/24 --yes
cybersift network discover 10.0.0.0/28 --json
cybersift network ports 192.168.1.10 --ports 22,80,443 --yes
cybersift network ports 192.168.1.10 --ports 1-1024 --json
cybersift network services 192.168.1.10 --ports 21,22,25,80,443,3306 --yes
cybersift network dns example.com
cybersift network diag
sudo cybersift network capture --iface any --count 50 --ports 22,443
```

- Discovery: ranges larger than /16 are refused; /20 and larger require
  `--all`. ARP is used on local subnets, TCP probes elsewhere.
- Scans are TCP connect scans with a bounded poll loop, so they are fast but
  do not fingerprint versions.
- `capture` requires root or `CAP_NET_RAW` and a build with libpcap; without
  them the command explains what is missing.

## password

```sh
cybersift password audit                       # hidden prompt
printf '%s\n' "$PW" | cybersift password audit --stdin
cybersift password audit --file words.txt      # bulk; values never printed
cybersift password audit --username alice
cybersift password generate --length 24 --count 5
cybersift password generate --length 32 --all --json
```

Scores combine length, character-class entropy, dictionary/leetspeak matches,
keyboard walks, sequences, dates, predictable suffixes and username reuse.
Crack time assumes 10¹⁰ guesses per second offline.

## file

```sh
cybersift file hash /bin/ls /usr/bin/ssh
cybersift file permissions /etc/shadow
cybersift file metadata /tmp --depth 3
cybersift file metadata /home --json

# Integrity baseline and verification
cybersift file integrity /etc --create --manifest /root/etc.manifest
cybersift file integrity /etc --manifest /root/etc.manifest
```

Manifests are tab-separated: `sha256`, size, mode, relative path, with a
header. Store them off-host or on read-only media for tamper evidence.

## vulnerability

```sh
cybersift vulnerability inventory
cybersift vulnerability inventory --all --json
cybersift vulnerability match --db data/advisories.tsv
cybersift vulnerability cve CVE-2021-44228
NVD_API_KEY=... cybersift vulnerability cve CVE-2023-38408 --json
```

`cve` uses the NVD API. Without OpenSSL in the build or without network
access it falls back to the local advisory database and says so. Advisory
matches are review indications — vendors backport fixes without changing
upstream versions.

The database format is one tab-separated advisory per line:

```
cve	package	operator	fixed_version	cvss	summary	remediation
CVE-2021-3156	sudo	<	1.9.5p2	7.8	Heap overflow ...	Upgrade sudo ...
```

Operators: `<`, `<=`, `=`, `>=`, `>` compared against the installed version.

## web

```sh
cybersift web headers https://example.com
cybersift web tls example.com
cybersift web tls example.com:8443 --json
cybersift web url 'https://example.com/login?next=/account'
cybersift web config https://example.com
```

- `headers` grades the response A–F from header findings and lists all
  response headers.
- `tls` reports certificate facts and whether TLS 1.0/1.1/1.2/1.3 are
  accepted; it requires an OpenSSL build.
- `url` analyses the URL string only (no request).
- `config` combines all three into one report and one JSON document.

## logs

```sh
sudo cybersift logs analyze
cybersift logs analyze --file ./auth.log
journalctl -o short-iso --since "7 days ago" > auth.log
cybersift logs analyze --file auth.log --json
```

Detects brute force, username enumeration, success after failures, direct root
logins, sudo usage volume and hourly failure spikes.

## JSON shape

Every document contains `module` and `command`. Findings use:

```json
{
  "severity": "HIGH",
  "severity_rank": 3,
  "title": "World-writable file",
  "detail": "-rw-rw-rw- /tmp/example",
  "remediation": "chmod o-w FILE to prevent tampering.",
  "reference": "https://..."
}
```

plus:

```json
"summary": {"total": 3, "critical": 0, "high": 1, "medium": 1,
            "low": 1, "info": 0}
```

Command-specific arrays (`processes`, `sockets`, `ports`, `inventory`,
`records`, `entries`, `passwords`, `files`, `packets`, ...) sit alongside.
Errors are written to stderr with a non-zero exit status; stdout remains
either a valid document or empty.
