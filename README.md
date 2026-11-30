# CyberSift

[![CI](https://github.com/MentorXZE/MatrixCyber-9/actions/workflows/ci.yml/badge.svg)](https://github.com/MentorXZE/MatrixCyber-9/actions/workflows/ci.yml)

**A Linux security toolkit in one command.** Port scans, host hardening,
password checks, CVE matches, TLS/web review and auth-log analysis — one small
binary, no runtime dependencies.

> Use it only on systems you own or have written permission to test.
> See [docs/SECURITY.md](docs/SECURITY.md).

## Install (Linux)

```sh
git clone https://github.com/MentorXZE/MatrixCyber-9.git
cd MatrixCyber-9
./install.sh            # installs to /usr/local/bin (asks for sudo if needed)
```

No sudo? Install for your user only:

```sh
./install.sh --user     # installs to ~/.local/bin
```

Or download a ready-made build from the
[Releases](https://github.com/MentorXZE/MatrixCyber-9/releases) page, unpack it
and run `sudo ./install.sh` inside the folder. Pick the `-full` build for TLS
and packet capture (needs `libssl3` and `libpcap0.8`, already present on most
desktops) or the `-minimal` build if the program will not start.

Then just run it:

```sh
cybershift --help
cybershift system audit
```

`cybersift`, `cyberShift` and `cybershift` are the same program — use whichever
you like. If your shell still says *command not found* right after installing,
run `hash -r` or open a new terminal, and check that `~/.local/bin` is on your
`PATH` (`echo $PATH`).

## Windows

There is no native `.exe`: CyberSift reads Linux internals (`/proc`, dpkg,
`/etc/shadow`, auth logs), which do not exist on Windows. It runs inside
WSL 2 instead — same program, same commands.

1. Once, in PowerShell **as Administrator**: `wsl --install -d Ubuntu`, then
   reboot.
2. Download `cybershift-...-windows-installer.zip` from
   [Releases](https://github.com/MentorXZE/MatrixCyber-9/releases) (or use the
   `windows` folder here), unpack it and right-click
   `Install-CyberSift.ps1` → *Run with PowerShell*. It installs CyberSift
   inside Ubuntu and adds a **CyberSift** app to the Start menu.

Manual route, inside the Ubuntu terminal:

```sh
sudo apt install -y git build-essential libssl-dev libpcap-dev
git clone https://github.com/MentorXZE/MatrixCyber-9.git
cd MatrixCyber-9 && ./install.sh
cybershift system info
```

## Common commands

| What you want | Command |
| --- | --- |
| Full system audit | `cybershift system audit` |
| System info | `cybershift system info` |
| SUID/SGID files | `cybershift system suid` |
| Open ports on a host | `cybershift network ports 192.168.1.10 --ports 1-1024 --yes` |
| Scan a subnet | `cybershift network scan 192.168.1.0/24 --yes` |
| DNS records | `cybershift network dns example.com` |
| Password strength | `cybershift password audit` |
| Generate a password | `cybershift password generate --length 24` |
| File hash | `cybershift file hash /bin/ls` |
| File integrity check | `cybershift file integrity /etc --create --manifest etc.manifest` |
| Installed packages | `cybershift vulnerability inventory` |
| CVE lookup | `cybershift vulnerability cve CVE-2021-44228` |
| Web headers | `cybershift web headers https://example.com` |
| TLS check | `cybershift web tls example.com` |
| Login log analysis | `cybershift logs analyze` |

Helpful flags: `--json` (machine output, no prompts), `--report FILE`
(save output), `--yes` (skip confirmation), `--no-color`.

Exit codes: `0` ok, `2` bad usage, `3` runtime error, `4` denied.

## Build from source

```sh
make                 # binary at build/cybersift
make test            # unit + CLI tests
sudo make install    # /usr/local/bin
```

Needs Linux, `gcc` and `make`. Optional: `libssl-dev` (TLS + CVE lookups) and
`libpcap-dev` (`network capture`) — detected automatically.

## More

- [docs/USAGE.md](docs/USAGE.md) — every command and option
- [docs/MODULES.md](docs/MODULES.md) — what each module does
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — how it is built
- [CHANGELOG.md](CHANGELOG.md) — what changed

MIT licensed — see [LICENSE](LICENSE).
