#!/bin/sh
# CyberSift quick installer.
# Builds the toolkit and installs it as 'cybersift' plus the 'cyberShift' and
# 'cybershift' shortcuts. Usage:
#   ./install.sh                 install to /usr/local (sudo when needed)
#   ./install.sh --user          install to ~/.local (no sudo)
#   ./install.sh --prefix=DIR    install to DIR
# SPDX-License-Identifier: MIT
set -eu

PREFIX=/usr/local
while [ $# -gt 0 ]; do
    case "$1" in
        --user)     PREFIX="$HOME/.local" ;;
        --prefix=*) PREFIX="${1#--prefix=}" ;;
        -h|--help)
            sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "install.sh: unknown option: $1 (try --user)" >&2
            exit 2
            ;;
    esac
    shift
done

if [ ! -f Makefile ] || [ ! -d src ]; then
    echo "install.sh: run this from the CyberSift source folder" >&2
    exit 2
fi

for tool in make cc; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "install.sh: '$tool' is missing." >&2
        echo "  Debian/Ubuntu/Mint/Kali: sudo apt install build-essential" >&2
        exit 2
    fi
done

SUDO=
if [ "$PREFIX" = /usr/local ] && [ "$(id -u)" -ne 0 ]; then
    SUDO=sudo
fi

# PREFIX is passed to the build too: the binary bakes in its data directory
# so it finds advisories.tsv under a non-default --prefix.
echo "==> Building (optional OpenSSL/libpcap are auto-detected)"
make -j"$(nproc 2>/dev/null || echo 2)" PREFIX="$PREFIX"

echo "==> Installing to $PREFIX"
# shellcheck disable=SC2086 # $SUDO is intentionally word-split
$SUDO make install PREFIX="$PREFIX"

echo "==> Checking the installation"
if "$PREFIX/bin/cybershift" --version >/dev/null 2>&1; then
    "$PREFIX/bin/cybershift" --version
else
    echo "install.sh: installed, but $PREFIX/bin/cybershift did not run" >&2
    exit 3
fi

case ":$PATH:" in
    *":$PREFIX/bin:"*)
        echo
        echo "Done. Try:  cybershift --help"
        ;;
    *)
        echo
        echo "Done, but $PREFIX/bin is not on your PATH. Add it with:"
        echo "  export PATH=\"$PREFIX/bin:\$PATH\""
        ;;
esac
