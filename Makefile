# CyberSift - Advanced Linux Security Toolkit
# SPDX-License-Identifier: MIT

CC       ?= gcc
PREFIX   ?= /usr/local
BINDIR   ?= $(PREFIX)/bin
DATADIR  ?= $(PREFIX)/share/cybersift
DESTDIR  ?=

CFLAGS   ?= -O2 -g
CFLAGS   += -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wpedantic -Wshadow \
            -Wformat=2 -Wstrict-prototypes -Iinclude -Isrc \
            -DCS_DATADIR=\"$(DATADIR)\"
LDFLAGS  ?=
LDLIBS   ?=

SRC      := $(shell find src -name '*.c' | sort)
OBJ      := $(patsubst src/%.c,build/obj/%.o,$(SRC))
LIB_OBJ  := $(filter-out build/obj/main.o,$(OBJ))
BIN      := build/cybersift

# The canonical command is 'cybersift'. Installer shortcuts are also created
# for the capitalised 'cyberShift' spelling and the all-lowercase
# 'cybershift', so a case mix-up does not end in "command not found".
ALIASES  := cyberShift cybershift

# Optional dependencies (detected at build time; both features degrade
# gracefully with a clear runtime message when unavailable).
# Set WITH_OPENSSL=0/1 or WITH_PCAP=0/1 to force optional features off/on.
WITH_OPENSSL ?= auto
WITH_PCAP    ?= auto

ifeq ($(WITH_OPENSSL),0)
HAVE_OPENSSL :=
else ifeq ($(WITH_OPENSSL),1)
HAVE_OPENSSL := 1
else
HAVE_OPENSSL := $(shell printf '#include <openssl/ssl.h>\nint main(void){return 0;}\n' | \
                 $(CC) -x c - -o /dev/null -lssl -lcrypto >/dev/null 2>&1 && echo 1)
endif

ifeq ($(WITH_PCAP),0)
HAVE_PCAP :=
else ifeq ($(WITH_PCAP),1)
HAVE_PCAP := 1
else
HAVE_PCAP    := $(shell printf '#include <pcap/pcap.h>\nint main(void){return 0;}\n' | \
                 $(CC) -x c - -o /dev/null -lpcap >/dev/null 2>&1 && echo 1)
endif

ifeq ($(HAVE_OPENSSL),1)
CFLAGS  += -DHAVE_OPENSSL
LDLIBS  += -lssl -lcrypto
endif
ifeq ($(HAVE_PCAP),1)
CFLAGS  += -DHAVE_PCAP
LDLIBS  += -lpcap
endif
LDLIBS  += -lresolv -lm

.PHONY: all clean test check install uninstall info deb

all: $(BIN)

$(BIN): $(OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(OBJ) -o $@ $(LDFLAGS) $(LDLIBS)
	@echo "Built $@ (OpenSSL=$(if $(filter 1,$(HAVE_OPENSSL)),yes,no) libpcap=$(if $(filter 1,$(HAVE_PCAP)),yes,no))"

# The data directory is baked into the binary, so a change of DATADIR (for
# example 'make install PREFIX=/opt/cybersift') must rebuild every object.
DATADIR_STAMP := build/.datadir

$(DATADIR_STAMP): FORCE
	@mkdir -p $(dir $@)
	@printf '%s\n' '$(DATADIR)' | cmp -s - $@ || printf '%s\n' '$(DATADIR)' > $@

build/obj/%.o: src/%.c $(DATADIR_STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

info:
	@echo "CC=$(CC)"
	@echo "OpenSSL support: $(if $(filter 1,$(HAVE_OPENSSL)),yes,no)"
	@echo "libpcap support: $(if $(filter 1,$(HAVE_PCAP)),yes,no)"

# ---------------- tests ----------------
TEST_SRC := $(wildcard tests/*.c)
TEST_BIN := $(patsubst tests/%.c,build/tests/%,$(TEST_SRC))

build/tests/%: tests/%.c $(LIB_OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $< $(LIB_OBJ) -o $@ $(LDFLAGS) $(LDLIBS)

test check: $(BIN) $(TEST_BIN)
	@set -e; for t in $(TEST_BIN); do echo "== $$t"; ./$$t; done
	@echo "== CLI smoke tests"
	@sh tests/run_cli_tests.sh ./$(BIN)

# ---------------- install ----------------
install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/cybersift
	@for a in $(ALIASES); do \
		ln -sf cybersift $(DESTDIR)$(BINDIR)/$$a; \
	done
	install -d $(DESTDIR)$(DATADIR)
	install -m 0644 data/advisories.tsv $(DESTDIR)$(DATADIR)/advisories.tsv

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/cybersift $(DESTDIR)$(BINDIR)/cyberShift \
	      $(DESTDIR)$(BINDIR)/cybershift
	rm -rf $(DESTDIR)$(DATADIR)

clean:
	rm -rf build

# ---------------- Debian package ----------------
VERSION  := $(shell sed -n 's/^#define CS_VERSION "\(.*\)"/\1/p' include/cybersift.h)
DEB_ARCH ?= $(shell dpkg --print-architecture 2>/dev/null || echo amd64)
DEB      := build/cybershift_$(VERSION)_$(DEB_ARCH).deb
DEB_DEPS := libc6 (>= 2.35)
ifeq ($(HAVE_OPENSSL),1)
DEB_DEPS += , libssl3 | libssl3t64
endif
ifeq ($(HAVE_PCAP),1)
DEB_DEPS += , libpcap0.8 | libpcap0.8t64
endif

deb: $(BIN)
	@rm -rf build/deb
	@install -d build/deb/DEBIAN build/deb/usr/bin \
	            build/deb/usr/share/cybersift build/deb/usr/share/doc/cybersift
	@install -m 0755 $(BIN) build/deb/usr/bin/cybersift
	@ln -sf cybersift build/deb/usr/bin/cyberShift
	@ln -sf cybersift build/deb/usr/bin/cybershift
	@install -m 0644 data/advisories.tsv build/deb/usr/share/cybersift/advisories.tsv
	@install -m 0644 LICENSE build/deb/usr/share/doc/cybersift/copyright
	@printf '%s\n' \
	  'Package: cybershift' \
	  'Version: $(VERSION)' \
	  'Section: utils' \
	  'Priority: optional' \
	  'Architecture: $(DEB_ARCH)' \
	  'Depends: $(DEB_DEPS)' \
	  'Maintainer: CyberSift contributors <MentorXZE@users.noreply.github.com>' \
	  'Homepage: https://github.com/MentorXZE/MatrixCyber-9' \
	  'Description: Linux security toolkit for authorized assessments' \
	  ' Network, host hardening, vulnerability, password, file integrity,' \
	  ' web and authentication-log checks in one command-line tool.' \
	  > build/deb/DEBIAN/control
	@dpkg-deb --root-owner-group --build build/deb $(DEB)
	@echo "Built $(DEB)"

FORCE:
