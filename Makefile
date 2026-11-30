# CyberSift - Advanced Linux Security Toolkit
# SPDX-License-Identifier: MIT

CC       ?= gcc
PREFIX   ?= /usr/local
BINDIR   ?= $(PREFIX)/bin
DATADIR  ?= $(PREFIX)/share/cybersift
DESTDIR  ?=

CFLAGS   ?= -O2 -g
CFLAGS   += -std=c11 -D_GNU_SOURCE -Wall -Wextra -Wpedantic -Wshadow \
            -Wformat=2 -Wstrict-prototypes -Iinclude -Isrc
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

.PHONY: all clean test check install uninstall info

all: $(BIN)

$(BIN): $(OBJ)
	@mkdir -p $(dir $@)
	$(CC) $(OBJ) -o $@ $(LDFLAGS) $(LDLIBS)
	@echo "Built $@ (OpenSSL=$(if $(filter 1,$(HAVE_OPENSSL)),yes,no) libpcap=$(if $(filter 1,$(HAVE_PCAP)),yes,no))"

build/obj/%.o: src/%.c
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

FORCE:
