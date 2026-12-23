# SPDX-License-Identifier: GPL-2.0-or-later
CC ?= cc
CFLAGS ?= -O2 -g
# override: a CFLAGS given on the command line keeps the standard and warnings.
override CFLAGS += -std=c11 -Wall -Wextra -Wpedantic
PREFIX ?= /usr/local
MANDIR ?= $(PREFIX)/share/man

namei-acl: src/namei-acl.c
	$(CC) $(CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ $< $(LDLIBS)

check: namei-acl
	tests/run.sh

install: namei-acl
	install -Dm755 namei-acl $(DESTDIR)$(PREFIX)/bin/namei-acl
	install -Dm644 namei-acl.1 $(DESTDIR)$(MANDIR)/man1/namei-acl.1

clean:
	rm -f namei-acl

.PHONY: check install clean
