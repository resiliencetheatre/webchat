CC ?= cc
PKG_CONFIG ?= pkg-config
DEP_CPPFLAGS = $(shell $(PKG_CONFIG) --cflags sqlite3 openssl libmicrohttpd 2>/dev/null)
CFLAGS ?= -O2 -g
CFLAGS += -std=c11 -Wall -Wextra -Wpedantic
LDLIBS += -lmicrohttpd -lsqlite3 -lcrypto

all: webchat
webchat: chat.c build/assets.h
	$(CC) $(CPPFLAGS) $(DEP_CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ chat.c $(LDLIBS)
build/assets.h: web/index.html web/chat.css web/chat.js tools/embed.sh
	mkdir -p build
	sh tools/embed.sh > $@.tmp
	mv $@.tmp $@
test: webchat
	python3 tests/e2e.py $(TEST_ARGS)
check: check-core test
clean:
	rm -f webchat build/assets.h build/assets.h.tmp build/test_core build/webchat-aarch64
.PHONY: all test check clean

build/test_core: tests/core.c chat.c build/assets.h
	$(CC) $(CPPFLAGS) $(DEP_CPPFLAGS) $(CFLAGS) $(LDFLAGS) -o $@ tests/core.c $(LDLIBS)
check-core: build/test_core
	./build/test_core
.PHONY: check-core
