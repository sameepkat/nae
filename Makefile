CC = clang++
VERSION := $(shell tr -d '[:space:]' < VERSION)
CFLAGS = -Wall -Werror -std=c++20 -DNAE_VERSION=\"$(VERSION)\"
LDFLAGS = -lssl -lcrypto -lnghttp2 -lz -lbrotlienc -lbrotlicommon
PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin
MANDIR = $(PREFIX)/share/man/man1
SOURCES = src/server.cpp src/http_utils.cpp src/request_handler.cpp src/route_handler.cpp src/file_server.cpp src/config.cpp src/proxy.cpp src/tls.cpp src/auto_tls.cpp src/http2.cpp src/compress.cpp src/middleware.cpp src/acme.cpp utils/files_util.cpp
OBJECTS = $(SOURCES:.cpp=.o)
EXECUTABLE = nae
MANPAGE = man/nae.1

all: $(EXECUTABLE)

$(EXECUTABLE): $(OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

%.o: %.cpp
	$(CC) $(CFLAGS) -c $< -o $@

deb:
	./scripts/build-deb.sh

static:
	./scripts/build-static.sh

install: $(EXECUTABLE)
	install -d $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR)
	install -m 755 $(EXECUTABLE) $(DESTDIR)$(BINDIR)/$(EXECUTABLE)
	install -m 644 $(MANPAGE) $(DESTDIR)$(MANDIR)/nae.1

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(EXECUTABLE) $(DESTDIR)$(MANDIR)/nae.1

clean:
	rm -f $(OBJECTS) $(EXECUTABLE)

.PHONY: all deb static install uninstall clean
