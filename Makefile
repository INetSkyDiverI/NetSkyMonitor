CC ?= gcc
# Build flags
CFLAGS ?= -O2 -Wall -Wextra -std=c11
# Optional strict build (treat warnings as errors): make WERROR=1
ifeq ($(WERROR),1)
  CFLAGS += -Werror
endif
CFLAGS += -D_DEFAULT_SOURCE
CFLAGS += -Iinclude

# Generate and include header dependencies so incremental builds can't
# accidentally mix object files compiled against different struct layouts.
CFLAGS += -MMD -MP

LDFLAGS += -lpthread

# Optional dependencies
# - libpcap (packet capture)
# - libmaxminddb (GeoIP lookup)
# - ncursesw (TUI)
#
# The project should still build (with reduced functionality) when these
# libraries are not installed.

HAVE_PCAP := $(shell echo "#include <pcap/pcap.h>" | $(CC) -E - >/dev/null 2>&1 && echo 1 || echo 0)
HAVE_MAXMIND := $(shell echo "#include <maxminddb.h>" | $(CC) -E - >/dev/null 2>&1 && echo 1 || echo 0)
HAVE_NCURSES := $(shell (echo "#include <ncurses.h>" | $(CC) -E - >/dev/null 2>&1 || echo "#include <ncursesw/ncurses.h>" | $(CC) -E - >/dev/null 2>&1) && echo 1 || echo 0)

# Build all C sources except legacy/unused modules.
# NOTE: geo.c is the canonical GeoIP implementation. The older geolite.c module
# is kept for reference but is not part of the build to avoid ABI/definition
# drift (it used an older location_info_t type).
#
# IMPORTANT: *_stub.c files must NOT be compiled alongside the real
# implementations, otherwise the linker will fail with "multiple definition"
# errors. We therefore exclude stubs from the default source list and add them
# back only when an optional dependency is missing.
SRC := $(wildcard src/*.c)
SRC := $(filter-out src/geolite.c src/capture_stub.c src/geo_stub.c src/ui_stub.c, $(SRC))

# Swap in stubs if optional headers are missing.
ifeq ($(HAVE_PCAP),1)
  CFLAGS += -DHAVE_PCAP
  LDFLAGS += -lpcap
else
  SRC := $(filter-out src/capture.c, $(SRC))
  SRC += src/capture_stub.c
endif

ifeq ($(HAVE_MAXMIND),1)
  CFLAGS += -DHAVE_MAXMIND
  LDFLAGS += -lmaxminddb
else
  SRC := $(filter-out src/geo.c, $(SRC))
  SRC += src/geo_stub.c
endif

ifeq ($(HAVE_NCURSES),1)
  CFLAGS += -DHAVE_NCURSES
  LDFLAGS += -lncursesw
else
  SRC := $(filter-out src/ui.c, $(SRC))
  SRC += src/ui_stub.c
endif

OBJ := $(SRC:.c=.o)
DEP := $(OBJ:.o=.d)

BIN := netskymonitor

all: $(BIN)

$(BIN): $(OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS)

clean:
	rm -f $(OBJ) $(DEP) $(BIN)

-include $(DEP)

.PHONY: all clean

# Explicit, collector-only installation. Never start or enable a unit here.
.PHONY: install-service
install-service: $(BIN)
	install -D -m 0755 $(BIN) $(DESTDIR)/usr/local/libexec/netskymonitor
	install -D -m 0644 packaging/systemd/netskymonitor.service $(DESTDIR)/etc/systemd/system/netskymonitor.service
	@if test -f GeoLite2-City.mmdb; then install -D -m 0644 GeoLite2-City.mmdb $(DESTDIR)/usr/local/share/netskymonitor/GeoLite2-City.mmdb; fi
