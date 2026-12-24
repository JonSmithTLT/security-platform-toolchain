# badge is the program as it ships, with its symbols. badge-asan is the same code with AddressSanitizer and
# without line numbers, so a crash report gives addresses. The stripped copies are what is left without symbols.
CFLAGS = -O1 -fno-inline -fno-optimize-sibling-calls -fPIE -Wall -Wextra -Werror
SOURCES = src/badge.c src/main.c

all: build/badge.stripped build/badge-asan.stripped

build/badge: $(SOURCES) src/badge.h
	mkdir -p build
	$(CC) $(CFLAGS) -g -pie -o $@ $(SOURCES)

build/badge-asan: $(SOURCES) src/badge.h
	mkdir -p build
	$(CC) $(CFLAGS) -fsanitize=address -pie -o $@ $(SOURCES)

%.stripped: %
	strip -o $@ $<
