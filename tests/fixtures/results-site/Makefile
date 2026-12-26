# parcel is the program as it ships. parcel-asan is the same code with AddressSanitizer, for the replay.
CFLAGS = -g -O1 -fno-inline -fno-optimize-sibling-calls -fPIE -Wall -Wextra -Werror
SOURCES = src/parcel.c src/main.c

all: build/parcel build/parcel-asan

build/parcel: $(SOURCES) src/parcel.h
	mkdir -p build
	$(CC) $(CFLAGS) -pie -o $@ $(SOURCES)

build/parcel-asan: $(SOURCES) src/parcel.h
	mkdir -p build
	$(CC) $(CFLAGS) -fsanitize=address -pie -o $@ $(SOURCES)
