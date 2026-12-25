CC ?= gcc
CFLAGS = -Wall -O0 -g -Wno-format

emu_scenet: tools/emu_scenet.c
	$(CC) $(CFLAGS) -o $@ $< -lpthread

clean:
	rm -f emu_scenet

.PHONY: clean
