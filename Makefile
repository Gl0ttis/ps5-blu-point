emu_scenet:
	$(MAKE) -C tools/emu

clean:
	$(MAKE) -C tools/emu clean

.PHONY: emu_scenet clean
