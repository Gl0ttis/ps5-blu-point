lint:
	ruff check exploit.py poc.py rop.py kaslr_leak.py

test: lint
	$(MAKE) -C tools/qemu_kern test

clean:
	$(MAKE) -C tools/qemu_kern clean

.PHONY: test lint clean
