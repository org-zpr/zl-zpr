# The ZPL compiler: by default this repository's debug build
# (`cargo build -p zplc` at the root). Set ZPLC to use another.
HERE := $(dir $(lastword $(MAKEFILE_LIST)))
ZPLC ?= $(abspath $(HERE)../../../target/debug/zplc)
KEY := zpr-rsa-key.pem

OBJS := zpt-test.bin2 zpt-test-oidc.bin2

info:
	@echo Makefile to help with compiling the ZPR policies
	@echo from source.
	@echo
	@echo make clean - removes all the .bin policy files
	@echo make all   - recompiles out of date policy files
	@echo
	@echo Uses the repository\'s debug zplc, built by cargo build -p zplc at the root.
	@echo Set ZPLC to use another.
	@echo

all: $(OBJS)

clean:
	rm -f $(OBJS)

%.bin2: %.zpl %.zplc
	$(ZPLC) -k $(KEY) --outfmt v2 $<

rebuild: clean all

.PHONY: all clean rebuild

.DEFAULT_GOAL: info
