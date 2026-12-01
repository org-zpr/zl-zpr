# Build the binaries dns-demo needs and copy them into bin/.
#
#   make
#   make COREDNS_DIR=/path/to/zl-zpr-coredns
#
# The ZPR binaries are built from this repository's Cargo workspace: `ph`
# with the `release-ph` profile (panic=abort, output in target/release-ph/),
# everything else with the release profile (target/release/).
#
# CoreDNS with the zpr plugin lives outside this repository, in a
# zl-zpr-coredns checkout next to it by default.
# TODO(org-zpr/zl-zipline#311): build it at the revision pinned in coredns.ref.

# The repository root, derived from this Makefile's location (not from git,
# so a source tarball builds too).
REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
TARGET_DIR := $(REPO_ROOT)/target
COREDNS_DIR ?= $(REPO_ROOT)/../zl-zpr-coredns

.PHONY: all ph visaservice compiler coredns clean

all: ph visaservice compiler coredns

# The Zode binary, built with the panic=abort profile.
ph:
	mkdir -p bin
	cd "$(REPO_ROOT)" && cargo build -p ph --profile release-ph
	cp "$(TARGET_DIR)/release-ph/ph" bin/

# The visa service, its admin CLI and the API key tool.
visaservice:
	mkdir -p bin
	cd "$(REPO_ROOT)" && cargo build --release -p vs -p vs-admin
	cp "$(TARGET_DIR)/release/vs" \
		"$(TARGET_DIR)/release/vs-admin" \
		"$(TARGET_DIR)/release/vsapikey" bin/

# The ZPL compiler and the policy dumper.
compiler:
	mkdir -p bin
	cd "$(REPO_ROOT)" && cargo build --release -p zplc
	cp "$(TARGET_DIR)/release/zplc" \
		"$(TARGET_DIR)/release/zpdump" bin/

# CoreDNS with the zpr plugin compiled in (a Go build in its own checkout).
coredns:
	@test -d "$(COREDNS_DIR)" || { \
		echo "COREDNS_DIR=$(COREDNS_DIR) is not a zl-zpr-coredns checkout" >&2; \
		exit 1; \
	}
	mkdir -p bin
	cd "$(COREDNS_DIR)" && $(MAKE) build
	cp "$(COREDNS_DIR)/bin/coredns" bin/

clean:
	rm -rf bin
