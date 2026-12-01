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
# zl-zpr-coredns checkout next to it by default. It is built at the commit the
# root coredns.ref pins, in a temporary detached worktree of that checkout --
# the same mechanism `zpr-dev build` uses -- so the checkout's own branch and
# working tree are never touched. The checkout must already have the commit
# (nothing here fetches).

# The repository root, derived from this Makefile's location (not from git,
# so a source tarball builds too).
REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/../..)
TARGET_DIR := $(REPO_ROOT)/target
COREDNS_DIR ?= $(REPO_ROOT)/../zl-zpr-coredns
COREDNS_REF := $(shell cat "$(REPO_ROOT)/coredns.ref")
# Scratch worktree for the CoreDNS build, under the gitignored target/.
COREDNS_SRC := $(TARGET_DIR)/coredns-src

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
	@printf '%s\n' "$(COREDNS_REF)" | grep -qxE '[0-9a-f]{40}' || { \
		echo "coredns.ref must hold exactly one line of 40 lowercase hex characters" >&2; \
		exit 1; \
	}
	mkdir -p bin
	rm -rf "$(COREDNS_SRC)"
	git -C "$(COREDNS_DIR)" worktree prune
	git -C "$(COREDNS_DIR)" worktree add --detach "$(COREDNS_SRC)" "$(COREDNS_REF)"
	$(MAKE) -C "$(COREDNS_SRC)" build
	cp "$(COREDNS_SRC)/bin/coredns" bin/
	git -C "$(COREDNS_DIR)" worktree remove --force "$(COREDNS_SRC)"

clean:
	rm -rf bin
