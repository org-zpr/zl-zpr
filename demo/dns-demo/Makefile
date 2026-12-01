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
COREDNS_REF_FILE := $(REPO_ROOT)/coredns.ref
COREDNS_REF := $(shell cat "$(COREDNS_REF_FILE)")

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
	@# $(shell) strips trailing newlines, so the raw file must also equal
	@# the sha byte for byte, with or without one trailing newline: the
	@# rule zpr-dev build applies.
	@printf '%s\n' "$(COREDNS_REF)" | grep -qxE '[0-9a-f]{40}' && \
	{ printf '%s\n' "$(COREDNS_REF)" | cmp -s - "$(COREDNS_REF_FILE)" || \
	  printf '%s' "$(COREDNS_REF)" | cmp -s - "$(COREDNS_REF_FILE)"; } || { \
		echo "coredns.ref must hold exactly one line of 40 lowercase hex characters" >&2; \
		exit 1; \
	}
	@# A commit object, not an annotated tag's id: zpr-dev build records the
	@# pin as the commit built, so both entry points refuse anything else.
	@test "$$(git -C "$(COREDNS_DIR)" cat-file -t "$(COREDNS_REF)" 2>/dev/null)" = commit || { \
		echo "coredns.ref names $(COREDNS_REF), which is not a commit in $(COREDNS_DIR) (fetch it there first)" >&2; \
		exit 1; \
	}
	mkdir -p bin "$(TARGET_DIR)"
	@# A scratch worktree per run, under the gitignored target/, so
	@# concurrent runs never share one. It is removed however the build
	@# ends, interrupted included (an INT or TERM exits through the EXIT
	@# trap); when `worktree add` itself failed it is still the empty
	@# directory mktemp made.
	set -e; \
	src=$$(mktemp -d "$(TARGET_DIR)/coredns-src.XXXXXX"); \
	trap 'git -C "$(COREDNS_DIR)" worktree remove --force "$$src" || rmdir "$$src"' EXIT; \
	trap 'exit 1' INT TERM; \
	git -C "$(COREDNS_DIR)" worktree add --detach "$$src" "$(COREDNS_REF)"; \
	$(MAKE) -C "$$src" build; \
	cp "$$src/bin/coredns" bin/

clean:
	rm -rf bin
