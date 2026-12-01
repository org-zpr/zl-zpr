RELEASE_DIR := build-release
ARCH := $(shell uname -m)
RELEASE_TGZ := "release-linux-$(ARCH).tar.gz"

# The repository root, derived from this Makefile's location (not from git,
# so a source tarball builds too). The whole repository is one Cargo
# workspace with one target/ directory there.
REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
TARGET_DIR := $(REPO_ROOT)/target

# The visa service's crates. Every cargo command names them, because a bare
# cargo command here would build or test the whole workspace.
VS_CRATES := -p vs -p libeval -p zpt -p vs-admin -p admin-api-types -p zpr-attr-server


all: build-rs build-go

clean:
	rm -rf $(RELEASE_DIR)
	cargo clean $(VS_CRATES)
	$(MAKE) -C zpr-dashboard $@

check:
	cargo fmt --check
	$(MAKE) -C admin-api-types $@
	$(MAKE) -C vs $@
	$(MAKE) -C libeval $@
	$(MAKE) -C vs-admin $@
	$(MAKE) -C zpt $@
	$(MAKE) -C zpr-attr-server $@

build: build-rs build-go

build-rs:
	cargo build --all-targets $(VS_CRATES)

build-go:
	$(MAKE) -C zpr-dashboard build

build-release:
	cargo build -r --all-targets $(VS_CRATES)
	$(MAKE) -C zpr-dashboard build

test: test-rs test-go test-integration

# The Rust unit and integration tests of the visa service's crates.
test-rs:
	cargo test $(VS_CRATES)

# The Go tests of the dashboard.
test-go:
	$(MAKE) -C zpr-dashboard test

# The zpt and vs-admin scripts in integration-test/, against the debug zpt in
# the root target/ directory.
test-integration:
	$(MAKE) -C zpt build
	$(MAKE) -C integration-test

release:
	$(MAKE) clean
	$(MAKE) build-release
	mkdir -p $(RELEASE_DIR)
	./tools/sysinfo > $(RELEASE_DIR)/vs_sysinfo.txt
	cp $(TARGET_DIR)/release/zpt $(RELEASE_DIR)
	cp $(TARGET_DIR)/release/vs $(RELEASE_DIR)
	cp $(TARGET_DIR)/release/vsapikey $(RELEASE_DIR)
	cp $(TARGET_DIR)/release/vs-admin $(RELEASE_DIR)
	cp $(TARGET_DIR)/release/zpr-attr-server $(RELEASE_DIR)
	cp ./zpr-dashboard/bin/zpr-dashboard $(RELEASE_DIR)
	cd $(RELEASE_DIR) && tar zcvf ../$(RELEASE_TGZ) .

# Recompile integration-test/pregen's policies; ZPLC defaults to the debug
# zplc in the root target/ directory.
pregen:
	$(MAKE) -C integration-test/pregen rebuild

sysinfo:
	tools/sysinfo

.PHONY: all clean check build test test-rs test-go test-integration release pregen sysinfo build-rs build-go build-release

.DEFAULT_GOAL := all
