# Build and test the whole repository: the one Cargo workspace (Cargo.toml)
# plus each component's non-cargo steps. Every binary lands in target/.
#
#   make          - same as `make build`
#   make build    - debug build of every crate, plus ph and ph-cli with the
#                   release-ph profile (panic=abort, target/release-ph/)
#   make test     - every crate's tests, then the non-cargo tests
#   make pregen   - recompile the visa service's checked-in test policies
#                   with this tree's zplc

ZPLC := $(CURDIR)/target/debug/zplc

# Scratch copy of the visa service's test fixtures that `make test` compiles
# with this tree's zplc. A copy, because a compiled policy records its
# compile time, host and user: recompiling in place would change tracked
# files on every test run.
TEST_PREGEN := $(CURDIR)/target/vs-pregen

.PHONY: all build test pregen zplc

all: build

# Debug build of the workspace, and the release-ph profile that ph and ph-cli
# ship with (the only crates built with panic=abort).
build:
	cargo build --workspace
	cargo build -p ph -p ph-cli --profile release-ph

# Unit and integration tests of every crate, then the steps cargo does not
# run: the visa service's Go dashboard tests and its zpt and vs-admin
# scripts, the zpt ones against policies freshly compiled by this tree's zplc.
test: zplc
	cargo test --workspace
	rm -rf "$(TEST_PREGEN)"
	cp -r visaservice/integration-test/pregen "$(TEST_PREGEN)"
	rm -f "$(TEST_PREGEN)"/*.bin2
	$(MAKE) -C "$(TEST_PREGEN)" all ZPLC="$(ZPLC)"
	PREGEN="$(TEST_PREGEN)" $(MAKE) -C visaservice test-go test-integration

# Recompile the visa service's checked-in integration-test policies in place
# with this tree's zplc, after a policy or compiler change. Each compiled
# policy records the compile host and user (`zpdump` shows them): check that
# metadata before committing the result to this public repository.
pregen: zplc
	$(MAKE) -C visaservice pregen ZPLC="$(ZPLC)"

# The ZPL compiler that test and pregen use.
zplc:
	cargo build -p zplc
