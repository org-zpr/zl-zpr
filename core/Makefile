# The repository root, derived from this Makefile's location (not from git,
# so a source tarball builds too). The whole repository is one Cargo
# workspace with one target/ directory there.
REPO_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)

# Core's crates. Every cargo command names them, because a bare cargo
# command here would build or test the whole workspace.
CORE_CRATES := -p admin-api -p ph -p ph-cli -p libnode2 -p ph-fuzz

info:
	@echo 
	@echo Welcome to ZPR core
	@echo ===================
	@echo 
	@echo Build your own adventure:
	@echo "  make           - build everything!"
	@echo "  make test      - run all unit tests!"
	@echo "  make clean     - clean everything!"
	@echo "  make diagrams  - build PlantUML diagrams"
	@echo "  make integration-test-docker - run integration-test/ in Docker (no host sudo needed)"
	@echo 
	@echo The resulting binaries are found in \`$(REPO_ROOT)/target/debug\`.
	@echo
	@echo \>_
	@echo

help: info

all: 
	cargo build $(CORE_CRATES) && cargo build -p libnode2 --all-features

test:
	cargo test $(CORE_CRATES)

clean:
	cargo clean $(CORE_CRATES)
	rm -rf diagrams/output


diagrams:
	$(MAKE) -C diagrams


zpr-crate-related:
	$(MAKE) -C libnode2
	$(MAKE) -C adapter/ph


# The integration tests need root for network namespaces; this runs them as
# root inside a Docker container instead.  See integration-test/Makefile.
integration-test-docker:
	$(MAKE) -C integration-test docker-test


.PHONY: info help all test clean diagrams zpr-crate-related integration-test-docker

.DEFAULT_GOAL := all
