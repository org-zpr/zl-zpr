
.PHONY: all build test clean check

all: build

build:
	cargo build --all-targets
	cargo build --features build-lnt

test:
	cargo test --verbose

check:
	cargo fmt --check && cargo rustc --lib -- -D warnings

# Only this crate's artifacts: the target/ directory is the whole workspace's.
clean:
	cargo clean -p libnode2

.DEFAULT_GOAL := all
