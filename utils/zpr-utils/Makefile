
.PHONY: all build test clean check

all: build

build:
	cargo build --all-targets

test:
	cargo test --verbose

check:
	cargo fmt --check && cargo rustc --lib -- -D warnings

# Only this crate's artifacts: the target/ directory is the whole workspace's.
clean:
	cargo clean -p zpr-utils

.DEFAULT_GOAL := all
