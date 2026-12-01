
.PHONY: all build test clean check bench

all: build

build:
	cargo build --all-targets -F all

test:
	cargo test --verbose -F policy,vsapi,rcu-crossbeam-epoch

check:
	cargo fmt --check && cargo rustc --lib -- -D warnings

# Only this crate's artifacts: the target/ directory is the whole workspace's.
clean:
	cargo clean -p zpr

bench: 
	cargo bench --features vsapi,rcu-aarc


.DEFAULT_GOAL := all
