SHELL := /usr/bin/env bash
PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: all vectors rust cpp blackberry fridge web test interop run-relay clean

all: vectors rust cpp blackberry fridge

vectors:
	node spec/generate_vectors.mjs

rust:
	cd rust && RUSTFLAGS="-D warnings" cargo build --release --workspace
	cd rust && RUSTFLAGS="-D warnings" cargo build --release --target wasm32-unknown-unknown -p velvetlock-wasm

cpp:
	mkdir -p cpp/build && cd cpp/build && cmake .. && $(MAKE) -j

blackberry:
	./blackberry2006/build.sh

fridge:
	$(MAKE) -C fridge/c-embedded

test: all
	cd rust && RUSTFLAGS="-D warnings" cargo test --workspace
	./cpp/build/velvetlock-cpp-test
	java -jar blackberry2006/build/velvetlock-bb2006.jar selftest
	./fridge/c-embedded/velvetlock-fridge selftest
	node web/test_crypto.mjs
	python3 python/velvetlock.py selftest

interop: all
	node tests/interop.mjs

run-relay: rust
	./rust/target/release/velvetlock-relay --tcp-port 7777 --ws-port 8080 --web-dir web --fridge-dir fridge

clean:
	rm -rf rust/target cpp/build blackberry2006/build
	$(MAKE) -C fridge/c-embedded clean
