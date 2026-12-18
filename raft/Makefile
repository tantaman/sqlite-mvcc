.PHONY: all ip test test-ip verify
SPOCK ?= spock

all: ip

ip:
	$(MAKE) -C .. lib
	cargo build --release --locked
	cp target/release/raft-node ../build/raft-node
	cp target/release/raft-bucket ../build/raft-bucket

test: all
	cargo test
	node join-test.mjs

test-ip: ip
	cargo test
	TEST_IP=127.0.0.1 node join-test.mjs
	TEST_IP='[::1]' node join-test.mjs

verify:
	$(SPOCK) check --quiet verify
	$(MAKE) -C .. lib
	cargo test
