.PHONY: run test check stop backup report build

build:
	cargo build --release

run: build
	bash start_all.sh

test:
	cargo test

check:
	bash checks.sh

stop:
	bash stop_all.sh

backup:
	cargo run --quiet -- backup

report:
	cargo run --quiet -- report
