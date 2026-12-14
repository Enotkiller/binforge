# Cross-platform justfile for BinForge
# Works on Linux, macOS, and Windows (with Git Bash / WSL / MSYS2)
# For native Windows cmd.exe, use the .bat equivalents or run via `just --shell cmd.exe`

set shell := ["sh", "-cu"]

# Default target runs full CI pipeline
default: ci

# =============================================================================
# Linting & Formatting
# =============================================================================

lint: clippy-all fmt-check

clippy-all:
	cargo clippy --workspace --all-targets -- -D warnings

fmt:
	cargo fmt --all

fmt-check:
	cargo fmt --all -- --check

# =============================================================================
# Testing
# =============================================================================

test-core:
	cargo test --workspace

test-py: build-py
	cd python && uv run --with pytest pytest -v

test-all: test-core test-py

# Run tests with debug logging
test-debug:
	RUST_LOG=binforge=debug cargo test --workspace -- --nocapture

# =============================================================================
# Building
# =============================================================================

build-release:
	cargo build --workspace --release

build-py:
	cd python && uvx maturin develop --release && uvx maturin build --release

# Build only the LSP binary
build-lsp:
	cargo build --package binforge-lsp --release

# Build Zed extension (WASM)
build-zed:
	cd zed-extension && cargo build --target wasm32-wasip1 --release

# =============================================================================
# Examples & Benchmarks
# =============================================================================

examples: examples-rust examples-py

examples-rust:
	cargo run --package binforge --example basic_usage
	cargo run --package binforge --example struct_and_field_options
	cargo run --package binforge --example files_and_dirs

examples-py: build-py
	cd python && uv run python examples/basic_usage.py
	cd python && uv run python examples/struct_and_field_options.py
	cd python && uv run python examples/files_and_dirs.py
	cd python && uv run python examples/config_comparison.py

# Core Rust benchmark (always run with --release)
bench-core:
	cargo run --release --package binforge --example bench_core

# Python benchmark (builds extension first)
bench-py: build-py
	cd python && uv run python bench_json.py

# =============================================================================
# CI & Quality Gates
# =============================================================================

ci: clippy-all fmt-check test-core test-py

# Strict CI for PRs (adds bench to catch perf regressions)
ci-full: ci bench-core bench-py

# =============================================================================
# Documentation
# =============================================================================

doc:
	cargo doc --workspace --no-deps --open

doc-private:
	cargo doc --workspace --no-deps --document-private-items --open

# =============================================================================
# Cleanup
# =============================================================================

clean:
	cargo clean
	rm -rf python/target python/.pytest_cache
	rm -rf zed-extension/target

# Deep clean including cargo registry cache
clean-all: clean
	cargo clean --all-targets
	rm -rf ~/.cargo/registry/cache
	rm -rf ~/.cargo/git

# =============================================================================
# Release Helpers
# =============================================================================

# Bump version in Cargo.toml files (usage: just version 1.0.2)
version:
	@echo "Usage: just version <new_version>"
	@echo "Example: just version 1.0.2"

# Check for outdated dependencies
outdated:
	cargo outdated --workspace --exit-code 1 || true

# Security audit
audit:
	cargo audit --workspace || true