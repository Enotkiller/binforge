# Commands & Examples Reference

This file contains all commands for building, linting, testing, benchmarking, and running examples across both the Rust core and Python bindings.

## Workspace Build, Lint & Tests

```bash
# Run strict Clippy across all workspace members (core, derive, python)
cargo clippy --workspace --all-targets -- -D warnings

# Run all Rust unit and integration tests
cargo test --workspace

# Run Rust tests with internal debug logging enabled
RUST_LOG=binforge=debug cargo test --workspace -- --nocapture

# Build and install the Python native extension into the active uv environment
cd python && uvx maturin develop --release

# Build a standalone release Python wheel
cd python && uvx maturin build --release

# Run the Python pytest suite
cd python && uv run --with pytest pytest -v

# Run the full CI pipeline via just (clippy + Rust tests + Python build + pytest)
just ci

# Clean all Rust and Python build artifacts
just clean
```

## Rust Examples & Benchmarks

```bash
# 1. Basic key-value storage, global TOC compression/encryption/sealing, Zstd, AES-256-GCM, and set_many
cargo run --package binforge --example basic_usage

# 2. Struct Mode with #[derive(Struct)], field_capacity, per-field options, and parallel get_all
cargo run --package binforge --example struct_and_field_options

# 3. Storing, verifying, extracting, and compacting files and directory trees
cargo run --package binforge --example files_and_dirs

# 4. Rust core performance & disk-size benchmark (always run with --release)
cargo run --release --package binforge --example bench_core
```

## Python Examples & Benchmarks

```bash
# 1. Basic Python dictionary-like API, Record options, global TOC sealing, and mmap reads
cd python && uv run python examples/basic_usage.py

# 2. Struct Mode with @dataclass, Field[T], field_capacity, and parallel get_all
cd python && uv run python examples/struct_and_field_options.py

# 3. Packing, verifying, and extracting files and directories in Python
cd python && uv run python examples/files_and_dirs.py

# 4. Configuration format comparison (JSON vs Struct Mode vs compact_ints)
cd python && uv run python examples/config_comparison.py

# 5. Performance & disk-size benchmark (build extension with --release first)
cd python && uv run python bench_json.py
```