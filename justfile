py_dir := `uv run --directory bindings/python python -c "import sys; print(sys.base_prefix)"`

# Run clippy across the entire Rust workspace
clippy:
    cargo clippy --workspace --all-targets

# Run Rust and Python tests
test: py-setup
    PATH="{{py_dir}}:$PATH" cargo test --workspace
    uv run --directory bindings/python python -m unittest discover -s tests

# Run Rust and Python benchmarks (uses `py-setup` first)
bench: py-setup
    cargo bench -p binforge
    uv run --directory bindings/python benches/compare.py

# Create Python venv (via uv) and build/install the binforge extension
py-setup: gen-pyi
    uv sync --directory bindings/python
    uvx --from "maturin>=1.8,<2.0" maturin develop --release --manifest-path bindings/python/Cargo.toml

# Generate .pyi stubs for Python bindings
gen-pyi:
    PATH="{{py_dir}}:$PATH" cargo run -p binforge-python --features stub-gen --bin stub_gen
