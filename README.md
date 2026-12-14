# BinForge

**BinForge** is a high-performance, embedded binary database engine written in Rust with first-class Python bindings (`PyO3`). It combines a compact binary container format (`.bfrg`) with schema-driven **Struct Mode**, Zstd compression, AES-256-GCM encryption, SHA-256 integrity checks, in-place capacity slots, and parallel zero-copy `mmap` reads powered by `rayon`.

## Key Features

- **Schema-Driven Struct Mode**: Replaces repetitive string keys with dynamic numeric field indices (`u8`, `u16`, `u32`, `u64`) and stores plain fields inline without per-field metadata overhead. Supports `field_capacity` reservation and automatic schema width migration.
- **Rust `#[derive(Struct)]` Macro**: Serialize and deserialize native Rust structs directly with container and field-level attributes (`#[binforge(field_capacity = 255)]`, `#[binforge(compress, encrypt, hash, capacity = 64)]`).
- **Parallel Zero-Copy `mmap` Reads**: Map archives read-only into virtual memory (`open_mmap`) and decode individual keys (`get`) or entire databases (`get_all`, `get_many`) across all CPU cores via `rayon`.
- **In-Place Updates**: Pre-allocate byte slots (`capacity`) to update records or structures in place without shifting trailing data on disk.
- **Built-in Security & Compression**: Per-entry, per-field, or global TOC Zstd compression, AES-256-GCM authenticated encryption, and SHA-256 verification.
- **Virtual Filesystem**: Store, verify, and extract individual files and nested directory trees (`set_file`, `set_dir`, `extract_dir`).
- **Language Server (LSP)**: Standalone `binforge-lsp` binary for Zed/VS Code integration — inspect, decrypt, and validate `.bfrg` archives with schema-aware tooling.
- **Zed Editor Extension**: Native `.bfrg-view` syntax highlighting, slash-command archive inspection (`/binforge`), and auto-downloadable LSP binary.

## Quick Start

### Rust

Add `binforge` to your `Cargo.toml`:

```toml
[dependencies]
binforge = "1.0.5"
```

```rust
use binforge::{BinForge, EntryOptions, HeadFlags, RegisterStructExt, Struct};

#[derive(Struct, Debug, PartialEq)]
#[binforge(field_capacity = 255)]
struct Player {
    id: u32,
    #[binforge(capacity = 64)]
    name: String,
    hp: i32,
}

fn main() -> binforge::BFResult<()> {
    let mut db = BinForge::create_file("save.bfrg", HeadFlags::default(), None)?;
    db.register_type::<Player>()?;

    db.set_typed(
        "player_1",
        Player { id: 1, name: "Arthur".into(), hp: 100 },
        EntryOptions::new().hash(),
    )?;
    db.flush()?;

    // Zero-copy memory-mapped parallel read
    let mut ro = BinForge::open_mmap("save.bfrg", None)?;
    let player: Player = ro.get("player_1")?;
    let all = ro.get_all()?;

    println!("Loaded {player:?} (total records: {})", all.len());
    Ok(())
}
```

### Python

Install via `uv` or `pip`:

```bash
uv add --prerelease allow binforge
```

```python
from dataclasses import dataclass
from binforge import BinForge, Record

@dataclass
class Player:
    id: int
    name: str
    hp: int

with BinForge.create("save.bfrg", struct_mode=True) as db:
    db.register_struct(Player, field_capacity=255)
    db["player_1"] = Record(Player(id=1, name="Arthur", hp=100)).hash()

with BinForge.open_mmap("save.bfrg") as ro:
    assert ro.verify_struct("player_1")
    all_records = ro.get_all()  # Parallel zero-copy read via rayon
    print(all_records["player_1"])
```

## Editor Integration

### Zed Editor (Recommended)

1. Install the **BinForge** extension from the Zed extensions marketplace, or build from source:
   ```bash
   cd zed-extension && cargo build --target wasm32-wasip1 --release
   ```

2. Open any `.bfrg` or `.bfrg-view` file — enjoy syntax highlighting and Tree-sitter parsing.

3. Run the slash command to inspect archives interactively:
   ```
   /binforge path/to/archive.bfrg [--table] [--key <hex>]
   ```
   - `--table` — full CSV-style records table
   - `--key <hex>` — 64-char AES-256-GCM key for encrypted archives

4. The extension auto-downloads the matching `binforge-lsp` binary from GitHub Releases on first use.

### Language Server (LSP)

The standalone `binforge-lsp` binary implements the Language Server Protocol for any LSP-compatible editor (VS Code, Neovim, Helix, etc.):

```bash
# Build
cargo build --package binforge-lsp --release

# CLI inspection (no editor needed)
binforge-lsp inspect archive.bfrg [--mode kv|table] [--key <hex>] [--out file.bfrg-view] [--open]
```

## Documentation & Reference

- [English Documentation (Rust & Python)](english_documentation.md)
- [Документация на русском (Rust & Python)](russian_documentation.md)
- [Commands, Examples & CI Reference](commands_examples_reference.md)

## Project Structure

```
binforge/
├── core/              # Core Rust engine (binforge crate)
├── derive/            # #[derive(Struct)] procedural macro
├── lsp/               # Language Server (binforge-lsp binary)
├── python/            # PyO3 Python bindings (binforge-py)
├── zed-extension/     # Zed Editor extension (WASM)
├── examples/          # Rust examples
├── python/examples/   # Python examples
└── python/bench_json.py  # Performance benchmark vs JSON
```

## Performance Highlights

| Operation | JSON | BinForge (Struct) | Speedup |
|-----------|------|-------------------|---------|
| Point writes (100) | 2.2 s | 15 ms | **146×** |
| Point reads (100, mmap) | 1.1 s | 1.8 ms | **600×** |
| Full DB read (parallel mmap) | 11 ms | 7 ms | **1.5×** |
| Disk size (5K records) | 828 KB | 512 KB | **38% smaller** |

*Benchmarks on 5,000 records with typed integers, median of 3 runs, `--release` build.*

## License

This project is licensed under the [MIT License](LICENSE).