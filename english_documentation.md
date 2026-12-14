# BinForge Documentation (Rust & Python)

## Table of Contents
1. [Architecture & Binary Format](#architecture--binary-format)
2. [Storage Modes: Map Mode vs Struct Mode](#storage-modes-map-mode-vs-struct-mode)
3. [Global TOC Compression, Encryption & Sealing](#global-toc-compression-encryption--sealing)
4. [Entry, Field & Typed Primitive Options](#entry-field--typed-primitive-options)
5. [Rust API Guide](#rust-api-guide)
6. [Python API Guide](#python-api-guide)
7. [Parallel Zero-Copy `mmap` Reads](#parallel-zero-copy-mmap-reads)
8. [Language Server (LSP) & Editor Integration](#language-server-lsp--editor-integration)
9. [Zed Editor Extension](#zed-editor-extension)

---

## Architecture & Binary Format

A BinForge archive (`.bfrg`) consists of three contiguous regions:
1. **Header (24–40 bytes)**: Magic bytes (`BFRG`), format version, `HeadFlags` (2 bytes), `table_offset` (8 bytes), `table_size` (8 bytes), plus optional `custom_magic` (4 bytes) and `global_nonce` (12 bytes when `global_encrypt` is enabled).
2. **Data Region**: Packed binary payloads for records, files, directories, and structs. Records with `capacity` include trailing zero-padding to allow in-place updates without shifting subsequent records.
3. **Table of Contents (TOC)**: Stored at `table_offset`. Optionally prefixed with a 32-byte `global_hash` (SHA-256), followed by registered `StructSchema` definitions (when `struct_mode` is enabled) and the key-to-offset `Record` index. The TOC body can be globally compressed with Zstd and encrypted with AES-256-GCM.

---

## Storage Modes: Map Mode vs Struct Mode

### Map Mode (Default)
- Schemaless key-value and nested dictionary storage.
- Every dictionary key is stored as a length-prefixed UTF-8 string alongside a 1-byte `ValueType` tag.
- Best for heterogeneous or dynamic JSON-like documents.

### Struct Mode
- Schema-based storage where field names are registered once in the TOC (`StructSchema`) and replaced inside records by compact numeric field indices.
- **Dynamic Field Index Width**: BinForge automatically picks the smallest integer width capable of indexing the schema's fields:
  - `<= 255` fields → `u8` (1 byte per field index)
  - `<= 65,535` fields → `u16` (2 bytes)
  - `<= 4,294,967,295` fields → `u32` (4 bytes)
  - `> 4,294,967,295` fields → `u64` (8 bytes)
- **Schema `field_capacity`**: You can pre-allocate a larger index width (e.g., `field_capacity = 256` reserves `u16` indices even if the struct initially has 5 fields). If an existing schema is updated with more fields than its current index width supports, BinForge automatically upgrades the width and re-encodes existing records of that schema.
- **Zero-Overhead Inline Fields**: Fields without per-field `compress`, `encrypt`, `hash`, or `capacity` options are written inline immediately after the numeric field index and type tag—omitting the `OptionsMask` and `stored_size` header.

---

## Global TOC Compression, Encryption & Sealing

In addition to per-record options, BinForge supports archive-wide Table of Contents protection and custom file identification via `HeadFlags`:

- **`global_compress`**: Compresses the entire serialized TOC (schemas + key index) with Zstd.
- **`global_encrypt`**: Encrypts the TOC with AES-256-GCM using a fresh 96-bit `global_nonce` stored in the file header on every flush/seal.
- **`has_global_hash`**: Stores a canonical 32-byte SHA-256 digest of the TOC. Calling `seal()` computes the global hash and flushes the archive; calling `verify_global_hash()` verifies TOC integrity upon opening.
- **`custom_magic`**: Embeds a 4-byte application signature (e.g., `b"GAME"` or `b"CFG1"`) in the header, accessible via `custom_magic()`.

---

## Entry, Field & Typed Primitive Options

Options can be applied to top-level records, individual struct fields, or entire struct schemas:

| Option | Rust (`EntryOptions` / `Entry`) | Python (`Record`) | Description |
| :--- | :--- | :--- | :--- |
| **Compress** | `.compress()` | `.compress()` | Compresses payload with Zstd (level 3); stored compressed only if smaller than raw bytes. |
| **Encrypt** | `.encrypt()` | `.encrypt()` | Encrypts payload using AES-256-GCM with a 32-byte key and random 96-bit nonce. |
| **Hash** | `.hash()` | `.hash()` | Computes a SHA-256 digest of the raw payload for integrity verification. |
| **Capacity** | `.with_capacity(bytes)` | `.capacity(bytes)` | Reserves fixed byte space on disk for fast in-place updates without shifting trailing data. |
| **Append-Only** | `.append_only()` | `.append_only()` | Appends grown updates to the end of the data region instead of shifting; reclaim space with `compact()`. |
| **No Inherit** | `.no_inherit()` | `.no_inherit()` | Prevents overwriting an existing key from inheriting its previous `compress`/`encrypt`/`hash`/`capacity` flags. |
| **Typed Primitives** | Native Rust types (`u8`, `u16`, `f32`, ...) | `Record.u8()`, `Record.u16()`, `Record.f32()`, ... | Encodes Python `int`/`float` into exact fixed-width binary scalars instead of 64-bit defaults (`compact_ints=True` auto-packs small ints). |

---

## Rust API Guide

### 1. Opening, Creating & Sealing Archives

```rust
use binforge::{BinForge, HeadFlags};

let key = [0x42u8; 32]; // Optional 256-bit AES-GCM key

// Create a new read-write file with global TOC compression, encryption, and custom magic
let flags = HeadFlags {
    struct_mode: true,
    global_compress: true,
    global_encrypt: true,
    has_global_hash: true,
    has_custom_magic: true,
};
let mut db = BinForge::create_file_with_magic("data.bfrg", flags, Some(key), Some(*b"APP1"))?;
db.seal()?;

// Open an existing file in read-write mode
let mut rw = BinForge::open_file("data.bfrg", Some(key))?;
assert!(rw.verify_global_hash()?);

// Open an existing file in zero-copy read-only mmap mode
let mut ro = BinForge::open_mmap("data.bfrg", Some(key))?;
assert_eq!(ro.custom_magic(), Some(b"APP1"));
```

### 2. Derived Structs (`#[derive(Struct)]`)

```rust
use binforge::{BinForge, EntryOptions, HeadFlags, RegisterStructExt, Struct};

#[derive(Struct, Debug, PartialEq)]
#[binforge(field_capacity = 255)]
struct User {
    id: u64,
    #[binforge(capacity = 64)]
    username: String,
    #[binforge(encrypt, hash)]
    secret_token: String,
    #[binforge(compress)]
    scores: Vec<i32>,
}

let key = [0x11u8; 32];
let mut db = BinForge::create_file("users.bfrg", HeadFlags::default(), Some(key))?;

// Register schema with u8 field indices (up to 255 fields via #[binforge(field_capacity = 255)])
db.register_type::<User>()?;

let user = User {
    id: 1,
    username: "Alice".into(),
    secret_token: "tok_999".into(),
    scores: vec![10, 20, 30],
};

// Write typed struct with top-level SHA-256 and 512-byte capacity slot
db.set_typed("user:1", user, EntryOptions::new().hash().with_capacity(512))?;
db.flush()?;

let mut ro = BinForge::open_mmap("users.bfrg", Some(key))?;
assert!(ro.verify_struct("user:1")?);
assert!(ro.verify_field("user:1", "secret_token")?);

let loaded: User = ro.get("user:1")?;
```

### 3. Batch Writes, Files & Directories

```rust
use binforge::{Entry, EntryOptions};

// Parallel batch write via rayon
db.set_many(
    [
        ("k1", Entry::from(123i32)),
        ("k2", Entry::new("hello").compress().hash()),
    ],
    EntryOptions::new(),
)?;

// Files and directories
db.set_file("readme", "README.md", EntryOptions::new().compress().hash())?;
db.set_dir("assets", "./assets_dir", EntryOptions::new().compress())?;
db.extract_dir("assets", "./restored_assets")?;

// Remove directory and reclaim disk space
db.remove_dir("assets")?;
db.compact()?;
db.truncate_to_table()?;
```

---

## Python API Guide

### 1. Opening, Creating & Sealing Archives

```python
from binforge import BinForge, Record

key = b"0123456789abcdef0123456789abcdef"  # 32 bytes

# Create / open read-write with global TOC protection and compact integer packing
with BinForge.create(
    "data.bfrg",
    cipher_key=key,
    struct_mode=True,
    compact_ints=True,
    global_compress=True,
    global_encrypt=True,
    has_global_hash=True,
    custom_magic=b"APP1",
) as db:
    db["greeting"] = "Hello, world!"
    db["counter"] = Record(1).capacity(64).hash()
    db["counter"] = 2  # Inherits capacity(64) and hash()
    db.seal()

# Open read-only mmap
with BinForge.open_mmap("data.bfrg", cipher_key=key) as ro:
    assert ro.custom_magic == b"APP1"
    assert ro.verify_global_hash()
    print(ro["greeting"], ro["counter"], ro.verify("counter"))
```

### 2. Struct Mode with `@dataclass`, `Field[T]` & Typed Primitives

```python
from dataclasses import dataclass
from binforge import BinForge, Field, Record

@dataclass
class Account:
    id: int
    level: int
    username: Field[str]
    password_hash: str
    inventory: Field[list[int]]

key = b"K" * 32
with BinForge.create("accounts.bfrg", cipher_key=key, struct_mode=True) as db:
    db.register_struct(
        Account,
        field_opts={
            "id": Record.u32(),
            "level": Record.u8(),
            "username": Record().capacity(64),
            "password_hash": Record().encrypt().hash(),
            "inventory": Record.u16().compress(),
        },
        field_capacity=255,
    )

    db["acc_1"] = Record(
        Account(
            id=1,
            level=42,
            username=Record("Alice").hash(),
            password_hash="argon2id$hash",
            inventory=[10, 20, 30],
        )
    ).hash().capacity(512)

with BinForge.open_mmap("accounts.bfrg", cipher_key=key) as ro:
    assert ro.verify_struct("acc_1")
    assert ro.verify_field("acc_1", "password_hash")
    print(ro["acc_1"])
```

### 3. Batch Operations, Files & Directories

```python
with BinForge.open("data.bfrg", cipher_key=key) as db:
    db.set_many(
        {
            "a": 100,
            "b": Record("secret").encrypt().hash(),
        },
        default_opts=Record().compress(),
    )
    db.set_file("notes", "notes.txt", opts=Record().hash())
    db.set_dir(
        "project",
        "./src",
        default_opts=Record().compress(),
        overrides={"main.py": Record().hash()},
    )
    db.extract_dir("project", "./out_src")
    db.remove_dir("project")
    db.compact()
```

---

## Parallel Zero-Copy `mmap` Reads

When an archive is opened with `open_mmap`, BinForge maps the file directly into memory without copying buffers on read:

- **Rust**:
  - `ro.get::<T>("key")?` — zero-copy slice read for a single key.
  - `ro.get_all()?` — decodes every record in the archive in parallel across CPU cores using `rayon`.
  - `ro.get_many(["k1", "k2"])?` — decodes a subset of keys in parallel using `rayon`.
- **Python**:
  - `ro["key"]` / `ro.get("key", default=None)` — single key lookup.
  - `ro.get_all()` — returns a `dict[str, Any]` decoded in parallel in Rust via `rayon`.
  - `ro.get_many(["k1", "k2"])` — returns a `dict[str, Any]` for the requested keys in parallel.

---

## Language Server (LSP) & Editor Integration

### `binforge-lsp` — Standalone LSP Server

`binforge-lsp` is a separate binary implementing the Language Server Protocol for `.bfrg` archives in any LSP-compatible editor (VS Code, Neovim, Helix, Emacs, Zed, etc.).

#### Build
```bash
cargo build --package binforge-lsp --release
# Binary: target/release/binforge-lsp (or .exe on Windows)
```

#### CLI Mode (No Editor Required)
```bash
# Basic archive inspection (Key-Value mode)
binforge-lsp inspect archive.bfrg

# Full CSV-style table mode
binforge-lsp inspect archive.bfrg --mode table

# Decrypt encrypted archive
binforge-lsp inspect archive.bfrg --key <64_hex_chars>

# Save report to .bfrg-view file
binforge-lsp inspect archive.bfrg --out report.bfrg-view

# Save and open in Zed
binforge-lsp inspect archive.bfrg --out report.bfrg-view --open
```

#### LSP Features
- **Hover** — hover over key/field shows type, size, compress/encrypt/hash flags, digest
- **Go to Definition** — jump to struct schema definition
- **Document Symbols** — outline of schemas and records in the archive
- **Diagnostics** — integrity checks (hash, global_hash), warnings for encrypted entries without key
- **Code Lens** — quick actions: verify, extract, decrypt

#### Configuration (VS Code / Neovim / Zed)
```json
{
  "lsp.binforge-lsp.binary.path": "/path/to/binforge-lsp",
  "lsp.binforge-lsp.settings": {
    "cipher_key": "optional_default_64_hex_chars"
  }
}
```

---

## Zed Editor Extension

Native Zed editor extension with full integration.

### Installation
1. **From Zed Marketplace** — search "BinForge" in Extensions.
2. **From Source**:
   ```bash
   cd zed-extension
   cargo build --target wasm32-wasip1 --release
   # Output: target/wasm32-wasip1/release/binforge.wasm
   ```

### Features
- **Syntax Highlighting** — Tree-sitter grammar for `.bfrg-view` files (inspect output)
- **Slash Command** `/binforge` — interactive archive inspection:
  ```
  /binforge path/to/archive.bfrg [--table] [--key <hex>]
  ```
  - File picker autocomplete for `.bfrg`/`.bfrg-view` files in workspace
  - `--table` — full CSV-style records table
  - `--kv` (default) — Key-Value pairs
  - `--key <hex>` — 64-char AES-256-GCM key
- **Auto LSP Download** — fetches matching `binforge-lsp` binary from GitHub Releases on first run
- **Output Panels** — beautiful sections: Overview, HEADER, DATA (KEY-VALUE), RECORDS TABLE, SCHEMAS with navigation and highlighting

### Settings
```json
{
  "lsp.binforge-lsp.binary.path": "auto",  // or explicit path
  "languages.binforge-view.extensions": ["bfrg-view"]
}
```

---

## Performance (5,000 Records Benchmark)

| Operation | JSON | BinForge (Struct) | Speedup |
|-----------|------|-------------------|---------|
| 100 point writes | 2.2 s | 15 ms | **146×** |
| 100 point reads (mmap) | 1.1 s | 1.8 ms | **600×** |
| Full DB read (parallel mmap) | 11 ms | 7 ms | **1.5×** |
| Disk size (5K records) | 828 KB | 512 KB | **38% smaller** |

*Median of 3 runs, `--release` build, typed primitives (`Record.u16()` etc.).*