# BinForge Documentation (Rust & Python)

## Table of Contents
1. [Architecture & Binary Format](#architecture--binary-format)
2. [Storage Modes: Map Mode vs Struct Mode](#storage-modes-map-mode-vs-struct-mode)
3. [Entry & Field Options](#entry--field-options)
4. [Rust API Guide](#rust-api-guide)
5. [Python API Guide](#python-api-guide)
6. [Parallel Zero-Copy `mmap` Reads](#parallel-zero-copy-mmap-reads)

---

## Architecture & Binary Format

A BinForge archive (`.bfrg`) consists of three contiguous regions:
1. **Header (24+ bytes)**: Magic bytes (`BFRG`), format version, `HeadFlags`, `table_offset`, `table_size`, plus optional custom magic bytes or global encryption nonce.
2. **Data Region**: Packed binary payloads for records, files, directories, and structs. Records with `capacity` include trailing zero-padding to allow in-place updates without shifting subsequent records.
3. **Table of Contents (TOC)**: Stored at `table_offset`. Contains registered `StructSchema` definitions (when `struct_mode` is enabled) and the key-to-offset `Record` index.

---

## Storage Modes: Map Mode vs Struct Mode

### Map Mode (Default)
- Schemaless key-value and nested dictionary storage.
- Every dictionary key is stored as a length-prefixed UTF-8 string alongside a 1-byte `ValueType` tag.
- Best for heterogeneous or dynamic JSON-like documents.

### Struct Mode
- Schema-based storage where field names are registered once in the TOC (`StructSchema`) and replaced inside records by compact numeric field indices.
- **Dynamic Field Index Width**: BinForge automatically picks the smallest integer width capable of indexing the schema's fields:
  - `<= 255` fields $\rightarrow$ `u8` (1 byte per field index)
  - `<= 65,535` fields $\rightarrow$ `u16` (2 bytes)
  - `<= 4,294,967,295` fields $\rightarrow$ `u32` (4 bytes)
  - `> 4,294,967,295` fields $\rightarrow$ `u64` (8 bytes)
- **Schema `field_capacity`**: You can pre-allocate a larger index width (e.g., `field_capacity = 256` reserves `u16` indices even if the struct initially has 5 fields). If an existing schema is updated with more fields than its current index width supports, BinForge automatically upgrades the width and re-encodes existing records of that schema.
- **Zero-Overhead Inline Fields**: Fields without per-field `compress`, `encrypt`, `hash`, or `capacity` options are written inline immediately after the numeric field index and type tag—omitting the 10-byte `OptionsMask` and `stored_size` header.

---

## Entry & Field Options

Options can be applied to top-level records, individual struct fields, or entire struct schemas:

| Option | Rust (`EntryOptions` / `Entry`) | Python (`Record`) | Description |
| :--- | :--- | :--- | :--- |
| **Compress** | `.compress()` | `.compress()` | Compresses payload with Zstd (level 3); stored compressed only if smaller than raw bytes. |
| **Encrypt** | `.encrypt()` | `.encrypt()` | Encrypts payload using AES-256-GCM with a 32-byte key and random 96-bit nonce. |
| **Hash** | `.hash()` | `.hash()` | Computes a SHA-256 digest of the raw payload for integrity verification. |
| **Capacity** | `.with_capacity(bytes)` | `.capacity(bytes)` | Reserves fixed byte space on disk for fast in-place updates without shifting trailing data. |
| **Append-Only** | `.append_only()` | `.append_only()` | Appends grown updates to the end of the data region instead of shifting; reclaim space with `compact()`. |
| **No Inherit** | `.no_inherit()` | `.no_inherit()` | Prevents overwriting an existing key from inheriting its previous `compress`/`encrypt`/`hash`/`capacity` flags. |

---

## Rust API Guide

### 1. Opening & Creating Archives

```rust
use binforge::{BinForge, HeadFlags};

let key = [0x42u8; 32]; // Optional 256-bit AES-GCM key

// Create a new read-write file
let mut db = BinForge::create_file("data.bfrg", HeadFlags::default(), Some(key))?;

// Open an existing file in read-write mode
let mut rw = BinForge::open_file("data.bfrg", Some(key))?;

// Open an existing file in zero-copy read-only mmap mode
let mut ro = BinForge::open_mmap("data.bfrg", Some(key))?;
```

### 2. Derived Structs (`#[derive(Struct)]`)

```rust
use binforge::{BinForge, EntryOptions, HeadFlags, RegisterStructExt, Struct};

#[derive(Struct, Debug, PartialEq)]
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

// Register schema with u8 field indices (up to 255 fields)
db.register_type_with_capacity::<User>(255)?;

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
use std::collections::HashMap;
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

### 1. Opening & Creating Archives

```python
from binforge import BinForge, Record

key = b"0123456789abcdef0123456789abcdef"  # 32 bytes

# Create / open read-write
with BinForge.create("data.bfrg", cipher_key=key, struct_mode=True) as db:
    db["greeting"] = "Hello, world!"
    db["counter"] = Record(1).capacity(64).hash()
    db["counter"] = 2  # Inherits capacity(64) and hash()

# Open read-only mmap
with BinForge.open_mmap("data.bfrg", cipher_key=key) as ro:
    print(ro["greeting"], ro["counter"], ro.verify("counter"))
```

### 2. Struct Mode with `@dataclass` and `Field[T]`

```python
from dataclasses import dataclass
from binforge import BinForge, Field, Record

@dataclass
class Account:
    id: int
    username: Field[str]
    password_hash: str
    inventory: Field[list[int]]

key = b"K" * 32
with BinForge.create("accounts.bfrg", cipher_key=key, struct_mode=True) as db:
    db.register_struct(
        Account,
        field_opts={
            "username": Record().capacity(64),
            "password_hash": Record().encrypt().hash(),
            "inventory": Record().compress(),
        },
        field_capacity=255,
    )

    db["acc_1"] = Record(
        Account(
            id=1,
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
  - `ro["key"]` / `ro.get("key")` — single key lookup.
  - `ro.get_all()` — returns a `dict[str, Any]` decoded in parallel in Rust via `rayon`.
  - `ro.get_many(["k1", "k2"])` — returns a `dict[str, Any]` for the requested keys in parallel.