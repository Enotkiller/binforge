<div align="center">

# BinForge

**Fast, compact binary archive & key-value format for Rust, Python, and CLI.**

[![Release](https://img.shields.io/github/v/release/Enotkiller/binforge?style=flat-square&logo=github)](https://github.com/Enotkiller/binforge/releases)
[![Crates.io](https://img.shields.io/crates/v/binforge?style=flat-square&logo=rust)](https://crates.io/crates/binforge)
[![PyPI](https://img.shields.io/pypi/v/binforge?style=flat-square&logo=python&logoColor=white)](https://pypi.org/project/binforge/)
[![Python](https://img.shields.io/badge/python-%3E%3D3.11-blue?style=flat-square&logo=python&logoColor=white)](https://pypi.org/project/binforge/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green?style=flat-square)](LICENSE)

[Features](#-features) •
[Installation](#-installation) •
[Quick Start](#-quick-start) •
[Usage Guide (EN / RU)](USAGE.md) •
[Benchmarks](#-benchmarks)

</div>

> [!WARNING]
> **Do NOT use versions below `1.1.0`.**
> All releases earlier than `1.1.0` are deprecated and should be avoided. Always install `binforge >= 1.1.0`.

---

## ✨ Features

| Feature | Description |
| :--- | :--- |
| **Compact Format `BFRG`** | Variable-width table columns (1–8 bytes) and sorted keys for `O(log n)` binary search |
| **Memory-Mapped Reads** | Zero-copy archive reading via `memmap2` |
| **In-Place Updates** | Pre-allocated `capacity` slots allow updating records without rewriting the whole file |
| **Compression & Encryption** | Per-entry or global archive-wide **Zstd** compression, **AES-256-GCM** encryption, and **SHA-256** verification |
| **Random-Access Streaming** | Chunked `stream_chunks` reading for large blobs without loading the entire entry into memory |
| **Typed Schemas** | Rust `#[derive(Encode, Decode)]` and Python `@dataclass` flat & versioned serialization |
| **Python Bindings** | Single universal `abi3` wheel for **Python >= 3.11** (3.11, 3.12, 3.13, 3.14+) with `.pyi` type stubs |

---

## 📦 Installation

### Rust
```toml
[dependencies]
binforge = "1.1.0"
```

### Python (`>= 3.11`)
```bash
pip install binforge
# or
uv add binforge
```

### CLI

**Via Cargo:**
```bash
cargo install binforge-cli
```

**Windows (PowerShell — adds `binforge.exe` to `PATH`):**
```powershell
$dir = "$env:LOCALAPPDATA\binforge"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
Invoke-WebRequest -Uri "https://github.com/Enotkiller/binforge/releases/latest/download/binforge-x86_64-pc-windows-msvc.zip" -OutFile "$dir\binforge.zip"
Expand-Archive -Path "$dir\binforge.zip" -DestinationPath $dir -Force
Remove-Item "$dir\binforge.zip"
[Environment]::SetEnvironmentVariable("Path", "$env:Path;$dir", "User")
```

**Linux / macOS:**
Download the `.tar.gz` archive from [GitHub Releases](https://github.com/Enotkiller/binforge/releases/latest), extract it, and move `binforge` to `/usr/local/bin/`.

---

## 🚀 Quick Start

### Python
```python
from binforge import Archive, EntryOptions, Reader

key = bytes([7] * 32)
with Archive("demo.bfrg", tag=b"DEMO", key=key) as a:
    a.set_bytes("greeting", b"hello!", compress=3, encrypt=True, hash=True)
    a.set_many({"cfg": b"v1", "raw": b"plain"}, options={"cfg": EntryOptions(capacity=64, hash=True)})

r = Reader("demo.bfrg", key=key, tag=b"DEMO")
print(r.get_bytes("greeting"), "verified:", r.verify("greeting"))
```

### Rust
```rust
use binforge::{BResult, Decode, Encode, EntryOptions, Reader, Writer};

#[derive(Debug, PartialEq, Encode, Decode)]
struct Profile {
    username: String,
    level: u32,
}

fn main() -> BResult<()> {
    let mut w = Writer::create("demo.bfrg", Some(*b"DEMO"), None)?;
    w.set_with("profile", &Profile { username: "Enot".into(), level: 12 }, EntryOptions::new().hash())?;
    w.close()?;

    let r = Reader::open("demo.bfrg", None, Some(*b"DEMO"))?;
    println!("{:?}", r.get::<Profile>("profile")?);
    Ok(())
}
```

### CLI
```bash
binforge pack archive.bfrg ./assets --compress 3
binforge info archive.bfrg
binforge list archive.bfrg
binforge extract archive.bfrg assets/readme.txt ./readme.txt
binforge verify archive.bfrg assets/readme.txt
```

> [!TIP]
> For full examples (streaming, directory packing with per-file options, versioned `@dataclass` schemas, and Russian/English guides), see **[USAGE.md](USAGE.md)**.

---

## 📁 Project Structure

```text
binforge/
├── crates/
│   ├── binforge-format/   # Binary format spec BFRG, Head, TableView, Encode/Decode traits
│   ├── binforge-derive/   # Proc-macros: #[derive(Encode, Decode)]
│   └── binforge/          # Core Writer, Reader, pipeline (Zstd/AES/SHA-256), streaming
├── bindings/python/       # PyO3 abi3-py311 bindings, typed schema helpers, tests, benches
└── cli/                   # `binforge` CLI binary
```

---

## 📊 Benchmarks

Dataset: **5,000 `Player` records + `world_state`** (100 point updates, 100 point reads).

### Rust (`cargo bench -p binforge`)

| Format | Full Write (5k) | File Size | Point Updates (100) | Point Reads (100) |
| :--- | ---: | ---: | ---: | ---: |
| **binforge (plain)** | 7.33 ms | 443.6 KB | **20.04 ms** *(in-place)* | 49.15 µs |
| **binforge (zstd3, per-entry)** | 18.90 ms | 442.3 KB | 20.60 ms *(in-place)* | **48.99 µs** |
| **binforge (global zstd3)** | 7.09 ms | **109.2 KB** | 903.68 ms *(full rewrite)* | 49.25 µs |
| serde_json | 1.42 ms | 614.2 KB | 443.95 ms | 289.03 ms |
| postcard | **0.65 ms** | 276.4 KB | 184.44 ms | 114.09 ms |

> [!NOTE]
> On point reads via `mmap`, all **binforge** modes take **~49 µs** — that's **~2,320× faster than `postcard`** and **~5,880× faster than `serde_json`**. On in-place point updates, **binforge** is **~9.2× faster than `postcard`** and **~22.2× faster than `serde_json`**.

### Python (`uv run benches/compare.py`)

| Format | Full Write (5k) | File Size | Point Updates (100) | Point Reads + Decode (100) |
| :--- | ---: | ---: | ---: | ---: |
| **binforge (flat)** | 5.10 ms | 409.3 KB | **25.50 ms** *(in-place)* | 0.714 ms |
| **binforge (flat + global zstd3)** | 6.44 ms | **112.5 KB** | 1,792.90 ms *(full rewrite)* | **0.712 ms** |
| **binforge (versioned)** | 5.29 ms | 585.1 KB | 28.05 ms *(in-place)* | 1.056 ms |
| json | 7.72 ms | 705.6 KB | 1,521.63 ms | 769.36 ms |
| pickle | **4.31 ms** | 477.0 KB | 987.69 ms | 399.71 ms |

> [!NOTE]
> In Python, **binforge (flat)** is **~38.7× faster than `pickle`** and **~59.7× faster than `json`** on point updates, and **~560× faster than `pickle`** / **~1,078× faster than `json`** on point reads with full dataclass decoding.

<details>
<summary><b>Run benchmarks yourself</b></summary>

```bash
# Rust (vs serde_json & postcard)
cargo bench -p binforge

# Python (vs json & pickle)
cd bindings/python && uv run benches/compare.py
```
</details>

---

## 📄 License

Licensed under the [MIT License](LICENSE).
