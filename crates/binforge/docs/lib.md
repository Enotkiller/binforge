# BinForge

Fast, compact binary archive and key-value format (`BFRG`) with:
- Memory-mapped reads (`mmap`)
- In-place updates via pre-allocated `capacity` slots
- Per-entry or global **Zstd** compression and **AES-256-GCM** encryption
- **SHA-256** integrity verification
- Random-access chunked streaming

## Quick Start

```rust,no_run
use binforge::{BResult, Decode, Encode, EntryOptions, Reader, Writer};

#[derive(Debug, PartialEq, Encode, Decode)]
struct Profile {
    username: String,
    level: u32,
}

fn main() -> BResult<()> {
    let mut w = Writer::create("demo.bfrg", Some(*b"DEMO"), None)?;
    w.set_with(
        "profile",
        &Profile { username: "Enot".into(), level: 12 },
        EntryOptions::new().hash(),
    )?;
    w.close()?;

    let r = Reader::open("demo.bfrg", None, Some(*b"DEMO"))?;
    let profile: Option<Profile> = r.get("profile")?;
    assert!(r.verify("profile", None)?);
    println!("{profile:?}");
    Ok(())
}
```