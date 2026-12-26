Configuration options for writing an entry into a BinForge (`BFRG`) archive.

Use the builder methods to combine compression, encryption, hashing, and pre-allocated slot capacity for in-place updates.

## Example

```rust
use binforge::EntryOptions;

let opts = EntryOptions::new()
    .compress(3)
    .encrypt()
    .hash()
    .capacity(256);
```

## Available Methods

- **`new()`** — creates default options with no compression, encryption, or hashing.
- **`compress(level)`** — enables Zstd compression (`1..=22`). Applied only if smaller than the original payload.
- **`encrypt()`** — enables AES-256-GCM encryption using the archive's default `cipher_key`.
- **`encrypt_with(key)`** — enables AES-256-GCM encryption with a per-entry 32-byte key.
- **`hash()`** — computes and stores a SHA-256 hash of the original payload for later verification.
- **`capacity(cap)`** — pre-allocates a fixed slot size (in bytes) for in-place updates.
- **`append_only()`** — sets the `APPEND_ONLY` record flag.
- **`stream()`** — sets the `STREAM` record flag for chunked reading.
