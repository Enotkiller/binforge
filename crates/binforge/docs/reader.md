Memory-mapped reader for `.bfrg` archives.

For globally compressed or encrypted archives, the body is transparently decoded into memory on `Reader::open`.

## Basic Reading & Verification

```rust,no_run
use binforge::Reader;

let r = Reader::open("demo.bfrg", None, Some(*b"DEMO"))?;
if let Some(val) = r.get::<String>("greeting")? {
    println!("{val}");
}

if r.verify("greeting", None)? {
    println!("Integrity OK");
}
# Ok::<(), binforge::Error>(())
```

## Reading a Streamed Entry

```rust,no_run
use binforge::Reader;

let key = [7u8; 32];
let r = Reader::open("stream.bfrg", Some(key), None)?;
for chunk in r.stream_chunks("video/clip.bin", None)? {
    let bytes = chunk?;
    println!("Chunk: {} bytes", bytes.len());
}
# Ok::<(), binforge::Error>(())
```

## Extracting Files & Directories

```rust,no_run
use binforge::Reader;

let r = Reader::open("assets.bfrg", None, None)?;
r.get_file("assets/readme.txt", "./readme.txt", None)?;
let count = r.extract_dir("assets", "./out_dir", None)?;
println!("Extracted {count} files");
# Ok::<(), binforge::Error>(())
```
