Builder and mutator for `.bfrg` archives.

Supports incremental commits, in-place updates for entries with pre-allocated `capacity`, directory packing, chunked streaming, and global archive sealing.

## In-Place Updates

```rust,no_run
use binforge::{EntryOptions, Writer};

let mut w = Writer::create("data.bfrg", None, None)?;
w.set_with("cfg", &"v1".to_string(), EntryOptions::new().capacity(64).hash())?;
w.commit()?;

// Overwrites the existing slot in place without rewriting the archive
w.set("cfg", &"v2".to_string())?;
w.close()?;
# Ok::<(), binforge::Error>(())
```

## Global Archive Seal

```rust,no_run
use binforge::Writer;

let key = [7u8; 32];
let mut w = Writer::create("sealed.bfrg", Some(*b"SEAL"), Some(key))?;
w.set("log", &"repeating line; ".repeat(100))?;
w.seal(Some(3), true)?;
# Ok::<(), binforge::Error>(())
```

## Batch Writes & Directories

```rust,no_run
use std::collections::HashMap;
use binforge::{EntryOptions, Writer};

let mut w = Writer::create("assets.bfrg", None, None)?;

let items = HashMap::from([("k1".to_string(), "v1".to_string())]);
let opts = HashMap::from([("k1".to_string(), EntryOptions::new().capacity(64).hash())]);
w.set_many(items, &opts, &EntryOptions::new())?;

w.set_dir("assets", "./my_assets", EntryOptions::new().compress(3), None)?;
w.close()?;
# Ok::<(), binforge::Error>(())
```
