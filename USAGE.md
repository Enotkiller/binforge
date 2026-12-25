<div align="center">

# BinForge Usage Guide / Руководство по использованию

[![English](https://img.shields.io/badge/lang-English-blue?style=flat-square)](#english)
[![Русский](https://img.shields.io/badge/lang-Русский-red?style=flat-square)](#русский)

</div>

> [!WARNING]
> **EN:** Do not use versions below **`1.1.0`**. Supported Python: **`>= 3.11`**.  
> **RU:** Не используйте версии ниже **`1.1.0`**. Поддерживаемый Python: **`>= 3.11`**.

---

<a name="english"></a>

## 🇬🇧 English

### 1. Python API

#### Basic read/write, compression, encryption & in-place updates
```python
from binforge import Archive, Reader

key = bytes([7] * 32)
tag = b"DEMO"

with Archive("demo.bfrg", tag=tag, key=key) as a:
    a.set_bytes("greeting", b"hello from python!", compress=3, encrypt=True, hash=True)
    a.set_bytes("note", b"v1", capacity=64)
    a.commit()
    a.set_bytes("note", b"v2 updated in place")  # overwrites existing slot

r = Reader("demo.bfrg", key=key, tag=tag)
print(r.keys())
print(r.get_bytes("greeting"))
print(r.verify("greeting"))
```

#### Batch writes (`set_many`) & directories with per-file options (`set_dir_with_options`)
```python
from binforge import Archive, EntryOptions, Reader

with Archive("batch.bfrg") as a:
    a.set_many(
        {"config": b'{"fps": 144}', "banner": b"welcome"},
        options={"config": EntryOptions(capacity=256, hash=True)},
    )
    count = a.set_dir_with_options(
        "assets",
        "./my_assets",
        file_options={"nested/data.bin": EntryOptions(compress=3, hash=True)},
    )
    print(f"Packed {count} files")
```

#### Global seal (archive-wide compression + encryption)
```python
with Archive("sealed.bfrg", tag=b"SEAL", key=key) as a:
    for i in range(100):
        a.set_bytes(f"log_{i}", b"repeating log line; " * 20)
    a.seal(compress=3, encrypt=True)
```

<details>
<summary><b>Streaming chunks & extraction</b></summary>

```python
with Archive("stream.bfrg", key=key) as a:
    a.set_stream_bytes("video/clip.bin", payload, chunk_size=1024, compress=3, encrypt=True)

r = Reader("stream.bfrg", key=key)
for chunk in r.stream_chunks("video/clip.bin"):
    process(chunk)

r.get_file("video/clip.bin", "restored.bin")
r.extract_dir("assets", "./out_dir")
```
</details>

<details>
<summary><b>Typed & versioned <code>@dataclass</code> schemas</b></summary>

```python
from dataclasses import dataclass
from binforge import encode_dataclass, decode_dataclass, encode_versioned, decode_versioned, u8, u16, f32

@dataclass
class Vec2:
    x: f32
    y: f32

@dataclass
class PlayerV1:
    id: u16
    name: str
    hp: u8
    pos: Vec2

@dataclass
class PlayerV2:
    id: u16
    name: str
    hp: u8
    pos: Vec2
    mana: u8 = 50

raw_flat = encode_dataclass(player)
restored = decode_dataclass(PlayerV1, raw_flat)

raw_ver = encode_versioned(player)
migrated = decode_versioned(PlayerV2, raw_ver, strict=False)
```
</details>

### 2. Rust API

```rust
use std::collections::HashMap;
use binforge::{BResult, Decode, Encode, EntryOptions, Reader, Writer};

#[derive(Debug, PartialEq, Encode, Decode)]
struct Profile {
    username: String,
    level: u32,
}

fn main() -> BResult<()> {
    let key = [1u8; 32];
    let mut w = Writer::create("demo.bfrg", Some(*b"DEMO"), Some(key))?;

    w.set("profile", &Profile { username: "Enot".into(), level: 12 })?;

    let items = HashMap::from([("k1".to_string(), "v1".to_string())]);
    let opts = HashMap::from([("k1".to_string(), EntryOptions::new().capacity(64).hash())]);
    w.set_many(items, &opts, &EntryOptions::new())?;

    w.compact_with(true)?;
    w.close()?;

    let r = Reader::open("demo.bfrg", Some(key), Some(*b"DEMO"))?;
    println!("{:?}", r.get::<Profile>("profile")?);
    Ok(())
}
```

### 3. CLI

| Command | Description |
| :--- | :--- |
| `binforge pack <out> <inputs...> [--compress N] [--global-seal] [--key HEX] [--tag TAG] [--stream SIZE]` | Pack files/directories |
| `binforge info <file> [--key HEX] [--tag TAG]` | Show archive header & metadata |
| `binforge list <file> [--key HEX] [--tag TAG]` | List entries, sizes, types & flags |
| `binforge extract <file> <entry> <out> [--key HEX] [--tag TAG]` | Extract a single entry |
| `binforge verify <file> <entry> [--key HEX] [--tag TAG]` | Verify SHA-256 hash |

---

<a name="русский"></a>
## 🇷🇺 Русский

### 1. Python API

#### Базовая работа, сжатие, шифрование и обновление на месте
```python
from binforge import Archive, Reader

key = bytes([7] * 32)
tag = b"DEMO"

with Archive("demo.bfrg", tag=tag, key=key) as a:
    a.set_bytes("greeting", b"hello from python!", compress=3, encrypt=True, hash=True)
    a.set_bytes("note", b"v1", capacity=64)
    a.commit()
    a.set_bytes("note", b"v2 updated in place")  # перезапись в тот же слот

r = Reader("demo.bfrg", key=key, tag=tag)
print(r.keys())
print(r.get_bytes("greeting"))
print(r.verify("greeting"))
```

#### Пакетная запись (`set_many`) и упаковка папок с опциями (`set_dir_with_options`)
```python
from binforge import Archive, EntryOptions

with Archive("batch.bfrg") as a:
    a.set_many(
        {"config": b'{"fps": 144}', "banner": b"welcome"},
        options={"config": EntryOptions(capacity=256, hash=True)},
    )
    count = a.set_dir_with_options(
        "assets",
        "./my_assets",
        file_options={"nested/data.bin": EntryOptions(compress=3, hash=True)},
    )
    print(f"Упаковано файлов: {count}")
```

#### Глобальное сжатие и шифрование (`seal`)
```python
with Archive("sealed.bfrg", tag=b"SEAL", key=key) as a:
    for i in range(100):
        a.set_bytes(f"log_{i}", b"repeating log line; " * 20)
    a.seal(compress=3, encrypt=True)
```

<details>
<summary><b>Потоковое чтение по чанкам и распаковка</b></summary>

```python
with Archive("stream.bfrg", key=key) as a:
    a.set_stream_bytes("video/clip.bin", payload, chunk_size=1024, compress=3, encrypt=True)

r = Reader("stream.bfrg", key=key)
for chunk in r.stream_chunks("video/clip.bin"):
    process(chunk)

r.get_file("video/clip.bin", "restored.bin")
r.extract_dir("assets", "./out_dir")
```
</details>

<details>
<summary><b>Типизированные и версионированные <code>@dataclass</code> схемы</b></summary>

```python
from dataclasses import dataclass
from binforge import encode_dataclass, decode_dataclass, encode_versioned, decode_versioned, u8, u16, f32

@dataclass
class Vec2:
    x: f32
    y: f32

@dataclass
class PlayerV1:
    id: u16
    name: str
    hp: u8
    pos: Vec2

@dataclass
class PlayerV2:
    id: u16
    name: str
    hp: u8
    pos: Vec2
    mana: u8 = 50

raw_flat = encode_dataclass(player)
restored = decode_dataclass(PlayerV1, raw_flat)

raw_ver = encode_versioned(player)
migrated = decode_versioned(PlayerV2, raw_ver, strict=False)
```
</details>

### 2. Rust API

```rust
use std::collections::HashMap;
use binforge::{BResult, Decode, Encode, EntryOptions, Reader, Writer};

#[derive(Debug, PartialEq, Encode, Decode)]
struct Profile {
    username: String,
    level: u32,
}

fn main() -> BResult<()> {
    let key = [1u8; 32];
    let mut w = Writer::create("demo.bfrg", Some(*b"DEMO"), Some(key))?;

    w.set("profile", &Profile { username: "Enot".into(), level: 12 })?;

    let items = HashMap::from([("k1".to_string(), "v1".to_string())]);
    let opts = HashMap::from([("k1".to_string(), EntryOptions::new().capacity(64).hash())]);
    w.set_many(items, &opts, &EntryOptions::new())?;

    w.compact_with(true)?;
    w.close()?;

    let r = Reader::open("demo.bfrg", Some(key), Some(*b"DEMO"))?;
    println!("{:?}", r.get::<Profile>("profile")?);
    Ok(())
}
```

### 3. CLI

| Команда | Описание |
| :--- | :--- |
| `binforge pack <out> <inputs...> [--compress N] [--global-seal] [--key HEX] [--tag TAG] [--stream SIZE]` | Упаковать файлы/папки |
| `binforge info <file> [--key HEX] [--tag TAG]` | Показать заголовок и метаданные архива |
| `binforge list <file> [--key HEX] [--tag TAG]` | Список записей, размеров, типов и флагов |
| `binforge extract <file> <entry> <out> [--key HEX] [--tag TAG]` | Извлечь одну запись |
| `binforge verify <file> <entry> [--key HEX] [--tag TAG]` | Проверить SHA-256 хэш |