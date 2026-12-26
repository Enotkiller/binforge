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

All subcommands have short aliases shown inline (just like `cargo --help`).

| Command | Alias | Description |
| :--- | :--- | :--- |
| `binforge pack <out> <inputs...> [-c N] [-g] [-k HEX] [-t TAG]` | `p` | Pack files or directories into a new `.bfrg` archive |
| `binforge info <file> [-k HEX] [-t TAG]` | `i` | Show archive header and metadata |
| `binforge list <file> [-k HEX] [-t TAG]` | `l` | List archive entries, sizes, types, and flags |
| `binforge extract <file> <entry> <out> [-k HEX] [-t TAG]` | `x` | Extract a single entry from an archive |
| `binforge verify <file> <entry> [-k HEX] [-t TAG]` | `v` | Verify the SHA-256 hash of an entry |
| `binforge export <file> <out> [-k HEX] [-t TAG]` | `ex` | Export a `.bfrg` archive to JSON, YAML, or TOML with metadata in `*.extra.json` |
| `binforge import <input> <out> [-e FILE] [-k HEX]` | `im` | Build a `.bfrg` archive from JSON, YAML, or TOML using `*.extra.json` if present |

#### Common Flags

- `-c, --compress <N>` — Zstd compression level (`1-22`)
- `-g, --global-seal` — Compress and/or encrypt the entire archive
- `-k, --key <HEX>` — 32-byte AES-256-GCM encryption key in hex
- `-t, --tag <TAG>` — 4-byte custom archive tag
- `-e, --extra <FILE>` — Path to extra metadata JSON file (for `import`)

#### Examples

```bash
# Pack directory with Zstd compression and a custom tag
binforge p assets.bfrg ./my_assets -c 3 -t DEMO

# List entries & verify an entry hash
binforge l assets.bfrg -t DEMO
binforge v assets.bfrg my_assets/config.json -t DEMO

# Export archive to JSON and rebuild it back
binforge ex assets.bfrg dump.json -t DEMO
binforge im dump.json rebuilt.bfrg -e dump.extra.json
```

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

У всех подкоманд есть короткие алиасы, которые отображаются прямо рядом с именем команды (как в `cargo --help`).

| Команда | Алиас | Описание |
| :--- | :--- | :--- |
| `binforge pack <out> <inputs...> [-c N] [-g] [-k HEX] [-t TAG]` | `p` | Упаковать файлы или папки в новый `.bfrg` архив |
| `binforge info <file> [-k HEX] [-t TAG]` | `i` | Показать заголовок и метаданные архива |
| `binforge list <file> [-k HEX] [-t TAG]` | `l` | Список записей, размеров, типов и флагов |
| `binforge extract <file> <entry> <out> [-k HEX] [-t TAG]` | `x` | Извлечь одну запись из архива |
| `binforge verify <file> <entry> [-k HEX] [-t TAG]` | `v` | Проверить SHA-256 хэш записи |
| `binforge export <file> <out> [-k HEX] [-t TAG]` | `ex` | Экспортировать `.bfrg` в JSON, YAML или TOML с метаданными в `*.extra.json` |
| `binforge import <input> <out> [-e FILE] [-k HEX]` | `im` | Собрать `.bfrg` из JSON, YAML или TOML (подхватывает `*.extra.json`, если есть) |

#### Основные флаги

- `-c, --compress <N>` — уровень сжатия Zstd (`1-22`)
- `-g, --global-seal` — сжать и/или зашифровать весь архив целиком
- `-k, --key <HEX>` — 32-байтный ключ шифрования AES-256-GCM в hex
- `-t, --tag <TAG>` — 4-байтный пользовательский тег архива
- `-e, --extra <FILE>` — путь к JSON-файлу с дополнительными метаданными (для `import`)

#### Примеры

```bash
# Упаковать папку со сжатием Zstd и пользовательским тегом
binforge p assets.bfrg ./my_assets -c 3 -t DEMO

# Посмотреть список записей и проверить SHA-256 хэш
binforge l assets.bfrg -t DEMO
binforge v assets.bfrg my_assets/config.json -t DEMO

# Экспортировать архив в JSON и собрать обратно
binforge ex assets.bfrg dump.json -t DEMO
binforge im dump.json rebuilt.bfrg -e dump.extra.json
```
