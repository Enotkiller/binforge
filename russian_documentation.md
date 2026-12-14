# Документация BinForge (Rust и Python)

## Содержание
1. [Архитектура и бинарный формат](#архитектура-и-бинарный-формат)
2. [Режимы хранения: Map Mode и Struct Mode](#режимы-хранения-map-mode-и-struct-mode)
3. [Глобальное сжатие, шифрование и запечатывание оглавления (TOC)](#глобальное-сжатие-шифрование-и-запечатывание-оглавления-toc)
4. [Опции записей, полей и типизированных примитивов](#опции-записей-полей-и-типизированных-примитивов)
5. [Руководство по Rust API](#руководство-по-rust-api)
6. [Руководство по Python API](#руководство-по-python-api)
7. [Параллельное zero-copy чтение через `mmap`](#параллельное-zero-copy-чтение-через-mmap)
8. [Language Server (LSP) и интеграция с редакторами](#language-server-lsp-и-интеграция-с-редакторами)
9. [Zed Editor Extension](#zed-editor-extension)

---

## Архитектура и бинарный формат

Файл архива BinForge (`.bfrg`) состоит из трёх последовательных областей:
1. **Заголовок (Header, 24–40 байт)**: магические байты `BFRG`, версия формата, битовые флаги `HeadFlags` (2 байта), смещение `table_offset` (8 байт), размер `table_size` (8 байт), а также опциональные `custom_magic` (4 байта) и `global_nonce` (12 байт при включённом `global_encrypt`).
2. **Область данных (Data Region)**: упакованные бинарные данные записей, файлов, директорий и структур. Записи с заданным `capacity` дополняются нулевыми байтами (padding), что позволяет обновлять их на месте (in-place) без сдвига хвоста файла.
3. **Таблица оглавления (TOC)**: располагается по смещению `table_offset`. При включённом `has_global_hash` предваряется 32-байтным SHA-256 дайджестом `global_hash`, за которым следуют зарегистрированные схемы структур `StructSchema` (при включённом `struct_mode`) и индекс ключей `Record`. Тело TOC может глобально сжиматься алгоритмом Zstd и шифроваться с помощью AES-256-GCM.

---

## Режимы хранения: Map Mode и Struct Mode

### Map Mode (по умолчанию)
- Хранение произвольных ключей и вложенных словарей без предварительной схемы.
- Каждый ключ словаря сохраняется как UTF-8 строка с префиксом длины и 1-байтовым тегом типа `ValueType`.
- Подходит для динамических и разнородных JSON-подобных данных.

### Struct Mode
- Схемный режим хранения: имена полей регистрируются один раз в таблице оглавления (`StructSchema`), а внутри записей заменяются на компактные числовые индексы полей.
- **Динамическая разрядность индексов полей**: BinForge автоматически выбирает минимальный целочисленный тип для кодирования индексов полей схемы:
  - `<= 255` полей → `u8` (1 байт на индекс поля)
  - `<= 65 535` полей → `u16` (2 байта)
  - `<= 4 294 967 295` полей → `u32` (4 байта)
  - `> 4 294 967 295` полей → `u64` (8 байт)
- **`field_capacity` для схемы**: позволяет заранее зарезервировать более широкую разрядность индекса (например, `field_capacity = 256` сразу выделяет 2 байта `u16`, даже если сейчас в структуре 5 полей). Если при обновлении схемы количество полей превышает текущую разрядность без запаса, BinForge автоматически повышает разрядность и перекодирует существующие записи этой схемы.
- **Inline-поля без лишних заголовков**: если у поля нет индивидуальных опций `compress`, `encrypt`, `hash` или `capacity`, его значение пишется сразу после числового индекса и байта типа — без 10-байтового заголовка `OptionsMask` и `stored_size`.

---

## Глобальное сжатие, шифрование и запечатывание оглавления (TOC)

Помимо опций отдельных записей, BinForge поддерживает защиту всей таблицы оглавления и пользовательскую сигнатуру файла через `HeadFlags`:

- **`global_compress`**: сжимает сериализованную таблицу оглавления (схемы и индекс ключей) алгоритмом Zstd.
- **`global_encrypt`**: шифрует оглавление алгоритмом AES-256-GCM со свежим 96-битным `global_nonce`, который обновляется в заголовке файла при каждом `flush()` / `seal()`.
- **`has_global_hash`**: сохраняет канонический 32-байтный SHA-256 хеш тела TOC. Вызов `seal()` вычисляет хеш и сбрасывает буферы на диск, а `verify_global_hash()` проверяет целостность оглавления при открытии архива.
- **`custom_magic`**: записывает 4-байтную сигнатуру приложения (например, `b"GAME"` или `b"CFG1"`) в заголовок файла, доступную через `custom_magic()`.

---

## Опции записей, полей и типизированных примитивов

Опции можно задавать на всю запись целиком, на отдельные поля структуры или по умолчанию на схему:

| Опция | Rust (`EntryOptions` / `Entry`) | Python (`Record`) | Описание |
| :--- | :--- | :--- | :--- |
| **Compress** | `.compress()` | `.compress()` | Сжимает данные алгоритмом Zstd (уровень 3); сжатый вариант сохраняется, только если он меньше исходного. |
| **Encrypt** | `.encrypt()` | `.encrypt()` | Шифрует данные алгоритмом AES-256-GCM с 32-байтным ключом и случайным 96-битным nonce. |
| **Hash** | `.hash()` | `.hash()` | Вычисляет SHA-256 хеш исходных данных для последующей проверки целостности. |
| **Capacity** | `.with_capacity(bytes)` | `.capacity(bytes)` | Резервирует фиксированный слот на диске для обновления записи на месте без сдвига хвоста файла. |
| **Append-Only** | `.append_only()` | `.append_only()` | При росте размера дописывает запись в конец области данных без сдвига; освободить место можно через `compact()`. |
| **No Inherit** | `.no_inherit()` | `.no_inherit()` | Запрещает наследование флагов `compress`/`encrypt`/`hash`/`capacity` от предыдущего значения при перезаписи ключа. |
| **Typed Primitives** | Нативные типы Rust (`u8`, `u16`, `f32`, ...) | `Record.u8()`, `Record.u16()`, `Record.f32()`, ... | Кодирует `int`/`float` из Python в точные скаляры фиксированной ширины вместо 64-битных по умолчанию (`compact_ints=True` автоупаковывает целые числа). |

---

## Руководство по Rust API

### 1. Создание, открытие и запечатывание архивов

```rust
use binforge::{BinForge, HeadFlags};

let key = [0x42u8; 32]; // Опциональный 256-битный ключ AES-GCM

// Создание нового файла с глобальным сжатием/шифрованием TOC и пользовательским magic
let flags = HeadFlags {
    struct_mode: true,
    global_compress: true,
    global_encrypt: true,
    has_global_hash: true,
    has_custom_magic: true,
};
let mut db = BinForge::create_file_with_magic("data.bfrg", flags, Some(key), Some(*b"APP1"))?;
db.seal()?;

// Открытие существующего файла для чтения и записи
let mut rw = BinForge::open_file("data.bfrg", Some(key))?;
assert!(rw.verify_global_hash()?);

// Открытие существующего файла в zero-copy read-only режиме через mmap
let mut ro = BinForge::open_mmap("data.bfrg", Some(key))?;
assert_eq!(ro.custom_magic(), Some(b"APP1"));
```

### 2. Типизированные структуры через `#[derive(Struct)]`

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

// Регистрация схемы с запасом под 255 полей (1-байтовые индексы u8 через #[binforge(field_capacity = 255)])
db.register_type::<User>()?;

let user = User {
    id: 1,
    username: "Alice".into(),
    secret_token: "tok_999".into(),
    scores: vec![10, 20, 30],
};

// Запись структуры с проверкой SHA-256 и слотом на 512 байт
db.set_typed("user:1", user, EntryOptions::new().hash().with_capacity(512))?;
db.flush()?;

let mut ro = BinForge::open_mmap("users.bfrg", Some(key))?;
assert!(ro.verify_struct("user:1")?);
assert!(ro.verify_field("user:1", "secret_token")?);

let loaded: User = ro.get("user:1")?;
```

### 3. Пакетная запись, файлы и директории

```rust
use binforge::{Entry, EntryOptions};

// Параллельная пакетная запись через rayon
db.set_many(
    [
        ("k1", Entry::from(123i32)),
        ("k2", Entry::new("hello").compress().hash()),
    ],
    EntryOptions::new(),
)?;

// Файлы и директории
db.set_file("readme", "README.md", EntryOptions::new().compress().hash())?;
db.set_dir("assets", "./assets_dir", EntryOptions::new().compress())?;
db.extract_dir("assets", "./restored_assets")?;

// Удаление директории и сжатие файла архива
db.remove_dir("assets")?;
db.compact()?;
db.truncate_to_table()?;
```

---

## Руководство по Python API

### 1. Создание, открытие и запечатывание архивов

```python
from binforge import BinForge, Record

key = b"0123456789abcdef0123456789abcdef"  # 32 байта

# Создание и запись с глобальной защитой TOC и автосжатием целых чисел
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
    db["greeting"] = "Привет, мир!"
    db["counter"] = Record(1).capacity(64).hash()
    db["counter"] = 2  # Наследует capacity(64) и hash()
    db.seal()

# Чтение через mmap
with BinForge.open_mmap("data.bfrg", cipher_key=key) as ro:
    assert ro.custom_magic == b"APP1"
    assert ro.verify_global_hash()
    print(ro["greeting"], ro["counter"], ro.verify("counter"))
```

### 2. Struct Mode с `@dataclass`, `Field[T]` и типизированными примитивами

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

### 3. Пакетные операции, файлы и директории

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

## Параллельное zero-copy чтение через `mmap`

При открытии архива через `open_mmap` файл отображается напрямую в виртуальную память без лишнего копирования буферов при чтении:

- **Rust**:
  - `ro.get::<T>("key")?` — чтение одного ключа напрямую из среза памяти.
  - `ro.get_all()?` — параллельное декодирование всех записей базы на всех ядрах CPU через `rayon`.
  - `ro.get_many(["k1", "k2"])?` — параллельное декодирование списка выбранных ключей через `rayon`.
- **Python**:
  - `ro["key"]` / `ro.get("key", default=None)` — чтение одного ключа.
  - `ro.get_all()` — возвращает `dict[str, Any]`, параллельно декодированный в Rust через `rayon`.
  - `ro.get_many(["k1", "k2"])` — возвращает `dict[str, Any]` для указанных ключей в параллельном режиме.

---

## Language Server (LSP) и интеграция с редакторами

### `binforge-lsp` — автономный LSP-сервер

`binforge-lsp` — это отдельный бинарник, реализующий Language Server Protocol для работы с `.bfrg` архивами в любом LSP-совместимом редакторе (VS Code, Neovim, Helix, Emacs, Zed и др.).

#### Сборка
```bash
cargo build --package binforge-lsp --release
# Бинарник: target/release/binforge-lsp (или .exe на Windows)
```

#### CLI-режим (без редактора)
```bash
# Базовый осмотр архива (Key-Value режим)
binforge-lsp inspect archive.bfrg

# Режим полной таблицы (CSV-стиль)
binforge-lsp inspect archive.bfrg --mode table

# Расшифровка зашифрованного архива
binforge-lsp inspect archive.bfrg --key <64-символьный_hex>

# Сохранение отчёта в .bfrg-view файл
binforge-lsp inspect archive.bfrg --out report.bfrg-view

# Сохранение и открытие в Zed
binforge-lsp inspect archive.bfrg --out report.bfrg-view --open
```

#### Возможности LSP
- **Hover** — наведение на ключ/поле показывает тип, размер, флаги сжатия/шифрования, хеш
- **Go to Definition** — переход к определению схемы структуры
- **Document Symbols** —outline схем и записей в архиве
- **Diagnostics** — проверка целостности (hash, global_hash), предупреждения о зашифрованных записях без ключа
- **Code Lens** — быстрые действия: verify, extract, decrypt

#### Конфигурация (VS Code / Neovim / Zed)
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

Нативное расширение для редактора Zed с полной интеграцией.

### Установка
1. **Из маркетплейса Zed** — поиск "BinForge" в Extensions.
2. **Из исходников**:
   ```bash
   cd zed-extension
   cargo build --target wasm32-wasip1 --release
   # Файл: target/wasm32-wasip1/release/binforge.wasm
   ```

### Возможности
- **Syntax Highlighting** — Tree-sitter грамматика для `.bfrg-view` файлов (вывод `inspect`)
- **Slash-команда** `/binforge` — интерактивный осмотр архивов:
  ```
  /binforge path/to/archive.bfrg [--table] [--key <hex>]
  ```
  - Автодополнение путей к `.bfrg` файлам в workspace
  - Режим `--table` — полная CSV-таблица записей
  - Режим `--kv` (по умолчанию) — Key-Value пары
  - `--key <hex>` — 64-символьный AES-256-GCM ключ
- **Автоскачивание LSP** — при первом запуске скачивает подходящий `binforge-lsp` бинарник с GitHub Releases
- **Панели вывода** — красивые секции: Overview, HEADER, DATA (KEY-VALUE), RECORDS TABLE, SCHEMAS с навигацией и подсветкой

### Настройки
```json
{
  "lsp.binforge-lsp.binary.path": "auto",  // или явный путь
  "languages.binforge-view.extensions": ["bfrg-view"]
}
```

---

## Производительность ( Бенчмарк 5 000 записей )

| Операция | JSON | BinForge (Struct) | Ускорение |
|----------|------|-------------------|-----------|
| 100 точечных записей | 2.2 с | 15 мс | **146×** |
| 100 точечных чтений (mmap) | 1.1 с | 1.8 мс | **600×** |
| Полное чтение БД (parallel mmap) | 11 мс | 7 мс | **1.5×** |
| Размер на диске (5K записей) | 828 KB | 512 KB | **38% меньше** |

*Медиана из 3 запусков, `--release` сборка, типизированные примитивы (`Record.u16()` и т.д.).*