# Документация BinForge (Rust и Python)

## Содержание
1. [Архитектура и бинарный формат](#архитектура-и-бинарный-формат)
2. [Режимы хранения: Map Mode и Struct Mode](#режимы-хранения-map-mode-и-struct-mode)
3. [Опции записей и полей](#опции-записей-и-полей)
4. [Руководство по Rust API](#руководство-по-rust-api)
5. [Руководство по Python API](#руководство-по-python-api)
6. [Параллельное zero-copy чтение через `mmap`](#параллельное-zero-copy-чтение-через-mmap)

---

## Архитектура и бинарный формат

Файл архива BinForge (`.bfrg`) состоит из трёх последовательных областей:
1. **Заголовок (Header, от 24 байт)**: магические байты `BFRG`, версия формата, битовые флаги `HeadFlags`, смещение `table_offset`, размер `table_size`, а также опциональные пользовательские магические байты или глобальный nonce.
2. **Область данных (Data Region)**: упакованные бинарные данные записей, файлов, директорий и структур. Записи с заданным `capacity` дополняются нулевыми байтами (padding), что позволяет обновлять их на месте (in-place) без сдвига хвоста файла.
3. **Таблица оглавления (TOC)**: располагается по смещению `table_offset`. Содержит зарегистрированные схемы структур `StructSchema` (при включённом `struct_mode`) и индекс ключей `Record`.

---

## Режимы хранения: Map Mode и Struct Mode

### Map Mode (по умолчанию)
- Хранение произвольных ключей и вложенных словарей без предварительной схемы.
- Каждый ключ словаря сохраняется как UTF-8 строка с префиксом длины и 1-байтовым тегом типа `ValueType`.
- Подходит для динамических и разнородных JSON-подобных данных.

### Struct Mode
- Схемный режим хранения: имена полей регистрируются один раз в таблице оглавления (`StructSchema`), а внутри записей заменяются на компактные числовые индексы полей.
- **Динамическая разрядность индексов полей**: BinForge автоматически выбирает минимальный целочисленный тип для кодирования индексов полей схемы:
  - `<= 255` полей $\rightarrow$ `u8` (1 байт на индекс поля)
  - `<= 65 535` полей $\rightarrow$ `u16` (2 байта)
  - `<= 4 294 967 295` полей $\rightarrow$ `u32` (4 байта)
  - `> 4 294 967 295` полей $\rightarrow$ `u64` (8 байт)
- **`field_capacity` для схемы**: позволяет заранее зарезервировать более широкую разрядность индекса (например, `field_capacity = 256` сразу выделяет 2 байта `u16`, даже если сейчас в структуре 5 полей). Если при обновлении схемы количество полей превышает текущую разрядность без запаса, BinForge автоматически повышает разрядность и перекодирует существующие записи этой схемы.
- **Inline-поля без лишних заголовков**: если у поля нет индивидуальных опций `compress`, `encrypt`, `hash` или `capacity`, его значение пишется сразу после числового индекса и байта типа — без 10-байтового заголовка `OptionsMask` и `stored_size`.

---

## Опции записей и полей

Опции можно задавать на всю запись целиком, на отдельные поля структуры или по умолчанию на схему:

| Опция | Rust (`EntryOptions` / `Entry`) | Python (`Record`) | Описание |
| :--- | :--- | :--- | :--- |
| **Compress** | `.compress()` | `.compress()` | Сжимает данные алгоритмом Zstd (уровень 3); сжатый вариант сохраняется, только если он меньше исходного. |
| **Encrypt** | `.encrypt()` | `.encrypt()` | Шифрует данные алгоритмом AES-256-GCM с 32-байтным ключом и случайным 96-битным nonce. |
| **Hash** | `.hash()` | `.hash()` | Вычисляет SHA-256 хеш исходных данных для последующей проверки целостности. |
| **Capacity** | `.with_capacity(bytes)` | `.capacity(bytes)` | Резервирует фиксированный слот на диске для обновления записи на месте без сдвига хвоста файла. |
| **Append-Only** | `.append_only()` | `.append_only()` | При росте размера дописывает запись в конец области данных без сдвига; освободить место можно через `compact()`. |
| **No Inherit** | `.no_inherit()` | `.no_inherit()` | Запрещает наследование флагов `compress`/`encrypt`/`hash`/`capacity` от предыдущего значения при перезаписи ключа. |

---

## Руководство по Rust API

### 1. Создание и открытие архивов

```rust
use binforge::{BinForge, HeadFlags};

let key = [0x42u8; 32]; // Опциональный 256-битный ключ AES-GCM

// Создание нового файла (чтение + запись)
let mut db = BinForge::create_file("data.bfrg", HeadFlags::default(), Some(key))?;

// Открытие существующего файла для чтения и записи
let mut rw = BinForge::open_file("data.bfrg", Some(key))?;

// Открытие существующего файла в zero-copy read-only режиме через mmap
let mut ro = BinForge::open_mmap("data.bfrg", Some(key))?;
```

### 2. Типизированные структуры через `#[derive(Struct)]`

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

// Регистрация схемы с запасом под 255 полей (1-байтовые индексы u8)
db.register_type_with_capacity::<User>(255)?;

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

### 1. Создание и открытие архивов

```python
from binforge import BinForge, Record

key = b"0123456789abcdef0123456789abcdef"  # 32 байта

# Создание и запись
with BinForge.create("data.bfrg", cipher_key=key, struct_mode=True) as db:
    db["greeting"] = "Привет, мир!"
    db["counter"] = Record(1).capacity(64).hash()
    db["counter"] = 2  # Наследует capacity(64) и hash()

# Чтение через mmap
with BinForge.open_mmap("data.bfrg", cipher_key=key) as ro:
    print(ro["greeting"], ro["counter"], ro.verify("counter"))
```

### 2. Struct Mode с `@dataclass` и `Field[T]`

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
  - `ro["key"]` / `ro.get("key")` — чтение одного ключа.
  - `ro.get_all()` — возвращает `dict[str, Any]`, параллельно декодированный в Rust через `rayon`.
  - `ro.get_many(["k1", "k2"])` — возвращает `dict[str, Any]` для указанных ключей в параллельном режиме.