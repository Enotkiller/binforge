BinForge
Сборка и запуск тестов
Через `just` (из корня воркспейса):
```bash
just                  # полный цикл: clippy + тесты core + build-py + тесты python
just build-py         # maturin develop --release и maturin build --release
just test-core        # тесты Rust (cargo test --workspace)
just test-py          # сборка и запуск pytest в python/
just examples         # запуск примеров в Rust и Python
just clean            # очистка артефактов сборки и кэша
```
Напрямую через `cargo` и `uv` / `maturin`:
```bash
# Rust
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Python (в папке python/)
uvx maturin develop --release
uvx maturin build --release
uv run --with pytest pytest -v
```
Использование в других Python-проектах
Собери wheel (`uvx maturin build --release` в папке `python/`) и установи его в нужный проект или окружение:
```bash
uv pip install path/to/binforge/python/target/wheels/binforge-*.whl
```
Либо установи в editable-режиме из локальной папки:
```bash
uv pip install --no-build-isolation -e path/to/binforge/python
```
Импортируй в своём коде:
```python
from binforge import BinForge, Field, Record

with BinForge.create("data.bfrg", cipher_key=b"0" * 32, struct_mode=True) as db:
    db["hello"] = "world"
    db["secret"] = Record("12345").encrypt().hash()

with BinForge.open_mmap("data.bfrg", cipher_key=b"0" * 32) as db:
    print(db["hello"])
    print(db["secret"], db.verify("secret"))
```
