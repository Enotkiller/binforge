set shell := ["cmd.exe", "/c"]

# По умолчанию запускаем полный цикл проверок, сборки и тестов воркспейса
default: ci

# Линт всего воркспейса (Rust + Python)
lint: clippy-all

# Строгий clippy по всему workspace
clippy-all:
    cargo clippy --workspace --all-targets -- -D warnings

# Тесты Rust в core
test-core:
    cargo test --workspace

# Сборка Python-расширения в текущее окружение + wheel
build-py:
    cd /d python && uvx maturin develop --release && uvx maturin build --release

# Тесты Python после сборки пакета
test-py: build-py
    cd /d python && uv run --with pytest pytest -v

# Запустить все тесты (Rust core + Python)
test-all: test-core test-py

# Запустить примеры в Rust и Python
examples:
    cargo run --package binforge --example basic_usage && cargo run --package binforge --example struct_and_field_options && cargo run --package binforge --example files_and_dirs
    cd /d python && uv run python examples/basic_usage.py && uv run python examples/struct_and_field_options.py && uv run python examples/files_and_dirs.py

# Полный масштабный прогон: строгий clippy + тесты core + build/develop + тесты python
ci: clippy-all test-core test-py

# Очистка артефактов сборки и кэша тестов
clean:
    cargo clean && if exist "python\target" rmdir /s /q "python\target" && if exist "python\.pytest_cache" rmdir /s /q "python\.pytest_cache"
