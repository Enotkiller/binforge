from dataclasses import dataclass
from pathlib import Path

import pytest
from binforge import BinForge, Record


@dataclass
class Player:
    id: int
    name: str
    hp: int
    pos: list[float]
    inventory: list[int]


def test_primitives_and_collections(tmp_path: Path):
    db_path = str(tmp_path / "basic.bfrg")

    with BinForge.create(db_path) as db:
        db["none_val"] = None
        db["bool_val"] = True
        db["int_val"] = -42
        db["big_uint"] = 2**63 + 10
        db["float_val"] = 3.14
        db["str_val"] = "Привет, BinForge!"
        db["bytes_val"] = b"\x00\x01\x02\xff"
        db["typed_list"] = [10, 20, 30]
        db["mixed_list"] = [1, "two", 3.0, False]
        db["nested_dict"] = {"hp": 100, "tags": ["boss", "undead"]}

    with BinForge.open(db_path) as db:
        assert len(db) == 10
        assert "none_val" in db
        assert "missing_key" not in db
        assert db.get("missing_key") is None
        assert db.get("missing_key", 42) == 42
        assert db["none_val"] is None
        assert db["bool_val"] is True
        assert db["int_val"] == -42
        assert db["big_uint"] == 2**63 + 10
        assert db["float_val"] == pytest.approx(3.14)
        assert db["str_val"] == "Привет, BinForge!"
        assert db["bytes_val"] == b"\x00\x01\x02\xff"
        assert db["typed_list"] == [10, 20, 30]
        assert db["mixed_list"] == [1, "two", 3.0, False]
        assert db["nested_dict"] == {"hp": 100, "tags": ["boss", "undead"]}


def test_set_many_and_record_options(tmp_path: Path):
    db_path = str(tmp_path / "records.bfrg")
    key = b"0123456789abcdef0123456789abcdef"  # 32 bytes

    with BinForge.create(db_path, cipher_key=key) as db:
        db.set_many(
            {
                "key1_def": 1,
                "key2": Record(2).capacity(128).hash(),
                "key3": Record(3).hash(),
                "secret": Record("top_secret_data_" * 20).compress().encrypt().hash(),
            },
            default_opts=Record().compress(),
        )
        db["key2"] = 999
        db["key3"] = Record(300).no_inherit()

    with BinForge.open(db_path, cipher_key=key) as db:
        assert db["key1_def"] == 1
        assert db["key2"] == 999
        assert db["key3"] == 300
        assert db["secret"] == "top_secret_data_" * 20
        assert db.verify("key2") is True
        assert db.verify("secret") is True
        assert db.verify_all() == []

        with pytest.raises(ValueError):
            db.verify("key1_def")
        with pytest.raises(ValueError):
            db.verify("key3")


def test_wrong_key_and_key_errors(tmp_path: Path):
    db_path = str(tmp_path / "crypto.bfrg")
    good_key = b"A" * 32
    bad_key = b"B" * 32

    with pytest.raises(ValueError):
        BinForge.create(db_path, cipher_key=b"short_key")

    with BinForge.create(db_path, cipher_key=good_key) as db:
        db.set("vault", Record("gold").encrypt())
        db["temp"] = 123
        del db["temp"]
        with pytest.raises(KeyError):
            _ = db["temp"]

    with BinForge.open(db_path, cipher_key=bad_key) as db:
        with pytest.raises(ValueError):
            _ = db["vault"]


def test_files_and_directories(tmp_path: Path):
    db_path = str(tmp_path / "assets.bfrg")
    src_dir = tmp_path / "src"
    out_dir = tmp_path / "out"

    (src_dir / "nested").mkdir(parents=True)
    (src_dir / "config.json").write_text('{"debug": true}', encoding="utf-8")
    (src_dir / "nested" / "sprite.bin").write_bytes(b"\x89PNG\r\n\x1a\n")

    single_file = tmp_path / "readme.txt"
    single_file.write_bytes(b"standalone file")

    with BinForge.create(db_path) as db:
        db.set_file("readme", str(single_file), opts=Record().hash())
        db.set_dir(
            "assets",
            str(src_dir),
            default_opts=Record().compress(),
            overrides={"config.json": Record().hash()},
        )

        assert db["readme"] == b"standalone file"
        assert db.verify("readme") is True
        assert db.verify("assets/config.json") is True

        db.extract_dir("assets", str(out_dir))

    assert (out_dir / "config.json").read_text(encoding="utf-8") == '{"debug": true}'
    assert (out_dir / "nested" / "sprite.bin").read_bytes() == b"\x89PNG\r\n\x1a\n"

    with BinForge.open(db_path) as db:
        removed = db.remove_dir("assets")
        assert removed == 3
        db.compact()
        assert db["readme"] == b"standalone file"


def test_open_mmap_readonly(tmp_path: Path):
    db_path = str(tmp_path / "mmap.bfrg")

    with BinForge.create(db_path) as db:
        db["score"] = 100500
        db.set("tag", Record("fast").hash())

    with BinForge.open_mmap(db_path) as ro:
        assert ro["score"] == 100500
        assert ro["tag"] == "fast"
        assert ro.verify("tag") is True

        with pytest.raises(RuntimeError):
            ro["score"] = 0


def test_struct_mode_and_dataclasses(tmp_path: Path):
    db_path = str(tmp_path / "structs.bfrg")
    key = b"S" * 32

    with BinForge.create(db_path, cipher_key=key) as db:
        sid = db.register_struct(
            Player,
            field_opts={"name": Record().encrypt().hash()},
        )
        assert sid == 0
        assert db.schemas() == {"Player": ["id", "name", "hp", "pos", "inventory"]}

        # Записываем и как @dataclass, и как обычный dict — оба сожмутся в Struct
        db["p1"] = Player(
            id=1, name="Alice", hp=100, pos=[1.5, 2.5], inventory=[10, 20]
        )
        db["p2"] = {
            "id": 2,
            "name": "Bob",
            "hp": 85,
            "pos": [3.0, 4.0],
            "inventory": [5],
        }

    expected_p1 = {
        "id": 1,
        "name": "Alice",
        "hp": 100,
        "pos": [1.5, 2.5],
        "inventory": [10, 20],
    }
    expected_p2 = {
        "id": 2,
        "name": "Bob",
        "hp": 85,
        "pos": [3.0, 4.0],
        "inventory": [5],
    }

    # Проверяем чтение в обычном ReadWrite режиме (BinForge.open)
    with BinForge.open(db_path, cipher_key=key) as rw:
        assert rw["p1"] == expected_p1
        assert rw.get_all() == {"p1": expected_p1, "p2": expected_p2}

    # Проверяем чтение в zero-copy mmap режиме (BinForge.open_mmap)
    with BinForge.open_mmap(db_path, cipher_key=key) as ro:
        assert ro.schemas() == {"Player": ["id", "name", "hp", "pos", "inventory"]}
        assert ro["p1"] == expected_p1
        assert ro["p2"] == expected_p2
