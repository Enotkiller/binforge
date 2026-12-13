import tempfile
from dataclasses import dataclass
from pathlib import Path

from binforge import BinForge, Field, Record


@dataclass
class Account:
    id: int
    username: Field[str]
    password_hash: str
    inventory: Field[list[int]]


def main() -> None:
    key = b"K" * 32

    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "accounts.bfrg")

        with BinForge.create(db_path, cipher_key=key, struct_mode=True) as db:
            # Reserve field_capacity=255 (1-byte u8 field indices; set >255 to pre-allocate u16)
            db.register_struct(
                Account,
                field_opts={
                    "username": Record().capacity(64),
                    "password_hash": Record().encrypt().hash(),
                    "inventory": Record().compress(),
                },
                field_capacity=255,
            )

            # Plain values and Record(...) wrappers work seamlessly together
            acc_1 = Account(
                id=1,
                username=Record("Alice").hash(),
                password_hash="argon2id$secret_hash_1",
                inventory=[10, 20, 30, 40],
            )
            db["acc_1"] = Record(acc_1).hash().capacity(512)

            # Explicit set_struct with per-field overrides
            db.set_struct(
                "acc_2",
                "Account",
                {
                    "id": 2,
                    "username": "Bob",
                    "password_hash": "argon2id$secret_hash_2",
                    "inventory": Record([99, 100]).hash(),
                },
                opts=Record().hash(),
            )

        with BinForge.open_mmap(db_path, cipher_key=key) as ro:
            print("Verify full struct acc_1:", ro.verify_struct("acc_1"))
            print(
                "Verify field acc_1.password_hash:",
                ro.verify_field("acc_1", "password_hash"),
            )
            print("Verify full struct acc_2:", ro.verify_struct("acc_2"))

            # Parallel zero-copy read across all CPU cores via rayon
            all_records = ro.get_all()
            print("Loaded all records in parallel:", all_records)


if __name__ == "__main__":
    main()
