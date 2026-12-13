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


def main():
    key = b"K" * 32

    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "accounts.bfrg")

        with BinForge.create(db_path, cipher_key=key, struct_mode=True) as db:
            db.register_struct(
                Account,
                field_opts={
                    "username": Record().capacity(64),
                    "password_hash": Record().encrypt().hash(),
                    "inventory": Record().compress(),
                },
            )

            # Теперь можно передавать и обычные значения, и Record(...) — тайпчекер полностью доволен!
            acc = Account(
                id=1,
                username=Record("Alice").hash(),
                password_hash="argon2id$secret_hash_1",
                inventory=[10, 20, 30, 40],
            )
            db["acc_1"] = Record(acc).hash().capacity(512)

            # Или через set_struct с чистым датаклассом (если сам класс менять не хочется)
            plain_acc = Account(
                id=2,
                username="Bob",
                password_hash="argon2id$secret_hash_2",
                inventory=[99, 100],
            )
            db.set_struct(
                "acc_2",
                "Account",
                {
                    "id": plain_acc.id,
                    "username": plain_acc.username,
                    "password_hash": plain_acc.password_hash,
                    "inventory": Record(plain_acc.inventory).hash(),
                },
                opts=Record().hash(),
            )

        with BinForge.open_mmap(db_path, cipher_key=key) as ro:
            print("acc_1:", ro["acc_1"])
            print("Verify full struct acc_1:", ro.verify_struct("acc_1"))
            print(
                "Verify field acc_1.password_hash:",
                ro.verify_field("acc_1", "password_hash"),
            )
            print("Verify full struct acc_2:", ro.verify_struct("acc_2"))


if __name__ == "__main__":
    main()
