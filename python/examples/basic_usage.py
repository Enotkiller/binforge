import tempfile
from pathlib import Path

from binforge import BinForge, Record


def main():
    key = b"0123456789abcdef0123456789abcdef"

    with tempfile.TemporaryDirectory() as tmp:
        db_path = str(Path(tmp) / "game_save.bfrg")

        with BinForge.create(db_path, cipher_key=key) as db:
            db["player_name"] = "Arthur"
            db["hp"] = Record(100).capacity(64).hash()

            # Обычное обновление сохраняет capacity(64) и hash()
            db["hp"] = 85

            # Пакетная параллельная запись через rayon
            db.set_many(
                {
                    "config": {"difficulty": "hard", "sound": True},
                    "session_token": Record("secret-jwt-token")
                    .compress()
                    .encrypt()
                    .hash(),
                },
                default_opts=Record().compress(),
            )

        with BinForge.open_mmap(db_path, cipher_key=key) as ro:
            print("Player:", ro["player_name"])
            print("HP:", ro["hp"], "| Verified:", ro.verify("hp"))
            print(
                "Token:", ro["session_token"], "| Verified:", ro.verify("session_token")
            )


if __name__ == "__main__":
    main()
