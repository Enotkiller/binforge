import shutil
import tempfile
from pathlib import Path

from binforge import BinForge, Record


def main() -> None:
    key = b"F" * 32
    tmp_dir = Path(tempfile.mkdtemp(prefix="binforge_py_files_"))

    try:
        src_dir = tmp_dir / "workspace"
        (src_dir / "sub").mkdir(parents=True)

        note_file = tmp_dir / "notes.md"
        note_file.write_text(
            "# Заметки\nВажный файл внутри архива.\n", encoding="utf-8"
        )

        (src_dir / "settings.json").write_text(
            '{"theme": "dark", "fps": 144}\n', encoding="utf-8"
        )
        (src_dir / "sub" / "blob.bin").write_bytes(b"\x5a" * 2048)

        archive_path = str(tmp_dir / "files_and_dirs.bfrg")
        extracted_dir = tmp_dir / "extracted"

        with BinForge.create(archive_path, cipher_key=key) as db:
            # 1. Запись одного файла
            db.set_file(
                "notes",
                str(note_file),
                opts=Record().compress().encrypt().hash(),
            )

            # 2. Запись директории с общими опциями и переопределением для sub/blob.bin
            db.set_dir(
                "ws",
                str(src_dir),
                default_opts=Record().compress(),
                overrides={
                    "sub/blob.bin": Record().compress().encrypt().hash(),
                },
            )

        with BinForge.open_mmap(archive_path, cipher_key=key) as ro:
            print("Verified notes:", ro.verify("notes"))
            print("Verified ws/sub/blob.bin:", ro.verify("ws/sub/blob.bin"))

            notes_data: bytes = ro["notes"]
            print("notes.md content:\n" + notes_data.decode("utf-8").strip())

            print("ws entries:", ro["ws"])
            ro.extract_dir("ws", str(extracted_dir))
            print(
                "Extracted settings.json:",
                (extracted_dir / "settings.json").read_text(encoding="utf-8").strip(),
            )

        # 3. Удаление директории и компактная пересборка файла
        with BinForge.open(archive_path, cipher_key=key) as rw:
            removed = rw.remove_dir("ws")
            rw.compact()
            print("Removed records from 'ws':", removed)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
