import os
import tempfile

from binforge import Archive, EntryOptions, Reader


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        src = os.path.join(tmp, "assets")
        os.makedirs(os.path.join(src, "nested"))
        with open(os.path.join(src, "readme.txt"), "wb") as f:
            f.write(b"plain readme")
        with open(os.path.join(src, "nested", "data.bin"), "wb") as f:
            f.write(b"repeating binary payload; " * 100)

        db_path = os.path.join(tmp, "batch_demo.bfrg")
        with Archive(db_path) as a:
            a.set_many(
                {
                    "config": b'{"fps": 144}',
                    "banner": b"welcome",
                },
                options={
                    "config": EntryOptions(capacity=256, hash=True),
                },
            )
            count = a.set_dir_with_options(
                "assets",
                src,
                file_options={
                    "nested/data.bin": EntryOptions(compress=3, hash=True),
                },
            )
            print(f"Packed {count} files from directory")

        r = Reader(db_path)
        print("Keys:", r.keys())
        print("config verified:", r.verify("config"))
        print("banner verified:", r.verify("banner"))
        print("assets/nested/data.bin verified:", r.verify("assets/nested/data.bin"))


if __name__ == "__main__":
    main()
