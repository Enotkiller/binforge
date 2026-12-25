import os
import tempfile

from binforge import Archive, Reader

key = bytes([7] * 32)
tag = b"DEMO"

with tempfile.TemporaryDirectory() as tmp:
    db_path = os.path.join(tmp, "demo.bfrg")
    sealed_path = os.path.join(tmp, "sealed.bfrg")

    with Archive(db_path, tag=tag, key=key) as a:
        a.set_bytes(
            "greeting", b"hello from python!", compress=3, encrypt=True, hash=True
        )
        a.set_bytes("note", b"v1", capacity=64)
        a.commit()
        a.set_bytes("note", b"v2 updated in place")

    r = Reader(db_path, key=key, tag=tag)
    print("Keys    :", r.keys())
    print("Greeting:", r.get_bytes("greeting"))
    print("Note    :", r.get_bytes("note"))
    print("Verified:", r.verify("greeting"))

    with Archive(sealed_path, tag=b"SEAL", key=key) as a:
        for i in range(100):
            a.set_bytes(f"log_{i}", b"repeating log line; " * 20)
        a.seal(compress=3, encrypt=True)

    sr = Reader(sealed_path, key=key, tag=b"SEAL")
    print(
        "Sealed entries:", len(sr), "disk size:", os.path.getsize(sealed_path), "bytes"
    )
