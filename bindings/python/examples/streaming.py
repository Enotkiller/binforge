import os
import tempfile

from binforge import Archive, Reader

key = bytes([9] * 32)
payload = bytes(i % 256 for i in range(1024 * 10))

with tempfile.TemporaryDirectory() as tmp:
    db_path = os.path.join(tmp, "stream.bfrg")
    out_path = os.path.join(tmp, "restored.bin")

    with Archive(db_path, key=key) as a:
        a.set_stream_bytes(
            "video/clip.bin", payload, chunk_size=1024, compress=3, encrypt=True
        )

    r = Reader(db_path, key=key)
    reassembled = bytearray()
    for idx, chunk in enumerate(r.stream_chunks("video/clip.bin")):
        reassembled.extend(chunk)
        if idx == 0:
            print(f"Chunk #0 size: {len(chunk)} bytes")

    assert bytes(reassembled) == payload
    r.get_file("video/clip.bin", out_path)
    print("Restored file size:", os.path.getsize(out_path), "bytes")
