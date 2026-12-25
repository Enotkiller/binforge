import os
import tempfile
import unittest

from binforge import Archive, Reader


class TestBinForge(unittest.TestCase):
    def test_roundtrip_and_verify(self):
        key = bytes([1] * 32)
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "rt.bfrg")
            with Archive(db, tag=b"TEST", key=key) as a:
                a.set_bytes("plain", b"abc")
                a.set_bytes("sec", b"hello " * 100, compress=3, encrypt=True, hash=True)

            r = Reader(db, key=key, tag=b"TEST")
            self.assertEqual(len(r), 2)
            self.assertTrue(r.contains("plain"))
            self.assertEqual(r.get_bytes("plain"), b"abc")
            self.assertEqual(r.get_bytes("sec"), b"hello " * 100)
            self.assertFalse(r.verify("plain"))
            self.assertTrue(r.verify("sec"))

    def test_stream_and_dir_extract(self):
        key = bytes([5] * 32)
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src")
            out = os.path.join(tmp, "out")
            os.makedirs(os.path.join(src, "nested"))
            with open(os.path.join(src, "a.txt"), "wb") as f:
                f.write(b"alpha")
            with open(os.path.join(src, "nested", "b.bin"), "wb") as f:
                f.write(b"beta" * 200)

            raw_stream = bytes(i % 251 for i in range(1024))
            db = os.path.join(tmp, "dir.bfrg")
            with Archive(db, key=key) as a:
                count = a.set_dir("assets", src, compress=3)
                self.assertEqual(count, 2)
                a.set_stream_bytes(
                    "blob", raw_stream, chunk_size=256, compress=3, encrypt=True
                )

            r = Reader(db, key=key)
            chunks = list(r.stream_chunks("blob"))
            self.assertEqual(len(chunks), 4)
            self.assertEqual(b"".join(chunks), raw_stream)

            extracted = r.extract_dir("assets", out)
            self.assertEqual(extracted, 2)
            with open(os.path.join(out, "a.txt"), "rb") as f:
                self.assertEqual(f.read(), b"alpha")
            with open(os.path.join(out, "nested", "b.bin"), "rb") as f:
                self.assertEqual(f.read(), b"beta" * 200)

    def test_global_seal(self):
        key = bytes([42] * 32)
        with tempfile.TemporaryDirectory() as tmp:
            db = os.path.join(tmp, "sealed.bfrg")
            with Archive(db, tag=b"SEAL", key=key) as a:
                for i in range(50):
                    a.set_bytes(f"k{i}", b"data " * 40)
                a.seal(compress=3, encrypt=True)

            r = Reader(db, key=key, tag=b"SEAL")
            self.assertEqual(r.get_bytes("k10"), b"data " * 40)

    def test_set_many_and_dir_with_options(self):
        from binforge import EntryOptions

        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "src")
            os.makedirs(os.path.join(src, "nested"))
            with open(os.path.join(src, "a.txt"), "wb") as f:
                f.write(b"alpha")
            with open(os.path.join(src, "nested", "b.bin"), "wb") as f:
                f.write(b"beta" * 200)

            db = os.path.join(tmp, "batch.bfrg")
            with Archive(db) as a:
                a.set_many(
                    {
                        "cfg": b"v1",
                        "raw": b"plain",
                    },
                    options={
                        "cfg": EntryOptions(capacity=64, hash=True),
                    },
                )
                count = a.set_dir_with_options(
                    "assets",
                    src,
                    file_options={
                        "nested/b.bin": EntryOptions(compress=3, hash=True),
                    },
                )
                self.assertEqual(count, 2)

            r = Reader(db)
            self.assertEqual(r.get_bytes("cfg"), b"v1")
            self.assertEqual(r.get_bytes("raw"), b"plain")
            self.assertTrue(r.verify("cfg"))
            self.assertFalse(r.verify("raw"))
            self.assertEqual(r.get_bytes("assets/a.txt"), b"alpha")
            self.assertEqual(r.get_bytes("assets/nested/b.bin"), b"beta" * 200)
            self.assertFalse(r.verify("assets/a.txt"))
            self.assertTrue(r.verify("assets/nested/b.bin"))


if __name__ == "__main__":
    unittest.main()
