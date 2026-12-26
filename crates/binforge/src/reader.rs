use std::fs::File;
use std::io::Write;
use std::path::Path;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use binforge_format::{Bytes, Decode, Head, TableView, head_flags, rec_flags};
use memmap2::Mmap;

use crate::errors::{BResult, Error};

enum Backing {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl Backing {
    fn as_slice(&self) -> &[u8] {
        match self {
            Backing::Mmap(m) => &m[..],
            Backing::Owned(v) => v.as_slice(),
        }
    }
}

/// Iterator over decoded chunks of a streamed entry.
pub struct ChunkIter<'a> {
    stored: &'a [u8],
    flags: u8,
    extra: &'a [u8],
    key: Option<[u8; 32]>,
    index: usize,
    total_chunks: usize,
}

impl<'a> Iterator for ChunkIter<'a> {
    type Item = BResult<Vec<u8>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.index >= self.total_chunks {
            return None;
        }
        let idx = self.index;
        self.index += 1;
        Some(crate::stream::open_chunk(
            self.stored,
            self.flags,
            self.extra,
            idx,
            self.key.as_ref(),
        ))
    }
}

#[doc = include_str!("../docs/reader.md")]
pub struct Reader {
    backing: Backing,
    pub head: Head,
    pub cipher_key: Option<[u8; 32]>,
}

impl Reader {
    /// Opens a `.bfrg` archive for reading.
    ///
    /// - `cipher_key`: required if the archive is globally encrypted or contains encrypted entries.
    /// - `expect_tag`: if `Some(tag)`, returns [`Error::InvalidMagic`] when the header tag does not match.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Reader;
    ///
    /// let r = Reader::open("demo.bfrg", None, Some(*b"DEMO"))?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn open(
        path: impl AsRef<Path>,
        cipher_key: Option<[u8; 32]>,
        expect_tag: Option<[u8; 4]>,
    ) -> BResult<Self> {
        let file = File::open(path)?;
        let map = unsafe { Mmap::map(&file)? };

        let mut cursor = &map[..];
        let head = Head::decode(&mut cursor)?;

        if let Some(expected) = expect_tag
            && head.custom_magic != Some(expected)
        {
            return Err(Error::InvalidMagic);
        }

        let is_global_enc = head.flags & head_flags::GLOBAL_ENCRYPT != 0;
        let is_global_cmp = head.flags & head_flags::GLOBAL_COMPRESS != 0;

        let backing = if is_global_enc || is_global_cmp {
            let mut body = cursor.to_vec();

            if is_global_enc {
                let key = cipher_key.ok_or_else(|| Error::MissingKey("global".to_string()))?;
                let nonce_bytes = head
                    .global_nonce
                    .ok_or_else(|| Error::Crypto("missing global nonce".to_string()))?;
                let cipher = Aes256Gcm::new((&key).into());
                let nonce = Nonce::from(nonce_bytes);
                body = cipher
                    .decrypt(&nonce, body.as_ref())
                    .map_err(|_| Error::Crypto("global decryption failed".to_string()))?;
            }

            if is_global_cmp {
                body = zstd::decode_all(body.as_slice())
                    .map_err(|e| Error::Compression(e.to_string()))?;
            }

            Backing::Owned(body)
        } else {
            Backing::Mmap(map)
        };

        Ok(Self {
            backing,
            head,
            cipher_key,
        })
    }

    /// Parses and returns a zero-copy view of the archive's record table.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Reader;
    ///
    /// let r = Reader::open("demo.bfrg", None, None)?;
    /// let table = r.table()?;
    /// for i in 0..table.count {
    ///     let rec = table.entry(i)?;
    ///     let key = std::str::from_utf8(table.key_of(&rec)?).unwrap();
    ///     println!("{key}: {} bytes", rec.stored_size);
    /// }
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn table(&self) -> BResult<TableView<'_>> {
        let bytes = self.backing.as_slice();
        let start = self.head.table_offset as usize;
        let end = start + self.head.table_size as usize;
        Ok(TableView::parse(&bytes[start..end], self.head.widths)?)
    }

    /// Reads and decodes the entry stored under `key` using the archive's default `cipher_key`.
    ///
    /// Returns `Ok(None)` if the key does not exist.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Reader;
    ///
    /// let r = Reader::open("demo.bfrg", None, None)?;
    /// let score: Option<u32> = r.get("score")?;
    /// println!("{score:?}");
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn get<T: Decode>(&self, key: &str) -> BResult<Option<T>> {
        self.get_inner(key, self.cipher_key.as_ref())
    }

    /// Reads and decodes an entry encrypted with a per-entry `custom_key`.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Reader;
    ///
    /// let personal_key = [42u8; 32];
    /// let r = Reader::open("demo.bfrg", None, None)?;
    /// let secret: Option<String> = r.get_with_key("token", &personal_key)?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn get_with_key<T: Decode>(&self, key: &str, custom_key: &[u8; 32]) -> BResult<Option<T>> {
        self.get_inner(key, Some(custom_key))
    }

    fn get_inner<T: Decode>(&self, key: &str, cipher_key: Option<&[u8; 32]>) -> BResult<Option<T>> {
        let table = self.table()?;
        let Some(rec) = table.find(key.as_bytes())? else {
            return Ok(None);
        };

        let bytes = self.backing.as_slice();
        let start = rec.offset as usize;
        let end = start + rec.stored_size as usize;
        let stored = &bytes[start..end];

        let extra = if rec.flags & rec_flags::HAS_EXTRA != 0 {
            &table.extras[rec.extra_off as usize..]
        } else {
            &[]
        };

        let opened = crate::pipeline::open(stored, rec.flags, extra, cipher_key)?;
        let mut cursor = opened.as_ref();

        Ok(Some(T::decode(&mut cursor)?))
    }

    /// Returns an iterator over the decoded chunks of a streamed entry.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Reader;
    ///
    /// let r = Reader::open("stream.bfrg", None, None)?;
    /// for chunk in r.stream_chunks("clip.bin", None)? {
    ///     let data = chunk?;
    ///     println!("chunk len: {}", data.len());
    /// }
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn stream_chunks(
        &self,
        key: &str,
        custom_key: Option<&[u8; 32]>,
    ) -> BResult<ChunkIter<'_>> {
        let table = self.table()?;
        let rec = table
            .find(key.as_bytes())?
            .ok_or_else(|| Error::NotFound(key.to_string()))?;

        let bytes = self.backing.as_slice();
        let start = rec.offset as usize;
        let end = start + rec.stored_size as usize;
        let stored = &bytes[start..end];
        let extra = &table.extras[rec.extra_off as usize..];

        let total_chunks = if extra.len() >= 8 {
            u32::from_le_bytes(extra[4..8].try_into().unwrap()) as usize
        } else {
            0
        };

        let key_owned = custom_key.copied().or(self.cipher_key);

        Ok(ChunkIter {
            stored,
            flags: rec.flags,
            extra,
            key: key_owned,
            index: 0,
            total_chunks,
        })
    }

    /// Extracts an entry (regular or streamed) directly to `output_path`.
    ///
    /// Returns `Ok(false)` if the key was not found.
    pub fn get_file(
        &self,
        key: &str,
        output_path: impl AsRef<Path>,
        custom_key: Option<&[u8; 32]>,
    ) -> BResult<bool> {
        let table = self.table()?;
        let Some(rec) = table.find(key.as_bytes())? else {
            return Ok(false);
        };

        let out_path = output_path.as_ref();
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        if rec.flags & rec_flags::STREAM != 0 {
            let mut file = File::create(out_path)?;
            for chunk in self.stream_chunks(key, custom_key)? {
                let data = chunk?;
                file.write_all(&data)?;
            }
            return Ok(true);
        }

        let bytes = self.backing.as_slice();
        let start = rec.offset as usize;
        let end = start + rec.stored_size as usize;
        let stored = &bytes[start..end];

        let extra = if rec.flags & rec_flags::HAS_EXTRA != 0 {
            &table.extras[rec.extra_off as usize..]
        } else {
            &[]
        };

        let cipher_key = custom_key.or(self.cipher_key.as_ref());
        let opened = crate::pipeline::open(stored, rec.flags, extra, cipher_key)?;
        let mut cursor = opened.as_ref();
        let raw = Bytes::decode(&mut cursor)?;
        std::fs::write(out_path, &raw.0)?;
        Ok(true)
    }

    /// Extracts all entries matching `prefix/` into `output_dir`.
    ///
    /// Returns the number of extracted files.
    pub fn extract_dir(
        &self,
        prefix: &str,
        output_dir: impl AsRef<Path>,
        custom_key: Option<&[u8; 32]>,
    ) -> BResult<usize> {
        let table = self.table()?;
        let out_root = output_dir.as_ref();
        let norm_prefix = prefix.trim_end_matches('/');
        let mut count = 0usize;

        for i in 0..table.count {
            let rec = table.entry(i)?;
            let key = std::str::from_utf8(table.key_of(&rec)?)
                .map_err(binforge_format::FormatError::Utf8)?;

            let rel = if norm_prefix.is_empty() {
                key
            } else if let Some(rest) = key
                .strip_prefix(norm_prefix)
                .and_then(|s| s.strip_prefix('/'))
            {
                rest
            } else {
                continue;
            };

            let target = out_root.join(rel);
            self.get_file(key, &target, custom_key)?;
            count += 1;
        }

        Ok(count)
    }

    /// Verifies the stored SHA-256 hash of `key`.
    ///
    /// Returns `Ok(true)` if valid, `Ok(false)` if the entry has no hash or is missing,
    /// and [`Error::HashMismatch`] if the data is corrupted.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Reader;
    ///
    /// let r = Reader::open("demo.bfrg", None, None)?;
    /// assert!(r.verify("greeting", None)?);
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn verify(&self, key: &str, custom_key: Option<&[u8; 32]>) -> BResult<bool> {
        let table = self.table()?;
        let Some(rec) = table.find(key.as_bytes())? else {
            return Ok(false);
        };

        let bytes = self.backing.as_slice();
        let stored = &bytes[rec.offset as usize..][..rec.stored_size as usize];
        let extra = if rec.flags & rec_flags::HAS_EXTRA != 0 {
            &table.extras[rec.extra_off as usize..]
        } else {
            &[]
        };

        let cipher_key = custom_key.or(self.cipher_key.as_ref());
        crate::pipeline::verify(stored, rec.flags, extra, cipher_key)
    }
}
