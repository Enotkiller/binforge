use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use binforge_format::{Bytes, Encode, Head, RecordEntry, Widths, head_flags, min_width};

use crate::errors::{BResult, Error};
use crate::options::EntryOptions;

pub struct Pending {
    pub val_type: u8,
    pub flags: u8,
    pub data: Vec<u8>,
    pub extra: Vec<u8>,
    pub capacity: Option<u64>,
    pub offset: Option<u64>,
    pub slot_size: u64,
    pub data_dirty: bool,
}

#[doc = include_str!("../docs/writer.md")]
pub struct Writer {
    path: PathBuf,
    file: File,
    pub head: Head,
    records: BTreeMap<String, Pending>,
    pub cipher_key: Option<[u8; 32]>,
    heap_end: u64,
    dirty: bool,
}

impl Writer {
    /// Creates a new `.bfrg` archive file (truncating it if it already exists).
    ///
    /// - `custom_magic`: optional 4-byte application tag stored in the header.
    /// - `cipher_key`: optional 32-byte AES-256-GCM key for encrypted entries or [`Writer::seal`].
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Writer;
    ///
    /// let key = [7u8; 32];
    /// let mut w = Writer::create("data.bfrg", Some(*b"DEMO"), Some(key))?;
    /// w.close()?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn create(
        path: impl AsRef<Path>,
        custom_magic: Option<[u8; 4]>,
        cipher_key: Option<[u8; 32]>,
    ) -> BResult<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)?;

        let mut flags = 0u16;
        if custom_magic.is_some() {
            flags |= head_flags::HAS_CUSTOM_MAGIC;
        }

        let head = Head {
            flags,
            table_offset: 0,
            table_size: 0,
            widths: Widths {
                key_off_w: 1,
                key_len_w: 1,
                offset_w: 1,
                size_w: 1,
                extra_off_w: 1,
            },
            custom_magic,
            global_nonce: None,
        };

        let heap_end = head.disk_size() as u64;

        let mut writer = Self {
            path,
            file,
            head,
            records: BTreeMap::new(),
            cipher_key,
            heap_end,
            dirty: true,
        };

        writer.write_head_and_table()?;
        Ok(writer)
    }

    /// Encodes and stores a value under `key` using default [`EntryOptions`].
    ///
    /// Changes are flushed to disk on [`Writer::commit`] or [`Writer::close`].
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Writer;
    ///
    /// let mut w = Writer::create("data.bfrg", None, None)?;
    /// w.set("score", &100u32)?;
    /// w.close()?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn set<T: Encode>(&mut self, key: impl Into<String>, value: &T) -> BResult<()> {
        self.set_with(key, value, EntryOptions::new())
    }

    /// Encodes and stores a value under `key` with custom [`EntryOptions`].
    ///
    /// # Example
    /// ```no_run
    /// use binforge::{EntryOptions, Writer};
    ///
    /// let mut w = Writer::create("data.bfrg", None, None)?;
    /// w.set_with(
    ///     "greeting",
    ///     &"hello".to_string(),
    ///     EntryOptions::new().compress(3).hash().capacity(64),
    /// )?;
    /// w.close()?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn set_with<T: Encode>(
        &mut self,
        key: impl Into<String>,
        value: &T,
        opts: EntryOptions,
    ) -> BResult<()> {
        let key = key.into();
        let mut raw = Vec::new();
        value.encode(&mut raw);

        let cipher_key = if opts.encrypt {
            Some(
                opts.custom_key
                    .or(self.cipher_key)
                    .ok_or_else(|| Error::MissingKey(key.clone()))?,
            )
        } else {
            None
        };

        let sealed = crate::pipeline::seal(&raw, &opts, cipher_key.as_ref())?;
        let new_len = sealed.data.len() as u64;

        let (offset, slot_size) = if let Some(old) = self.records.get(&key)
            && let Some(old_off) = old.offset
            && new_len <= old.slot_size
        {
            (Some(old_off), old.slot_size)
        } else {
            let slot = opts.capacity.unwrap_or(new_len).max(new_len);
            (None, slot)
        };

        self.records.insert(
            key,
            Pending {
                val_type: T::TYPE_ID,
                flags: sealed.flags,
                data: sealed.data,
                extra: sealed.extra,
                capacity: opts.capacity,
                offset,
                slot_size,
                data_dirty: true,
            },
        );

        self.dirty = true;
        Ok(())
    }

    /// Stores a map of key-value pairs with optional per-key [`EntryOptions`].
    ///
    /// # Example
    /// ```no_run
    /// use std::collections::HashMap;
    /// use binforge::{EntryOptions, Writer};
    ///
    /// let mut w = Writer::create("data.bfrg", None, None)?;
    /// let items = HashMap::from([("k1".into(), "v1".to_string()), ("k2".into(), "v2".to_string())]);
    /// let opts = HashMap::from([("k1".into(), EntryOptions::new().capacity(64).hash())]);
    /// w.set_many(items, &opts, &EntryOptions::new())?;
    /// w.close()?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn set_many<T: Encode>(
        &mut self,
        items: HashMap<String, T>,
        options: &HashMap<String, EntryOptions>,
        default_opts: &EntryOptions,
    ) -> BResult<()> {
        for (key, value) in items {
            let opts = options.get(&key).unwrap_or(default_opts).clone();
            self.set_with(key, &value, opts)?;
        }
        Ok(())
    }

    /// Splits raw bytes into chunks of `chunk_size` and stores them as a streamable entry.
    ///
    /// Chunks can be read sequentially or by index via [`Reader::stream_chunks`](crate::Reader::stream_chunks).
    ///
    /// # Example
    /// ```no_run
    /// use binforge::{EntryOptions, Writer};
    ///
    /// let mut w = Writer::create("stream.bfrg", None, None)?;
    /// let payload = vec![0u8; 4096];
    /// w.set_stream_bytes("clip.bin", &payload, 1024, EntryOptions::new().compress(3))?;
    /// w.close()?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn set_stream_bytes(
        &mut self,
        key: impl Into<String>,
        raw: &[u8],
        chunk_size: u32,
        opts: EntryOptions,
    ) -> BResult<()> {
        let key = key.into();
        let zstd_level = opts.compress_level;
        let cipher_key = if opts.encrypt {
            Some(
                opts.custom_key
                    .or(self.cipher_key)
                    .ok_or_else(|| Error::MissingKey(key.clone()))?,
            )
        } else {
            None
        };

        let (data, extra, flags) =
            crate::stream::seal_stream(raw, chunk_size, zstd_level, cipher_key.as_ref())?;
        let new_len = data.len() as u64;
        let slot_size = opts.capacity.unwrap_or(new_len).max(new_len);

        self.records.insert(
            key,
            Pending {
                val_type: <Bytes as Encode>::TYPE_ID,
                flags,
                data,
                extra,
                capacity: opts.capacity,
                offset: None,
                slot_size,
                data_dirty: true,
            },
        );
        self.dirty = true;
        Ok(())
    }

    /// Reads a file from disk and writes it into the archive under `key`.
    ///
    /// If `chunk_size` is `Some(size)`, the file is stored as a chunked stream.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::{EntryOptions, Writer};
    ///
    /// let mut w = Writer::create("data.bfrg", None, None)?;
    /// w.set_file("readme.txt", "./README.md", EntryOptions::new().compress(3), None)?;
    /// w.close()?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn set_file(
        &mut self,
        key: impl Into<String>,
        file_path: impl AsRef<Path>,
        opts: EntryOptions,
        chunk_size: Option<u32>,
    ) -> BResult<()> {
        let raw = std::fs::read(file_path)?;
        if let Some(cs) = chunk_size {
            self.set_stream_bytes(key, &raw, cs, opts)
        } else {
            self.set_with(key, &Bytes(raw), opts)
        }
    }

    /// Recursively packs all files from `dir_path` under `prefix/` using uniform options.
    ///
    /// Returns the number of files written.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::{EntryOptions, Writer};
    ///
    /// let mut w = Writer::create("assets.bfrg", None, None)?;
    /// let count = w.set_dir("assets", "./assets", EntryOptions::new().compress(3), None)?;
    /// println!("Packed {count} files");
    /// w.close()?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn set_dir(
        &mut self,
        prefix: &str,
        dir_path: impl AsRef<Path>,
        opts: EntryOptions,
        chunk_size: Option<u32>,
    ) -> BResult<usize> {
        let empty = HashMap::new();
        self.set_dir_with_options(prefix, dir_path, &empty, &opts, chunk_size)
    }

    /// Recursively packs all files from `dir_path` with optional per-file [`EntryOptions`].
    ///
    /// Keys in `file_options` match either the relative path or the file name.
    /// Returns the number of files written.
    pub fn set_dir_with_options(
        &mut self,
        prefix: &str,
        dir_path: impl AsRef<Path>,
        file_options: &HashMap<String, EntryOptions>,
        default_opts: &EntryOptions,
        chunk_size: Option<u32>,
    ) -> BResult<usize> {
        struct DirCtx<'a> {
            root: &'a Path,
            prefix: &'a str,
            file_options: &'a HashMap<String, EntryOptions>,
            default_opts: &'a EntryOptions,
            chunk_size: Option<u32>,
        }

        fn visit(w: &mut Writer, dir: &Path, ctx: &DirCtx<'_>, count: &mut usize) -> BResult<()> {
            for entry in std::fs::read_dir(dir)? {
                let entry = entry?;
                let path = entry.path();
                if path.is_dir() {
                    visit(w, &path, ctx, count)?;
                } else if path.is_file() {
                    let rel = path
                        .strip_prefix(ctx.root)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    let fname = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();

                    let key = if ctx.prefix.is_empty() {
                        rel.clone()
                    } else {
                        format!("{}/{rel}", ctx.prefix.trim_end_matches('/'))
                    };

                    let opts = ctx
                        .file_options
                        .get(&rel)
                        .or_else(|| ctx.file_options.get(&fname))
                        .unwrap_or(ctx.default_opts)
                        .clone();

                    w.set_file(key, &path, opts, ctx.chunk_size)?;
                    *count += 1;
                }
            }
            Ok(())
        }

        let root = dir_path.as_ref();
        let ctx = DirCtx {
            root,
            prefix,
            file_options,
            default_opts,
            chunk_size,
        };
        let mut count = 0;
        visit(self, root, &ctx, &mut count)?;
        Ok(count)
    }

    /// Marks an entry for removal. Returns `true` if the key existed.
    ///
    /// Call [`Writer::compact`] to reclaim disk space occupied by removed entries.
    pub fn remove(&mut self, key: &str) -> bool {
        let removed = self.records.remove(key).is_some();
        if removed {
            self.dirty = true;
        }
        removed
    }

    /// Flushes all dirty entries and rewrites the header and record table.
    ///
    /// Entries with pre-allocated `capacity` are overwritten in place when the new data fits.
    pub fn commit(&mut self) -> BResult<()> {
        if !self.dirty {
            return Ok(());
        }

        let append_start = self.heap_end;
        let mut append_buf: Vec<u8> = Vec::new();

        for pending in self.records.values_mut() {
            if !pending.data_dirty {
                continue;
            }

            let pad = pending.slot_size.saturating_sub(pending.data.len() as u64) as usize;

            match pending.offset {
                Some(off) => {
                    self.file.seek(SeekFrom::Start(off))?;
                    self.file.write_all(&pending.data)?;
                    if pad > 0 {
                        self.file.write_all(&vec![0u8; pad])?;
                    }
                }
                None => {
                    let off = self.heap_end;
                    self.heap_end += pending.slot_size;
                    pending.offset = Some(off);

                    append_buf.extend_from_slice(&pending.data);
                    if pad > 0 {
                        append_buf.resize(append_buf.len() + pad, 0);
                    }
                }
            }

            pending.data_dirty = false;
        }

        if !append_buf.is_empty() {
            self.file.seek(SeekFrom::Start(append_start))?;
            self.file.write_all(&append_buf)?;
        }

        self.write_head_and_table()?;
        self.dirty = false;
        Ok(())
    }

    /// Compresses and/or encrypts the entire archive body and table as a single block, then closes it.
    ///
    /// Globally sealed archives are smaller, but do not support in-place updates.
    ///
    /// # Example
    /// ```no_run
    /// use binforge::Writer;
    ///
    /// let key = [7u8; 32];
    /// let mut w = Writer::create("sealed.bfrg", Some(*b"SEAL"), Some(key))?;
    /// w.set("log", &"repeating line; ".repeat(100))?;
    /// w.seal(Some(3), true)?;
    /// # Ok::<(), binforge::Error>(())
    /// ```
    pub fn seal(mut self, compress_level: Option<i32>, encrypt: bool) -> BResult<()> {
        let mut flags =
            self.head.flags & !(head_flags::GLOBAL_COMPRESS | head_flags::GLOBAL_ENCRYPT);
        let mut global_nonce = None;

        if compress_level.is_some() {
            flags |= head_flags::GLOBAL_COMPRESS;
        }

        let cipher_key = if encrypt {
            let key = self
                .cipher_key
                .ok_or_else(|| Error::MissingKey("global".to_string()))?;
            flags |= head_flags::GLOBAL_ENCRYPT;
            global_nonce = Some(rand::random::<[u8; 12]>());
            Some(key)
        } else {
            None
        };

        let mut payload = Vec::new();
        let mut offsets = Vec::with_capacity(self.records.len());

        for pending in self.records.values() {
            offsets.push(payload.len() as u64);
            payload.extend_from_slice(&pending.data);
        }

        let table_offset = payload.len() as u64;
        let (table_bytes, _) = self.build_head_and_table(&offsets, table_offset);
        payload.extend_from_slice(&table_bytes);

        let mut final_body = if let Some(level) = compress_level {
            zstd::encode_all(payload.as_slice(), level)
                .map_err(|e| Error::Compression(e.to_string()))?
        } else {
            payload
        };

        if let (Some(key), Some(nonce_bytes)) = (cipher_key, global_nonce) {
            let cipher = Aes256Gcm::new((&key).into());
            let nonce = Nonce::from(nonce_bytes);
            final_body = cipher
                .encrypt(&nonce, final_body.as_ref())
                .map_err(|_| Error::Crypto("global encryption failed".to_string()))?;
        }

        self.head.flags = flags;
        self.head.global_nonce = global_nonce;

        let mut head_bytes = Vec::with_capacity(self.head.disk_size());
        self.head.encode(&mut head_bytes);

        self.file.rewind()?;
        self.file.write_all(&head_bytes)?;
        self.file.write_all(&final_body)?;
        self.file
            .set_len((head_bytes.len() + final_body.len()) as u64)?;
        self.file.sync_all()?;

        Ok(())
    }

    /// Reclaims unused space in place after removing or shrinking entries.
    pub fn compact(&mut self) -> BResult<()> {
        self.compact_with(false)
    }

    /// Compacts the archive either in place (`via_temp = false`) or atomically via a `.tmp` file (`via_temp = true`).
    pub fn compact_with(&mut self, via_temp: bool) -> BResult<()> {
        if via_temp {
            self.compact_via_temp()
        } else {
            self.compact_in_place()
        }
    }

    fn compact_in_place(&mut self) -> BResult<()> {
        let heap_start = self.head.disk_size() as u64;
        self.heap_end = heap_start;

        for pending in self.records.values_mut() {
            let len = pending.data.len() as u64;
            pending.slot_size = pending.capacity.unwrap_or(len).max(len);
            pending.offset = None;
            pending.data_dirty = true;
        }

        self.dirty = true;
        self.commit()
    }

    fn compact_via_temp(&mut self) -> BResult<()> {
        let tmp_path = self.path.with_extension("tmp");
        let mut tmp_file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;

        let heap_start = self.head.disk_size() as u64;
        let mut new_heap_end = heap_start;

        tmp_file.seek(SeekFrom::Start(heap_start))?;
        let mut new_offsets = Vec::with_capacity(self.records.len());

        for pending in self.records.values() {
            let len = pending.data.len() as u64;
            let slot = pending.capacity.unwrap_or(len).max(len);
            let off = new_heap_end;

            tmp_file.write_all(&pending.data)?;
            let pad = slot.saturating_sub(len);
            if pad > 0 {
                tmp_file.write_all(&vec![0u8; pad as usize])?;
            }

            new_offsets.push((off, slot));
            new_heap_end += slot;
        }

        let offsets_only: Vec<u64> = new_offsets.iter().map(|(off, _)| *off).collect();
        let (table_bytes, head_bytes) = self.build_head_and_table(&offsets_only, new_heap_end);

        tmp_file.seek(SeekFrom::Start(new_heap_end))?;
        tmp_file.write_all(&table_bytes)?;
        tmp_file.rewind()?;
        tmp_file.write_all(&head_bytes)?;
        tmp_file.sync_all()?;

        std::fs::rename(&tmp_path, &self.path)?;

        self.file = tmp_file;
        self.heap_end = new_heap_end;
        for (pending, (off, slot)) in self.records.values_mut().zip(new_offsets) {
            pending.offset = Some(off);
            pending.slot_size = slot;
            pending.data_dirty = false;
        }
        self.dirty = false;

        Ok(())
    }

    fn build_head_and_table(&mut self, offsets: &[u64], table_offset: u64) -> (Vec<u8>, Vec<u8>) {
        let mut key_block = Vec::new();
        let mut extra_block = Vec::new();
        let mut entries = Vec::with_capacity(self.records.len());

        let mut max_key_off = 0u64;
        let mut max_key_len = 0u64;
        let mut max_offset = 0u64;
        let mut max_size = 0u64;
        let mut max_extra_off = 0u64;

        for ((key, pending), &offset) in self.records.iter().zip(offsets.iter()) {
            let key_bytes = key.as_bytes();
            let key_off = key_block.len() as u64;
            let key_len = key_bytes.len() as u64;
            key_block.extend_from_slice(key_bytes);

            let stored_size = pending.data.len() as u64;

            let extra_off = extra_block.len() as u64;
            if !pending.extra.is_empty() {
                extra_block.extend_from_slice(&pending.extra);
            }

            max_key_off = max_key_off.max(key_off);
            max_key_len = max_key_len.max(key_len);
            max_offset = max_offset.max(offset);
            max_size = max_size.max(stored_size);
            max_extra_off = max_extra_off.max(extra_off);

            entries.push(RecordEntry {
                key_off,
                key_len,
                val_type: pending.val_type,
                flags: pending.flags,
                offset,
                stored_size,
                extra_off,
            });
        }

        let widths = Widths {
            key_off_w: min_width(max_key_off),
            key_len_w: min_width(max_key_len),
            offset_w: min_width(max_offset),
            size_w: min_width(max_size),
            extra_off_w: min_width(max_extra_off),
        };

        let mut table_bytes = Vec::new();
        table_bytes.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        table_bytes.extend_from_slice(&(key_block.len() as u64).to_le_bytes());
        table_bytes.extend_from_slice(&(extra_block.len() as u64).to_le_bytes());

        for entry in &entries {
            entry.encode(&mut table_bytes, widths);
        }
        table_bytes.extend_from_slice(&key_block);
        table_bytes.extend_from_slice(&extra_block);

        self.head.widths = widths;
        self.head.table_offset = table_offset;
        self.head.table_size = table_bytes.len() as u64;

        let mut head_bytes = Vec::with_capacity(self.head.disk_size());
        self.head.encode(&mut head_bytes);

        (table_bytes, head_bytes)
    }

    fn write_head_and_table(&mut self) -> BResult<()> {
        let offsets: Vec<u64> = self
            .records
            .values()
            .map(|p| p.offset.unwrap_or(0))
            .collect();
        let (table_bytes, head_bytes) = self.build_head_and_table(&offsets, self.heap_end);

        self.file.seek(SeekFrom::Start(self.heap_end))?;
        self.file.write_all(&table_bytes)?;
        let new_len = self.heap_end + table_bytes.len() as u64;
        self.file.set_len(new_len)?;

        self.file.rewind()?;
        self.file.write_all(&head_bytes)?;
        self.file.flush()?;

        Ok(())
    }

    /// Commits any pending changes, calls `sync_all`, and consumes the writer.
    pub fn close(mut self) -> BResult<()> {
        self.commit()?;
        self.file.sync_all()?;
        Ok(())
    }
}
