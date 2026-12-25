use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
#[allow(unused_imports)]
use std::io::{Seek, SeekFrom, Write};
use std::path::Path;

use binforge_format::{Encode, Head, RecordEntry, Widths, head_flags, min_width, rec_flags};

use crate::{BResult, EntryOptions};

pub struct Pending {
    pub val_type: u8,
    pub flags: u8,
    pub data: Vec<u8>,
    pub extra: Vec<u8>,
    pub capacity: Option<u64>,
}

pub struct Writer {
    file: File,
    pub head: Head,
    records: BTreeMap<String, Pending>,
    pub cipher_key: Option<[u8; 32]>,
    dirty: bool,
}

impl Writer {
    pub fn create(
        path: impl AsRef<Path>,
        custom_magic: Option<[u8; 4]>,
        cipher_key: Option<[u8; 32]>,
    ) -> BResult<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;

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

        let mut writer = Self {
            file,
            head,
            records: BTreeMap::new(),
            cipher_key,
            dirty: true,
        };

        writer.commit()?;
        Ok(writer)
    }

    pub fn set<T: Encode>(&mut self, key: impl Into<String>, value: &T) -> BResult<()> {
        self.set_with(key, value, EntryOptions::new())
    }

    pub fn set_with<T: Encode>(
        &mut self,
        key: impl Into<String>,
        value: &T,
        opts: EntryOptions,
    ) -> BResult<()> {
        let key = key.into();
        let mut data = Vec::new();

        value.encode(&mut data);

        let mut flags = 0u8;

        if opts.encrypt {
            let _key = opts
                .custom_key
                .or(self.cipher_key)
                .ok_or_else(|| crate::Error::MissingKey(key.clone()));
            flags |= rec_flags::ENCRYPTED;
        }

        if opts.compress_level.is_some() {
            flags |= rec_flags::COMPRESSED;
        }
        if opts.hash {
            flags |= rec_flags::HASHED;
        }
        if opts.append_only {
            flags |= rec_flags::APPEND_ONLY;
        }
        if opts.stream {
            flags |= rec_flags::STREAM;
        }

        self.records.insert(
            key,
            Pending {
                val_type: T::TYPE_ID,
                flags,
                data,
                extra: Vec::new(),
                capacity: opts.capacity,
            },
        );

        self.dirty = true;
        Ok(())
    }

    pub fn remove(&mut self, key: &str) -> bool {
        let removed = self.records.remove(key).is_some();
        if removed {
            self.dirty = true;
        }
        removed
    }

    fn commit(&mut self) -> BResult<()> {
        if !self.dirty {
            return Ok(());
        }

        let heap_start = self.head.disk_size() as u64;

        let mut key_block = Vec::new();
        let mut extra_block = Vec::new();
        let mut heap = Vec::new();
        let mut entries = Vec::with_capacity(self.records.len());

        let mut max_key_off = 0u64;
        let mut max_key_len = 0u64;
        let mut max_offset = 0u64;
        let mut max_size = 0u64;
        let mut max_extra_off = 0u64;

        for (key, pending) in &self.records {
            let key_bytes = key.as_bytes();
            let key_off = key_block.len() as u64;
            let key_len = key_bytes.len() as u64;
            key_block.extend_from_slice(key_bytes);

            let offset = heap_start + heap.len() as u64;
            let stored_size = pending.data.len() as u64;

            heap.extend_from_slice(&pending.data);

            if let Some(cap) = pending.capacity
                && cap > stored_size
            {
                heap.resize(heap.len() + (cap - stored_size) as usize, 0);
            }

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
        self.head.table_offset = heap_start + heap.len() as u64;
        self.head.table_size = table_bytes.len() as u64;

        let mut head_bytes = Vec::with_capacity(self.head.disk_size());
        self.head.encode(&mut head_bytes);

        self.file.set_len(0)?;
        self.file.rewind()?;
        self.file.write_all(&head_bytes)?;
        self.file.write_all(&heap)?;
        self.file.write_all(&table_bytes)?;
        self.file.flush()?;

        self.dirty = false;

        Ok(())
    }

    pub fn close(mut self) -> BResult<()> {
        self.commit()?;
        self.file.sync_all()?;
        Ok(())
    }
}
