use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use binforge_format::{Encode, Head, RecordEntry, Widths, head_flags, min_width};

use crate::{BResult, EntryOptions};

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
        let mut raw = Vec::new();
        value.encode(&mut raw);

        let cipher_key = if opts.encrypt {
            Some(
                opts.custom_key
                    .or(self.cipher_key)
                    .ok_or_else(|| crate::Error::MissingKey(key.clone()))?,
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

    pub fn remove(&mut self, key: &str) -> bool {
        let removed = self.records.remove(key).is_some();
        if removed {
            self.dirty = true;
        }
        removed
    }

    pub fn commit(&mut self) -> BResult<()> {
        if !self.dirty {
            return Ok(());
        }

        for pending in self.records.values_mut() {
            if !pending.data_dirty {
                continue;
            }

            let target_off = match pending.offset {
                Some(off) => off,
                None => {
                    let off = self.heap_end;
                    self.heap_end += pending.slot_size;
                    pending.offset = Some(off);
                    off
                }
            };

            self.file.seek(SeekFrom::Start(target_off))?;
            self.file.write_all(&pending.data)?;

            let pad = pending.slot_size.saturating_sub(pending.data.len() as u64);
            if pad > 0 {
                let zeros = vec![0u8; pad as usize];
                self.file.write_all(&zeros)?;
            }

            pending.data_dirty = false;
        }

        self.write_head_and_table()?;
        self.dirty = false;
        Ok(())
    }

    pub fn compact(&mut self) -> BResult<()> {
        self.compact_with(false)
    }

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

    pub fn close(mut self) -> BResult<()> {
        self.commit()?;
        self.file.sync_all()?;
        Ok(())
    }
}
