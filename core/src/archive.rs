use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use log::debug;
use memmap2::Mmap;
use rayon::prelude::*;

use crate::error::{BFResult, BinForgeError};
use crate::pipeline::{compute_hash, pack_entry, unpack_entry, verify_hash};
use crate::types::{
    BinForgeStruct, Entry, EntryOptions, Head, HeadFlags, OptionsMask, Record, RegisterStructExt,
    StructSchema, Table,
};
use crate::value::{PackedField, Value, ValueType};

type PreparedEntry = (String, ValueType, Vec<u8>, OptionsMask, EntryOptions);
pub type RawEntry<'a> = (&'a str, ValueType, Cow<'a, [u8]>);

const SHIFT_BUF_SIZE: usize = 1024 * 1024;
const INITIAL_BATCH_BUF_SIZE: usize = 64 * 1024;

fn generate_global_nonce(
    flags: &HeadFlags,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<Option<[u8; 12]>> {
    if !flags.global_encrypt {
        return Ok(None);
    }
    let _key = cipher_key.ok_or(BinForgeError::MissingKey)?;
    Ok(Some(crate::pipeline::generate_global_nonce()))
}

pub struct BinForge<S: Read + Seek> {
    stream: S,
    head: Head,
    table: Table,
    cipher_key: Option<[u8; 32]>,
    dirty: bool,
    flush_fn: Option<fn(&mut Self) -> BFResult<()>>,
}

impl BinForge<File> {
    pub fn create_file<P: AsRef<Path>>(
        path: P,
        flags: HeadFlags,
        cipher_key: Option<[u8; 32]>,
    ) -> BFResult<Self> {
        debug!(
            "Creating BinForge file at {:?} (struct_mode={}, global_compress={}, global_encrypt={}, global_hash={})",
            path.as_ref(),
            flags.struct_mode,
            flags.global_compress,
            flags.global_encrypt,
            flags.has_global_hash
        );

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;

        Self::create(file, flags, cipher_key)
    }

    pub fn create_file_with_magic<P: AsRef<Path>>(
        path: P,
        flags: HeadFlags,
        cipher_key: Option<[u8; 32]>,
        custom_magic: Option<[u8; 4]>,
    ) -> BFResult<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;

        Self::create_with_magic(file, flags, cipher_key, custom_magic)
    }

    pub fn open_file<P: AsRef<Path>>(path: P, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        debug!("Opening BinForge file RW at {:?}", path.as_ref());

        let file = OpenOptions::new().read(true).write(true).open(path)?;

        Self::open_rw(file, cipher_key)
    }

    pub fn truncate_to_table(&mut self) -> BFResult<()> {
        self.flush()?;
        let final_len = self.head.table_offset + self.head.table_size;
        debug!("Truncating archive file to {final_len} bytes");
        self.stream.set_len(final_len)?;
        Ok(())
    }
}

impl BinForge<Cursor<Mmap>> {
    /// Opens an existing archive via a read-only memory-mapped file (zero-copy).
    pub fn open_mmap<P: AsRef<Path>>(path: P, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        debug!("Opening BinForge file via mmap at {:?}", path.as_ref());

        let file = File::open(path)?;
        // SAFETY: file is opened read-only; caller must not mutate the underlying file while Mmap is alive.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::open(Cursor::new(mmap), cipher_key)
    }

    /// Returns a direct byte slice to the underlying memory-mapped file.
    #[inline]
    pub fn mmap_slice(&self) -> &[u8] {
        self.stream.get_ref().as_ref()
    }

    /// Returns `true` if any record in the archive uses per-entry compression or encryption.
    #[inline]
    pub fn has_packed_records(&self) -> bool {
        self.table
            .records
            .values()
            .any(|r| r.mask.nonce.is_some() || r.mask.raw_size.is_some())
    }

    /// Iterates over `(key, val_type, offset, stored_size)` for zero-copy direct reading.
    #[inline]
    pub fn iter_raw_records(&self) -> impl Iterator<Item = (&str, ValueType, u64, u64)> {
        self.table.records.iter().map(|(k, r)| {
            (
                k.as_str(),
                r.val_type,
                r.offset,
                r.mask.stored_size.unwrap_or(0),
            )
        })
    }

    /// Decodes all records in parallel using `rayon` directly from the zero-copy `Mmap` buffer.
    pub fn get_all(&self) -> BFResult<HashMap<String, Value>> {
        let slice: &[u8] = self.stream.get_ref().as_ref();
        let cipher_key = self.cipher_key.as_ref();

        debug!(
            "Parallel mmap get_all started for {} records",
            self.table.records.len()
        );

        let items: Vec<BFResult<(String, Value)>> = self
            .table
            .records
            .par_iter()
            .map(|(key, record)| {
                let stored_size = record.mask.stored_size.ok_or_else(|| {
                    BinForgeError::InvalidData("Missing stored_size in record".into())
                })? as usize;
                let start = record.offset as usize;
                let end = start
                    .checked_add(stored_size)
                    .ok_or_else(|| BinForgeError::InvalidData("Record offset overflow".into()))?;
                if end > slice.len() {
                    return Err(BinForgeError::InvalidData(format!(
                        "Record '{key}' exceeds archive bounds"
                    )));
                }
                let decoded = if record.mask.nonce.is_none() && record.mask.raw_size.is_none() {
                    Value::read_from(&mut &slice[start..end], record.val_type)?
                } else {
                    let raw = unpack_entry(&slice[start..end], record.mask.clone(), cipher_key)?;
                    Value::read_from(&mut raw.as_slice(), record.val_type)?
                };
                let hydrated = self.hydrate_value(decoded)?;
                Ok((key.clone(), hydrated))
            })
            .collect();

        let mut out = HashMap::with_capacity(items.len());
        for item in items {
            let (k, v) = item?;
            out.insert(k, v);
        }

        debug!("Parallel mmap get_all completed ({} records)", out.len());

        Ok(out)
    }

    /// Decodes a batch of keys in parallel using `rayon` directly from the zero-copy `Mmap` buffer.
    pub fn get_many<I, K>(&self, keys: I) -> BFResult<HashMap<String, Value>>
    where
        I: IntoIterator<Item = K>,
        K: AsRef<str>,
    {
        let key_list: Vec<String> = keys.into_iter().map(|k| k.as_ref().to_string()).collect();
        let slice: &[u8] = self.stream.get_ref().as_ref();
        let cipher_key = self.cipher_key.as_ref();

        debug!("Parallel mmap get_many started for {} keys", key_list.len());

        let items: Vec<BFResult<(String, Value)>> = key_list
            .into_par_iter()
            .map(|key| {
                let record = self
                    .table
                    .records
                    .get(&key)
                    .ok_or_else(|| BinForgeError::KeyNotFound(key.clone()))?;
                let stored_size = record.mask.stored_size.ok_or_else(|| {
                    BinForgeError::InvalidData("Missing stored_size in record".into())
                })? as usize;
                let start = record.offset as usize;
                let end = start
                    .checked_add(stored_size)
                    .ok_or_else(|| BinForgeError::InvalidData("Record offset overflow".into()))?;
                if end > slice.len() {
                    return Err(BinForgeError::InvalidData(format!(
                        "Record '{key}' exceeds archive bounds"
                    )));
                }
                let decoded = if record.mask.nonce.is_none() && record.mask.raw_size.is_none() {
                    Value::read_from(&mut &slice[start..end], record.val_type)?
                } else {
                    let raw = unpack_entry(&slice[start..end], record.mask.clone(), cipher_key)?;
                    Value::read_from(&mut raw.as_slice(), record.val_type)?
                };
                let hydrated = self.hydrate_value(decoded)?;
                Ok((key, hydrated))
            })
            .collect();

        let mut out = HashMap::with_capacity(items.len());
        for item in items {
            let (k, v) = item?;
            out.insert(k, v);
        }
        Ok(out)
    }
}

impl<S: Read + Seek> BinForge<S> {
    /// Opens a read-only stream (without automatic flush on Drop).
    pub fn open(mut stream: S, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        stream.rewind()?;
        let head = Head::read_from(&mut stream)?;

        stream.seek(SeekFrom::Start(head.table_offset))?;
        let mut table_slice = stream.take(head.table_size);
        let table = Table::read_with_global_ops(
            &mut table_slice,
            head.flags.has_global_hash,
            head.flags.struct_mode,
            head.flags.global_compress,
            head.flags.global_encrypt,
            head.global_nonce.as_ref(),
            cipher_key.as_ref(),
        )?;

        debug!(
            "Opened archive: {} records, {} schemas, table_offset={}, table_size={}",
            table.records.len(),
            table.schemas.len(),
            head.table_offset,
            head.table_size
        );

        Ok(Self {
            stream: table_slice.into_inner(),
            head,
            table,
            cipher_key,
            dirty: false,
            flush_fn: None,
        })
    }

    pub fn custom_magic(&self) -> Option<&[u8; 4]> {
        self.head.custom_magic.as_ref()
    }

    pub fn cipher_key(&self) -> Option<&[u8; 32]> {
        self.cipher_key.as_ref()
    }

    pub fn schemas(&self) -> &HashMap<u16, StructSchema> {
        &self.table.schemas
    }

    pub fn schema_by_name(&self, name: &str) -> Option<&StructSchema> {
        self.table.schemas.values().find(|s| s.name == name)
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.table.records.keys()
    }

    pub fn contains(&self, key: &str) -> bool {
        self.table.records.contains_key(key)
    }

    pub fn len(&self) -> usize {
        self.table.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.table.records.is_empty()
    }

    pub fn is_struct_mode(&self) -> bool {
        self.head.flags.struct_mode
    }

    pub fn is_global_compress(&self) -> bool {
        self.head.flags.global_compress
    }

    pub fn is_global_encrypt(&self) -> bool {
        self.head.flags.global_encrypt
    }

    pub fn has_global_hash(&self) -> bool {
        self.head.flags.has_global_hash
    }

    /// Computes and verifies the global SHA-256 hash of the table payload if present.
    pub fn verify_global_hash(&self) -> BFResult<bool> {
        let Some(expected) = self.table.global_hash else {
            return Ok(false);
        };
        let body = self.table.serialize_body(self.head.flags.struct_mode)?;
        Ok(compute_hash(&body) == expected)
    }

    /// Reads the raw stored value without hydrating `Value::Struct` into `Value::Map`.
    pub fn get_raw_value(&mut self, key: &str) -> BFResult<Value> {
        let record = self
            .table
            .records
            .get(key)
            .ok_or_else(|| BinForgeError::KeyNotFound(key.to_string()))?;

        let stored_size = record
            .mask
            .stored_size
            .ok_or_else(|| BinForgeError::InvalidData("Missing stored_size in record".into()))?;

        debug!(
            "Reading raw key='{key}' type={} offset={} size={}",
            record.val_type, record.offset, stored_size
        );

        // Pre-allocate buffer to avoid repeated allocation in hot path
        let mut buf = vec![0u8; stored_size as usize];
        self.stream.seek(SeekFrom::Start(record.offset))?;
        self.stream.read_exact(&mut buf)?;

        let raw = unpack_entry(&buf, record.mask.clone(), self.cipher_key.as_ref())?;
        Value::read_from(&mut raw.as_slice(), record.val_type)
    }

    /// Reads a value by key and hydrates `Value::Struct` fields into `Value::Map`.
    pub fn get_value(&mut self, key: &str) -> BFResult<Value> {
        let val = self.get_raw_value(key)?;
        self.hydrate_value(val)
    }

    fn hydrate_value(&self, val: Value) -> BFResult<Value> {
        match val {
            Value::Struct(struct_id, _index_width, fields) => {
                let schema = self.table.schemas.get(&struct_id).ok_or_else(|| {
                    BinForgeError::InvalidData(format!("Unknown struct schema id: {struct_id}"))
                })?;

                let mut map = HashMap::with_capacity(fields.len());
                for pf in fields {
                    let idx = pf.field_index as usize;
                    let field_name = schema.fields.get(idx).cloned().ok_or_else(|| {
                        BinForgeError::InvalidData(format!(
                            "Struct '{}' field index {idx} out of bounds",
                            schema.name
                        ))
                    })?;

                    let decoded = if let Some(inline_val) = pf.inline_value {
                        inline_val
                    } else {
                        let raw = unpack_entry(&pf.data, pf.mask, self.cipher_key.as_ref())?;
                        Value::read_from(&mut raw.as_slice(), pf.val_type)?
                    };
                    map.insert(field_name, self.hydrate_value(decoded)?);
                }
                Ok(Value::Map(map))
            }
            Value::Array(t, items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.hydrate_value(item)?);
                }
                Ok(Value::Array(t, out))
            }
            Value::DynamicArray(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.hydrate_value(item)?);
                }
                Ok(Value::DynamicArray(out))
            }
            Value::Map(m) => {
                let mut out = HashMap::with_capacity(m.len());
                for (k, v) in m {
                    out.insert(k, self.hydrate_value(v)?);
                }
                Ok(Value::Map(out))
            }
            other => Ok(other),
        }
    }

    pub fn get<T: TryFrom<Value, Error = BinForgeError>>(&mut self, key: &str) -> BFResult<T> {
        T::try_from(self.get_value(key)?)
    }

    /// Sequential fallback for reading all entries when using a generic `Read + Seek` stream.
    pub fn get_all_seq(&mut self) -> BFResult<HashMap<String, Value>> {
        let keys: Vec<String> = self.table.records.keys().cloned().collect();
        let mut out = HashMap::with_capacity(keys.len());
        for key in keys {
            let val = self.get_value(&key)?;
            out.insert(key, val);
        }
        Ok(out)
    }

    pub fn verify(&mut self, key: &str) -> BFResult<bool> {
        let record = self
            .table
            .records
            .get(key)
            .ok_or_else(|| BinForgeError::KeyNotFound(key.to_string()))?;

        let expected_hash = record.mask.sha256.ok_or_else(|| {
            BinForgeError::InvalidData(format!("Key '{key}' has no SHA-256 hash"))
        })?;

        let stored_size = record
            .mask
            .stored_size
            .ok_or_else(|| BinForgeError::InvalidData("Missing stored_size in record".into()))?;

        let offset = record.offset;
        let mask = record.mask.clone();

        let mut buf = vec![0u8; stored_size as usize];
        self.stream.seek(SeekFrom::Start(offset))?;
        self.stream.read_exact(&mut buf)?;

        let raw = unpack_entry(&buf, mask, self.cipher_key.as_ref())?;
        Ok(verify_hash(&raw, &expected_hash))
    }

    /// Verifies the SHA-256 digest of a single field inside a `Struct` record.
    pub fn verify_field(&mut self, key: &str, field_name: &str) -> BFResult<bool> {
        let Value::Struct(struct_id, _width, fields) = self.get_raw_value(key)? else {
            return Err(BinForgeError::TypeMismatch {
                expected: "Struct".to_string(),
                actual: "non-Struct".to_string(),
            });
        };

        let schema = self.table.schemas.get(&struct_id).ok_or_else(|| {
            BinForgeError::InvalidData(format!("Unknown struct schema id: {struct_id}"))
        })?;

        let idx = schema
            .fields
            .iter()
            .position(|f| f == field_name)
            .ok_or_else(|| {
                BinForgeError::InvalidData(format!(
                    "Field '{field_name}' not found in struct '{}'",
                    schema.name
                ))
            })? as u64;

        let pf = fields
            .iter()
            .find(|f| f.field_index == idx)
            .ok_or_else(|| {
                BinForgeError::InvalidData(format!("Missing field index {idx} in record '{key}'"))
            })?;

        let expected_hash = pf.mask.sha256.ok_or_else(|| {
            BinForgeError::InvalidData(format!(
                "Field '{field_name}' in '{key}' has no SHA-256 hash"
            ))
        })?;

        let raw = unpack_entry(&pf.data, pf.mask.clone(), self.cipher_key.as_ref())?;
        Ok(verify_hash(&raw, &expected_hash))
    }

    /// Verifies both the top-level struct hash (if enabled) and all field-level SHA-256 hashes.
    pub fn verify_struct(&mut self, key: &str) -> BFResult<bool> {
        let record = self
            .table
            .records
            .get(key)
            .ok_or_else(|| BinForgeError::KeyNotFound(key.to_string()))?;

        if record.mask.sha256.is_some() && !self.verify(key)? {
            return Ok(false);
        }

        let Value::Struct(struct_id, _width, fields) = self.get_raw_value(key)? else {
            return Err(BinForgeError::TypeMismatch {
                expected: "Struct".to_string(),
                actual: "non-Struct".to_string(),
            });
        };

        let schema = self.table.schemas.get(&struct_id).ok_or_else(|| {
            BinForgeError::InvalidData(format!("Unknown struct schema id: {struct_id}"))
        })?;

        for pf in &fields {
            if let Some(expected_hash) = pf.mask.sha256 {
                let raw = unpack_entry(&pf.data, pf.mask.clone(), self.cipher_key.as_ref())?;
                if !verify_hash(&raw, &expected_hash) {
                    let _ = schema.fields.get(pf.field_index as usize);
                    return Ok(false);
                }
            }
        }

        Ok(true)
    }

    pub fn verify_all(&mut self) -> BFResult<Vec<String>> {
        let keys_with_hash: Vec<String> = self
            .table
            .records
            .iter()
            .filter(|(_, r)| r.mask.sha256.is_some())
            .map(|(k, _)| k.clone())
            .collect();

        let mut corrupted = Vec::new();
        for key in keys_with_hash {
            if !self.verify(&key)? {
                corrupted.push(key);
            }
        }

        Ok(corrupted)
    }

    pub fn extract_dir<P: AsRef<Path>>(&mut self, dir_key: &str, out_dir: P) -> BFResult<()> {
        let Value::Dir(child_keys) = self.get_value(dir_key)? else {
            return Err(BinForgeError::TypeMismatch {
                expected: "Dir".to_string(),
                actual: "non-Dir".to_string(),
            });
        };

        let prefix = format!("{dir_key}/");
        let base = out_dir.as_ref();

        for full_key in child_keys {
            let rel = full_key.strip_prefix(&prefix).unwrap_or(&full_key);
            let target_path = base.join(rel);

            if let Some(parent_dir) = target_path.parent() {
                std::fs::create_dir_all(parent_dir)?;
            }

            let Value::File(bytes) = self.get_value(&full_key)? else {
                return Err(BinForgeError::InvalidData(format!(
                    "Child entry '{full_key}' is not a File"
                )));
            };

            std::fs::write(target_path, bytes)?;
        }

        Ok(())
    }
}

impl<S: Read + Write + Seek> BinForge<S> {
    pub fn create(mut stream: S, flags: HeadFlags, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        let global_nonce = generate_global_nonce(&flags, cipher_key.as_ref())?;
        let mut head = Head {
            flags,
            table_offset: 0,
            table_size: 0,
            custom_magic: None,
            global_nonce,
        };

        head.table_offset = head.disk_size();

        stream.rewind()?;
        head.write_to(&mut stream)?;

        Ok(Self {
            stream,
            head,
            table: Table::default(),
            cipher_key,
            dirty: true,
            flush_fn: Some(Self::flush),
        })
    }

    pub fn create_with_magic(
        mut stream: S,
        mut flags: HeadFlags,
        cipher_key: Option<[u8; 32]>,
        custom_magic: Option<[u8; 4]>,
    ) -> BFResult<Self> {
        flags.has_custom_magic = custom_magic.is_some();
        let global_nonce = generate_global_nonce(&flags, cipher_key.as_ref())?;

        let mut head = Head {
            flags,
            table_offset: 0,
            table_size: 0,
            custom_magic,
            global_nonce,
        };

        head.table_offset = head.disk_size();

        stream.rewind()?;
        head.write_to(&mut stream)?;

        Ok(Self {
            stream,
            head,
            table: Table::default(),
            cipher_key,
            dirty: true,
            flush_fn: Some(Self::flush),
        })
    }

    /// Opens a read-write stream with automatic flush on Drop.
    pub fn open_rw(stream: S, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        let mut bf = Self::open(stream, cipher_key)?;
        bf.flush_fn = Some(Self::flush);
        Ok(bf)
    }

    /// Explicitly computes and sets the global SHA-256 hash over the table payload.
    /// Does not run automatically during intermediate `flush()` calls.
    pub fn update_global_hash(&mut self) -> BFResult<[u8; 32]> {
        let body = self.table.serialize_body(self.head.flags.struct_mode)?;
        let digest = compute_hash(&body);
        self.table.global_hash = Some(digest);
        self.head.flags.has_global_hash = true;
        self.dirty = true;
        Ok(digest)
    }

    /// Explicitly updates the global hash and flushes the archive to storage.
    pub fn seal(&mut self) -> BFResult<[u8; 32]> {
        let digest = self.update_global_hash()?;
        self.flush()?;
        Ok(digest)
    }

    /// Registers a struct schema with default field options.
    pub fn register_struct<I, F>(&mut self, name: &str, fields: I) -> BFResult<u16>
    where
        I: IntoIterator<Item = F>,
        F: Into<String>,
    {
        let items: Vec<(String, EntryOptions)> = fields
            .into_iter()
            .map(|f| (f.into(), EntryOptions::default()))
            .collect();
        self.register_struct_full(name, items, None)
    }

    /// Registers a struct schema with per-field storage options.
    pub fn register_struct_with_options<I, F>(&mut self, name: &str, fields: I) -> BFResult<u16>
    where
        I: IntoIterator<Item = (F, EntryOptions)>,
        F: Into<String>,
    {
        self.register_struct_full(name, fields, None)
    }

    /// Registers a struct schema with per-field storage options and optional `field_capacity`.
    pub fn register_struct_full<I, F>(
        &mut self,
        name: &str,
        fields: I,
        field_capacity: Option<u64>,
    ) -> BFResult<u16>
    where
        I: IntoIterator<Item = (F, EntryOptions)>,
        F: Into<String>,
    {
        let mut field_names = Vec::new();
        let mut field_options = Vec::new();
        for (f, opts) in fields {
            field_names.push(f.into());
            field_options.push(opts);
        }

        if let Some(existing) = self
            .table
            .schemas
            .values()
            .find(|s| s.name == name)
            .cloned()
        {
            if existing.fields == field_names
                && existing.field_options == field_options
                && existing.field_capacity == field_capacity
            {
                return Ok(existing.id);
            }

            let old_width = existing.index_width();
            let updated = StructSchema {
                id: existing.id,
                name: name.to_string(),
                fields: field_names,
                field_options,
                field_capacity: field_capacity.or(existing.field_capacity),
            };
            let new_width = updated.index_width();

            debug!(
                "Updating StructSchema '{}' (id={}): old_width={:?}, new_width={:?}",
                name, existing.id, old_width, new_width
            );

            self.table.schemas.insert(existing.id, updated);
            self.dirty = true;

            if new_width != old_width {
                self.reencode_struct_records(existing.id)?;
            }
            return Ok(existing.id);
        }

        let next_id = self.table.schemas.keys().max().map(|m| m + 1).unwrap_or(0);
        let schema = StructSchema {
            id: next_id,
            name: name.to_string(),
            fields: field_names,
            field_options,
            field_capacity,
        };

        debug!(
            "Registered StructSchema '{}' id={} fields={} capacity={:?} width={:?}",
            schema.name,
            schema.id,
            schema.fields.len(),
            schema.field_capacity,
            schema.index_width()
        );

        self.head.flags.struct_mode = true;
        self.table.schemas.insert(next_id, schema);
        self.dirty = true;
        Ok(next_id)
    }

    fn reencode_struct_records(&mut self, target_schema_id: u16) -> BFResult<()> {
        let keys: Vec<String> = self
            .table
            .records
            .iter()
            .filter(|(_, r)| r.val_type == ValueType::Struct)
            .map(|(k, _)| k.clone())
            .collect();

        debug!(
            "Re-encoding {} struct records for schema_id={}",
            keys.len(),
            target_schema_id
        );

        for key in keys {
            let raw = self.get_raw_value(&key)?;
            if let Value::Struct(sid, _, _) = &raw
                && *sid == target_schema_id
            {
                let hydrated = self.hydrate_value(raw)?;
                self.set_with(&key, hydrated, EntryOptions::default())?;
            }
        }
        Ok(())
    }

    #[inline]
    fn pack_field_with_key(
        cipher_key: Option<&[u8; 32]>,
        field_index: u64,
        val: Value,
        opts: &EntryOptions,
    ) -> BFResult<PackedField> {
        let val_type = val.val_type();
        let is_plain = !opts.compress
            && !opts.encrypt
            && !opts.hash
            && opts.capacity.is_none()
            && opts.parent.is_none();

        if is_plain {
            Ok(PackedField {
                field_index,
                val_type,
                mask: OptionsMask::default(),
                data: Vec::new(),
                inline_value: Some(val),
            })
        } else {
            let mut raw = Vec::with_capacity(256);
            val.write_to(&mut raw, opts.capacity.map(u128::from))?;
            let (data, mask) = pack_entry(&raw, opts, cipher_key)?;
            Ok(PackedField {
                field_index,
                val_type,
                mask,
                data,
                inline_value: None,
            })
        }
    }

    #[inline]
    fn merge_field_options(
        schema_opts: &EntryOptions,
        override_opt: Option<EntryOptions>,
    ) -> EntryOptions {
        match override_opt {
            Some(override_opts) if override_opts.inherit => EntryOptions {
                compress: override_opts.compress || schema_opts.compress,
                encrypt: override_opts.encrypt || schema_opts.encrypt,
                hash: override_opts.hash || schema_opts.hash,
                capacity: override_opts.capacity.or(schema_opts.capacity),
                append_only: override_opts.append_only || schema_opts.append_only,
                parent: override_opts.parent.or_else(|| schema_opts.parent.clone()),
                inherit: true,
            },
            Some(override_opts) => override_opts,
            None => schema_opts.clone(),
        }
    }

    /// Thread-safe struct builder that packs & compresses fields without holding `&mut self`.
    /// Uses an O(1) zero-HashMap fast-path when fields arrive in schema declaration order.
    pub fn build_struct_with_key<I, K, E>(
        schemas: &HashMap<u16, StructSchema>,
        struct_mode: bool,
        cipher_key: Option<&[u8; 32]>,
        struct_name: &str,
        fields: I,
    ) -> BFResult<Value>
    where
        I: IntoIterator<Item = (K, E)>,
        K: AsRef<str>,
        E: Into<Entry>,
    {
        if !struct_mode {
            return Err(BinForgeError::InvalidData(
                "Struct operations require struct_mode = true in HeadFlags".into(),
            ));
        }

        let schema = schemas
            .values()
            .find(|s| s.name == struct_name)
            .ok_or_else(|| {
                BinForgeError::InvalidData(format!(
                    "Struct schema '{struct_name}' is not registered"
                ))
            })?;

        let mut packed_fields = Vec::with_capacity(schema.fields.len());
        let mut matched_prefix = 0usize;
        let mut out_of_order: Option<HashMap<String, Entry>> = None;

        for (k, e) in fields {
            let k_str = k.as_ref();
            let entry = e.into();

            if out_of_order.is_none()
                && matched_prefix < schema.fields.len()
                && schema.fields[matched_prefix] == k_str
            {
                let idx = matched_prefix;
                let schema_opts = schema.field_options.get(idx).cloned().unwrap_or_default();
                let effective_opts = Self::merge_field_options(&schema_opts, entry.options);
                let compacted = Self::compact_value_with_schemas(
                    schemas,
                    struct_mode,
                    cipher_key,
                    entry.value,
                )?;
                packed_fields.push(Self::pack_field_with_key(
                    cipher_key,
                    idx as u64,
                    compacted,
                    &effective_opts,
                )?);
                matched_prefix += 1;
            } else {
                let map = out_of_order.get_or_insert_with(|| {
                    HashMap::with_capacity(schema.fields.len().saturating_sub(matched_prefix))
                });
                map.insert(k_str.to_string(), entry);
            }
        }

        if let Some(mut map) = out_of_order {
            if matched_prefix + map.len() != schema.fields.len() {
                return Err(BinForgeError::InvalidData(format!(
                    "Struct '{}' expects {} fields, got {}",
                    schema.name,
                    schema.fields.len(),
                    matched_prefix + map.len()
                )));
            }

            for idx in matched_prefix..schema.fields.len() {
                let field_name = &schema.fields[idx];
                let entry = map.remove(field_name).ok_or_else(|| {
                    BinForgeError::InvalidData(format!(
                        "Missing field '{field_name}' for struct '{}'",
                        schema.name
                    ))
                })?;
                let schema_opts = schema.field_options.get(idx).cloned().unwrap_or_default();
                let effective_opts = Self::merge_field_options(&schema_opts, entry.options);
                let compacted = Self::compact_value_with_schemas(
                    schemas,
                    struct_mode,
                    cipher_key,
                    entry.value,
                )?;
                packed_fields.push(Self::pack_field_with_key(
                    cipher_key,
                    idx as u64,
                    compacted,
                    &effective_opts,
                )?);
            }
        } else if matched_prefix != schema.fields.len() {
            return Err(BinForgeError::InvalidData(format!(
                "Struct '{}' expects {} fields, got {}",
                schema.name,
                schema.fields.len(),
                matched_prefix
            )));
        }

        Ok(Value::Struct(
            schema.id,
            schema.index_width(),
            packed_fields,
        ))
    }

    /// Builds `Value::Struct` from `(field_name, value)` pairs using schema options.
    pub fn make_struct<I, K, V>(&self, struct_name: &str, fields: I) -> BFResult<Value>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: Into<Value>,
    {
        let entries = fields.into_iter().map(|(k, v)| (k, Entry::from(v.into())));
        self.make_struct_entries(struct_name, entries)
    }

    /// Builds `Value::Struct` supporting per-field `Entry` overrides.
    pub fn make_struct_entries<I, K, E>(&self, struct_name: &str, fields: I) -> BFResult<Value>
    where
        I: IntoIterator<Item = (K, E)>,
        K: AsRef<str>,
        E: Into<Entry>,
    {
        Self::build_struct_with_key(
            &self.table.schemas,
            self.head.flags.struct_mode,
            self.cipher_key.as_ref(),
            struct_name,
            fields,
        )
    }

    /// Packs a struct with field options and writes it under `key` with top-level `struct_opts`.
    pub fn set_struct<I, K, E>(
        &mut self,
        key: &str,
        struct_name: &str,
        fields: I,
        struct_opts: EntryOptions,
    ) -> BFResult<()>
    where
        I: IntoIterator<Item = (K, E)>,
        K: AsRef<str>,
        E: Into<Entry>,
    {
        let struct_val = self.make_struct_entries(struct_name, fields)?;
        self.set_with(key, struct_val, struct_opts)
    }

    /// Writes a `#[derive(Struct)]` value directly, auto-registering its schema if needed.
    pub fn set_typed<T: BinForgeStruct>(
        &mut self,
        key: &str,
        item: T,
        opts: EntryOptions,
    ) -> BFResult<()> {
        if self.schema_by_name(T::struct_name()).is_none() {
            self.register_type::<T>()?;
        }
        self.set_struct(key, T::struct_name(), item.into_entries(), opts)
    }

    fn compact_value_with_schemas(
        schemas: &HashMap<u16, StructSchema>,
        struct_mode: bool,
        cipher_key: Option<&[u8; 32]>,
        val: Value,
    ) -> BFResult<Value> {
        if !struct_mode || schemas.is_empty() {
            return Ok(val);
        }

        match val {
            Value::Struct(..) => Ok(val),
            Value::Map(mut map) => {
                let matched_id = schemas.values().find_map(|schema| {
                    if schema.fields.len() == map.len()
                        && schema.fields.iter().all(|f| map.contains_key(f))
                    {
                        Some(schema.id)
                    } else {
                        None
                    }
                });

                if let Some(id) = matched_id {
                    let schema = &schemas[&id];
                    let mut packed_fields = Vec::with_capacity(schema.fields.len());
                    for (idx, field) in schema.fields.iter().enumerate() {
                        let field_val = map.remove(field).unwrap_or(Value::Null);
                        let compacted = Self::compact_value_with_schemas(
                            schemas,
                            struct_mode,
                            cipher_key,
                            field_val,
                        )?;
                        let f_opts = schema.field_options.get(idx).cloned().unwrap_or_default();
                        packed_fields.push(Self::pack_field_with_key(
                            cipher_key, idx as u64, compacted, &f_opts,
                        )?);
                    }
                    Ok(Value::Struct(id, schema.index_width(), packed_fields))
                } else {
                    let mut compacted = HashMap::with_capacity(map.len());
                    for (k, v) in map {
                        compacted.insert(
                            k,
                            Self::compact_value_with_schemas(schemas, struct_mode, cipher_key, v)?,
                        );
                    }
                    Ok(Value::Map(compacted))
                }
            }
            Value::Array(t, items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::compact_value_with_schemas(
                        schemas,
                        struct_mode,
                        cipher_key,
                        item,
                    )?);
                }
                Ok(Value::Array(t, out))
            }
            Value::DynamicArray(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(Self::compact_value_with_schemas(
                        schemas,
                        struct_mode,
                        cipher_key,
                        item,
                    )?);
                }
                Ok(Value::DynamicArray(out))
            }
            other => Ok(other),
        }
    }

    #[inline]
    fn compact_value(&self, val: Value) -> BFResult<Value> {
        match val {
            Value::Struct(..) => Ok(val),
            other => Self::compact_value_with_schemas(
                &self.table.schemas,
                self.head.flags.struct_mode,
                self.cipher_key.as_ref(),
                other,
            ),
        }
    }

    fn resolve_options(&self, key: &str, opts: &EntryOptions) -> EntryOptions {
        let mut resolved = opts.clone();
        if resolved.inherit
            && let Some(existing) = self.table.records.get(key)
        {
            resolved.compress |= existing.mask.raw_size.is_some();
            resolved.encrypt |= existing.mask.nonce.is_some();
            resolved.hash |= existing.mask.sha256.is_some();
            if resolved.capacity.is_none() {
                resolved.capacity = existing.mask.capacity;
            }
            if resolved.parent.is_none() {
                resolved.parent = existing.mask.parent.clone();
            }
        }
        resolved
    }

    pub fn set<V: Into<Value>>(&mut self, key: &str, val: V) -> BFResult<()> {
        self.set_inner(key, val.into(), EntryOptions::default())
    }

    pub fn set_with<V: Into<Value>>(
        &mut self,
        key: &str,
        val: V,
        opts: EntryOptions,
    ) -> BFResult<()> {
        self.set_inner(key, val.into(), opts)
    }

    /// Batch-write many entries with minimal syscalls.
    /// New records are coalesced into a single contiguous buffer and written in one `write_all`.
    /// Existing records are updated in-place where possible.
    pub fn set_many<I, K, E>(&mut self, entries: I, default_opts: EntryOptions) -> BFResult<()>
    where
        I: IntoIterator<Item = (K, E)>,
        K: AsRef<str>,
        E: Into<Entry>,
    {
        let iter = entries.into_iter();
        let (lower, _) = iter.size_hint();
        let mut items = Vec::with_capacity(lower);

        // Phase 1: Collect and compact all entries (single pass, minimal allocations)
        for (k, e) in iter {
            let key_str = k.as_ref().to_string();
            let entry = e.into();
            let raw_opts = entry.options.unwrap_or_else(|| default_opts.clone());
            let resolved = self.resolve_options(&key_str, &raw_opts);
            let compacted = self.compact_value(entry.value)?;
            items.push((key_str, compacted, resolved));
        }

        if items.is_empty() {
            return Ok(());
        }

        debug!("Parallel set_many encoding {} entries", items.len());

        let cipher_key = self.cipher_key.as_ref();

        // Phase 2: Parallel encode (compression/encryption) using rayon
        let prepared: Vec<BFResult<PreparedEntry>> = if items.len() >= 128 {
            items
                .into_par_iter()
                .map(|(key, val, opts)| {
                    let val_type = val.val_type();
                    // Pre-allocate with reasonable estimate based on value type
                    let initial_cap = match val_type {
                        ValueType::Str | ValueType::Bytes | ValueType::File => 1024,
                        ValueType::Array | ValueType::DynamicArray => 512,
                        ValueType::Map => 256,
                        ValueType::Struct => 128,
                        _ => 128,
                    };
                    let mut raw = Vec::with_capacity(initial_cap);
                    val.write_to(&mut raw, opts.capacity.map(u128::from))?;
                    let (packed, mask) = pack_entry(&raw, &opts, cipher_key)?;
                    Ok((key, val_type, packed, mask, opts))
                })
                .collect()
        } else {
            items
                .into_iter()
                .map(|(key, val, opts)| {
                    let val_type = val.val_type();
                    let initial_cap = match val_type {
                        ValueType::Str | ValueType::Bytes | ValueType::File => 1024,
                        ValueType::Array | ValueType::DynamicArray => 512,
                        ValueType::Map => 256,
                        ValueType::Struct => 128,
                        _ => 128,
                    };
                    let mut raw = Vec::with_capacity(initial_cap);
                    val.write_to(&mut raw, opts.capacity.map(u128::from))?;
                    let (packed, mask) = pack_entry(&raw, &opts, cipher_key)?;
                    Ok((key, val_type, packed, mask, opts))
                })
                .collect()
        };

        // Phase 3: Coalesce all brand-new records into a single contiguous write
        let mut batch_buf: Vec<u8> = Vec::with_capacity(INITIAL_BATCH_BUF_SIZE);
        let mut batch_start_offset = self.head.table_offset;

        for item in prepared {
            let (key, val_type, packed, mask, opts) = item?;
            let new_slot = (packed.len() as u64).max(opts.capacity.unwrap_or(0));

            if !self.table.records.contains_key(&key) {
                let offset = batch_start_offset + batch_buf.len() as u64;
                batch_buf.extend_from_slice(&packed);
                let padding = new_slot.saturating_sub(packed.len() as u64) as usize;
                if padding > 0 {
                    batch_buf.resize(batch_buf.len() + padding, 0);
                }
                self.table.records.insert(
                    key.clone(),
                    Record {
                        key,
                        val_type,
                        offset,
                        mask,
                    },
                );
                self.dirty = true;
            } else {
                // Flush any pending batch before handling an update
                if !batch_buf.is_empty() {
                    self.stream.seek(SeekFrom::Start(batch_start_offset))?;
                    self.stream.write_all(&batch_buf)?;
                    self.head.table_offset += batch_buf.len() as u64;
                    batch_buf.clear();
                }
                self.write_prepared(&key, val_type, packed, mask, &opts)?;
                batch_start_offset = self.head.table_offset;
            }
        }

        // Flush remaining batch
        if !batch_buf.is_empty() {
            self.stream.seek(SeekFrom::Start(batch_start_offset))?;
            self.stream.write_all(&batch_buf)?;
            self.head.table_offset += batch_buf.len() as u64;
        }

        Ok(())
    }

    pub fn set_file<P: AsRef<Path>>(
        &mut self,
        key: &str,
        file_path: P,
        opts: EntryOptions,
    ) -> BFResult<()> {
        let bytes = std::fs::read(file_path)?;
        self.set_inner(key, Value::File(bytes), opts)
    }

    pub fn set_dir<P: AsRef<Path>>(
        &mut self,
        dir_key: &str,
        dir_path: P,
        default_opts: EntryOptions,
    ) -> BFResult<()> {
        self.set_dir_with(dir_key, dir_path, default_opts, &HashMap::new())
    }

    pub fn set_dir_with<P: AsRef<Path>>(
        &mut self,
        dir_key: &str,
        dir_path: P,
        default_opts: EntryOptions,
        file_overrides: &HashMap<String, EntryOptions>,
    ) -> BFResult<()> {
        let root = dir_path.as_ref();

        let mut files_to_pack = Vec::new();
        for entry in walkdir::WalkDir::new(root) {
            let entry = entry.map_err(|e| BinForgeError::InvalidData(e.to_string()))?;
            if !entry.file_type().is_file() {
                continue;
            }

            let rel = entry
                .path()
                .strip_prefix(root)
                .map_err(|e| BinForgeError::InvalidData(e.to_string()))?;

            let rel_norm = rel.to_string_lossy().replace('\\', "/");
            let full_key = format!("{dir_key}/{rel_norm}");

            let mut file_opts = file_overrides
                .get(&rel_norm)
                .cloned()
                .unwrap_or_else(|| default_opts.clone());
            file_opts.parent = Some(dir_key.to_string());
            let resolved = self.resolve_options(&full_key, &file_opts);

            files_to_pack.push((entry.into_path(), full_key, resolved));
        }

        let cipher_key = self.cipher_key.as_ref();

        let prepared: Vec<BFResult<PreparedEntry>> = files_to_pack
            .into_par_iter()
            .map(|(path, full_key, file_opts)| {
                let bytes = std::fs::read(&path)?;
                let val = Value::File(bytes);
                let mut raw = Vec::with_capacity(4096);
                val.write_to(&mut raw, file_opts.capacity.map(u128::from))?;
                let (packed, mask) = pack_entry(&raw, &file_opts, cipher_key)?;
                Ok((full_key, ValueType::File, packed, mask, file_opts))
            })
            .collect();

        let mut child_keys = Vec::with_capacity(prepared.len());
        for item in prepared {
            let (full_key, val_type, packed, mask, file_opts) = item?;
            self.write_prepared(&full_key, val_type, packed, mask, &file_opts)?;
            child_keys.push(full_key);
        }

        self.set_inner(dir_key, Value::Dir(child_keys), default_opts)
    }

    fn set_inner(&mut self, key: &str, val: Value, opts: EntryOptions) -> BFResult<()> {
        let resolved = self.resolve_options(key, &opts);
        let compacted = self.compact_value(val)?;
        let mut raw = Vec::with_capacity(512);
        compacted.write_to(&mut raw, resolved.capacity.map(u128::from))?;
        let (packed, mask) = pack_entry(&raw, &resolved, self.cipher_key.as_ref())?;
        self.write_prepared(key, compacted.val_type(), packed, mask, &resolved)
    }

    fn write_prepared(
        &mut self,
        key: &str,
        val_type: ValueType,
        mut packed: Vec<u8>,
        mask: OptionsMask,
        opts: &EntryOptions,
    ) -> BFResult<()> {
        let new_slot = (packed.len() as u64).max(opts.capacity.unwrap_or(0));

        let (offset, target_slot) = if let Some(r) = self.table.records.get(key) {
            let old_offset = r.offset;
            let old_slot = r
                .mask
                .capacity
                .unwrap_or(0)
                .max(r.mask.stored_size.unwrap_or(0));

            if new_slot <= old_slot {
                if !opts.append_only && new_slot < old_slot {
                    self.shift_tail(old_offset + old_slot, new_slot as i64 - old_slot as i64)?;
                }
                (old_offset, new_slot)
            } else if opts.append_only {
                let end = self.head.table_offset;
                self.head.table_offset += new_slot;
                (end, new_slot)
            } else {
                self.shift_tail(old_offset + old_slot, (new_slot - old_slot) as i64)?;
                (old_offset, new_slot)
            }
        } else {
            let end = self.head.table_offset;
            self.head.table_offset += new_slot;
            (end, new_slot)
        };

        debug!(
            "Write record key='{key}' type={val_type} offset={offset} packed_len={} slot={target_slot}",
            packed.len()
        );

        let padding = target_slot.saturating_sub(packed.len() as u64) as usize;
        if padding > 0 {
            packed.resize(packed.len() + padding, 0);
        }

        self.stream.seek(SeekFrom::Start(offset))?;
        self.stream.write_all(&packed)?;

        self.table.records.insert(
            key.to_string(),
            Record {
                key: key.to_string(),
                val_type,
                offset,
                mask,
            },
        );
        self.dirty = true;

        Ok(())
    }

    pub fn remove(&mut self, key: &str) -> BFResult<bool> {
        if self.table.records.remove(key).is_some() {
            self.dirty = true;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn remove_dir(&mut self, dir_key: &str) -> BFResult<usize> {
        let before = self.table.records.len();
        self.table
            .records
            .retain(|k, r| k != dir_key && r.mask.parent.as_deref() != Some(dir_key));
        let removed = before - self.table.records.len();
        if removed > 0 {
            self.dirty = true;
        }
        Ok(removed)
    }

    fn shift_tail(&mut self, from_offset: u64, delta: i64) -> BFResult<()> {
        if delta == 0 || from_offset >= self.head.table_offset {
            self.head.table_offset = (self.head.table_offset as i64 + delta) as u64;
            return Ok(());
        }

        let total = self.head.table_offset - from_offset;
        let alloc_size = (total as usize).min(SHIFT_BUF_SIZE);
        let mut buf = vec![0u8; alloc_size];

        if delta > 0 {
            let mut remaining = total;
            while remaining > 0 {
                let chunk_size = remaining.min(buf.len() as u64) as usize;
                let read_pos = from_offset + remaining - chunk_size as u64;
                let write_pos = (read_pos as i64 + delta) as u64;

                self.stream.seek(SeekFrom::Start(read_pos))?;
                self.stream.read_exact(&mut buf[..chunk_size])?;
                self.stream.seek(SeekFrom::Start(write_pos))?;
                self.stream.write_all(&buf[..chunk_size])?;

                remaining -= chunk_size as u64;
            }
        } else {
            let mut moved = 0u64;
            while moved < total {
                let chunk_size = (total - moved).min(buf.len() as u64) as usize;
                let read_pos = from_offset + moved;
                let write_pos = (read_pos as i64 + delta) as u64;

                self.stream.seek(SeekFrom::Start(read_pos))?;
                self.stream.read_exact(&mut buf[..chunk_size])?;
                self.stream.seek(SeekFrom::Start(write_pos))?;
                self.stream.write_all(&buf[..chunk_size])?;

                moved += chunk_size as u64;
            }
        }

        for record in self.table.records.values_mut() {
            if record.offset >= from_offset {
                record.offset = (record.offset as i64 + delta) as u64;
            }
        }

        self.head.table_offset = (self.head.table_offset as i64 + delta) as u64;

        Ok(())
    }

    pub fn compact(&mut self) -> BFResult<()> {
        let mut entries: Vec<(String, u64)> = self
            .table
            .records
            .iter()
            .map(|(k, r)| (k.clone(), r.offset))
            .collect();
        entries.sort_by_key(|(_, offset)| *offset);

        let mut write_cursor = self.head.disk_size();
        let mut buf = vec![0u8; SHIFT_BUF_SIZE];

        for (key, _) in entries {
            let Some(record) = self.table.records.get_mut(&key) else {
                continue;
            };

            let slot_size = record
                .mask
                .capacity
                .unwrap_or(0)
                .max(record.mask.stored_size.unwrap_or(0));

            if record.offset > write_cursor {
                let mut moved = 0u64;
                while moved < slot_size {
                    let chunk = (slot_size - moved).min(buf.len() as u64) as usize;
                    self.stream.seek(SeekFrom::Start(record.offset + moved))?;
                    self.stream.read_exact(&mut buf[..chunk])?;
                    self.stream.seek(SeekFrom::Start(write_cursor + moved))?;
                    self.stream.write_all(&buf[..chunk])?;
                    moved += chunk as u64;
                }
                record.offset = write_cursor;
            }

            write_cursor += slot_size;
        }

        self.head.table_offset = write_cursor;
        self.dirty = true;
        self.flush()
    }

    pub fn flush(&mut self) -> BFResult<()> {
        if !self.dirty {
            return Ok(());
        }

        // If a global hash is required but the archive has been modified since the
        // last seal(), recompute it so the flushed TOC contains a current hash.
        if self.head.flags.has_global_hash && self.dirty {
            self.update_global_hash()?;
        }

        // Rotate the 96-bit AES-GCM nonce on every encrypted TOC write so the same
        // (key, nonce) pair is never reused across updates.
        if self.head.flags.global_encrypt {
            self.head.global_nonce =
                generate_global_nonce(&self.head.flags, self.cipher_key.as_ref())?;
        }

        // Serialize table into a single buffer to minimize syscalls
        let mut table_buf = Vec::new();
        self.table.write_with_global_ops(
            &mut table_buf,
            self.head.flags.has_global_hash,
            self.head.flags.struct_mode,
            self.head.flags.global_compress,
            self.head.flags.global_encrypt,
            self.head.global_nonce.as_ref(),
            self.cipher_key.as_ref(),
        )?;

        // Write table data + header in minimal operations
        self.stream.seek(SeekFrom::Start(self.head.table_offset))?;
        self.stream.write_all(&table_buf)?;

        self.head.table_size = table_buf.len() as u64;
        self.stream.rewind()?;
        self.head.write_to(&mut self.stream)?;

        self.stream.flush()?;
        self.dirty = false;

        debug!(
            "Flushed TOC: table_offset={}, table_size={}, records={}",
            self.head.table_offset,
            self.head.table_size,
            self.table.records.len()
        );

        Ok(())
    }
}

impl<S: Read + Write + Seek> RegisterStructExt for BinForge<S> {
    fn register_type<T: BinForgeStruct>(&mut self) -> BFResult<u16> {
        self.register_struct_full(T::struct_name(), T::field_schema(), T::field_capacity())
    }

    fn register_type_with_capacity<T: BinForgeStruct>(&mut self, capacity: u64) -> BFResult<u16> {
        self.register_struct_full(T::struct_name(), T::field_schema(), Some(capacity))
    }
}

impl BinForge<Cursor<Mmap>> {
    /// Returns zero-copy slices (or unpacked buffers if compressed/encrypted) for all records
    /// in parallel via `rayon`, skipping intermediate `Value` and `HashMap` allocations.
    pub fn unpack_all_raw(&self) -> BFResult<Vec<RawEntry<'_>>> {
        let slice: &[u8] = self.stream.get_ref().as_ref();
        let cipher_key = self.cipher_key.as_ref();

        self.table
            .records
            .par_iter()
            .map(|(key, record)| {
                let stored_size = record.mask.stored_size.ok_or_else(|| {
                    BinForgeError::InvalidData("Missing stored_size in record".into())
                })? as usize;
                let start = record.offset as usize;
                let end = start
                    .checked_add(stored_size)
                    .ok_or_else(|| BinForgeError::InvalidData("Record offset overflow".into()))?;
                if end > slice.len() {
                    return Err(BinForgeError::InvalidData(format!(
                        "Record '{key}' exceeds archive bounds"
                    )));
                }

                let raw_cow = if record.mask.nonce.is_none() && record.mask.raw_size.is_none() {
                    Cow::Borrowed(&slice[start..end])
                } else {
                    let unpacked =
                        unpack_entry(&slice[start..end], record.mask.clone(), cipher_key)?;
                    Cow::Owned(unpacked)
                };

                Ok((key.as_str(), record.val_type, raw_cow))
            })
            .collect()
    }

    /// Returns zero-copy slices (or unpacked buffers) for a subset of keys in parallel via `rayon`.
    pub fn unpack_many_raw<'a>(&'a self, keys: &'a [String]) -> BFResult<Vec<RawEntry<'a>>> {
        let slice: &[u8] = self.stream.get_ref().as_ref();
        let cipher_key = self.cipher_key.as_ref();

        keys.par_iter()
            .map(|key| {
                let record = self
                    .table
                    .records
                    .get(key)
                    .ok_or_else(|| BinForgeError::KeyNotFound(key.clone()))?;
                let stored_size = record.mask.stored_size.ok_or_else(|| {
                    BinForgeError::InvalidData("Missing stored_size in record".into())
                })? as usize;
                let start = record.offset as usize;
                let end = start
                    .checked_add(stored_size)
                    .ok_or_else(|| BinForgeError::InvalidData("Record offset overflow".into()))?;
                if end > slice.len() {
                    return Err(BinForgeError::InvalidData(format!(
                        "Record '{key}' exceeds archive bounds"
                    )));
                }

                let raw_cow = if record.mask.nonce.is_none() && record.mask.raw_size.is_none() {
                    Cow::Borrowed(&slice[start..end])
                } else {
                    let unpacked =
                        unpack_entry(&slice[start..end], record.mask.clone(), cipher_key)?;
                    Cow::Owned(unpacked)
                };

                Ok((key.as_str(), record.val_type, raw_cow))
            })
            .collect()
    }

    /// Returns a zero-copy slice (or unpacked buffer) for a single key directly from `mmap`.
    pub fn unpack_one_raw(&self, key: &str) -> BFResult<(ValueType, Cow<'_, [u8]>)> {
        let slice: &[u8] = self.stream.get_ref().as_ref();
        let record = self
            .table
            .records
            .get(key)
            .ok_or_else(|| BinForgeError::KeyNotFound(key.to_string()))?;
        let stored_size = record
            .mask
            .stored_size
            .ok_or_else(|| BinForgeError::InvalidData("Missing stored_size in record".into()))?
            as usize;
        let start = record.offset as usize;
        let end = start
            .checked_add(stored_size)
            .ok_or_else(|| BinForgeError::InvalidData("Record offset overflow".into()))?;
        if end > slice.len() {
            return Err(BinForgeError::InvalidData(format!(
                "Record '{key}' exceeds archive bounds"
            )));
        }

        let raw_cow = if record.mask.nonce.is_none() && record.mask.raw_size.is_none() {
            Cow::Borrowed(&slice[start..end])
        } else {
            let unpacked = unpack_entry(
                &slice[start..end],
                record.mask.clone(),
                self.cipher_key.as_ref(),
            )?;
            Cow::Owned(unpacked)
        };

        Ok((record.val_type, raw_cow))
    }
}

impl<S: Read + Seek> Drop for BinForge<S> {
    fn drop(&mut self) {
        if let Some(flush) = self.flush_fn
            && let Err(e) = flush(self)
        {
            log::error!("BinForge flush during Drop failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;

    fn mem_archive(key: Option<[u8; 32]>) -> BinForge<Cursor<Vec<u8>>> {
        BinForge::create(Cursor::new(Vec::new()), HeadFlags::default(), key).unwrap()
    }

    #[test]
    fn test_set_and_get_primitives() {
        let mut bf = mem_archive(None);
        bf.set("i32_val", 42i32).unwrap();
        bf.set("f64_val", std::f64::consts::PI).unwrap();
        bf.set("bool_val", true).unwrap();
        bf.set("str_val", "hello").unwrap();
        bf.flush().unwrap();

        assert_eq!(bf.get::<i32>("i32_val").unwrap(), 42);
        assert!((bf.get::<f64>("f64_val").unwrap() - std::f64::consts::PI).abs() < f64::EPSILON);
        assert!(bf.get::<bool>("bool_val").unwrap());
        assert_eq!(bf.get::<String>("str_val").unwrap(), "hello");
    }

    #[test]
    fn test_set_and_get_bytes() {
        let mut bf = mem_archive(None);
        let data = vec![1u8, 2, 3, 4, 5];
        bf.set("bytes", data.clone()).unwrap();
        bf.flush().unwrap();
        assert_eq!(bf.get::<Vec<u8>>("bytes").unwrap(), data);
    }

    #[test]
    fn test_set_many_basic() {
        let mut bf = mem_archive(None);
        bf.set_many(
            [("a", Entry::from(1i32)), ("b", Entry::from(2i32))],
            EntryOptions::default(),
        )
        .unwrap();
        bf.flush().unwrap();
        assert_eq!(bf.get::<i32>("a").unwrap(), 1);
        assert_eq!(bf.get::<i32>("b").unwrap(), 2);
    }

    #[test]
    fn test_set_many_with_compression() {
        let mut bf = mem_archive(None);
        let payload = "x".repeat(1000);
        bf.set_many(
            [("big", Entry::new(payload.clone()).compress())],
            EntryOptions::default(),
        )
        .unwrap();
        bf.flush().unwrap();
        assert_eq!(bf.get::<String>("big").unwrap(), payload);
    }

    #[test]
    fn test_set_many_with_encryption() {
        let key = [0x42u8; 32];
        let mut bf = mem_archive(Some(key));
        bf.set_many(
            [("secret", Entry::from("top_secret").encrypt())],
            EntryOptions::default(),
        )
        .unwrap();
        bf.flush().unwrap();
        assert_eq!(bf.get::<String>("secret").unwrap(), "top_secret");
    }

    #[test]
    fn test_set_many_with_hash() {
        let mut bf = mem_archive(None);
        bf.set_many(
            [("hashed", Entry::from("data").hash())],
            EntryOptions::default(),
        )
        .unwrap();
        bf.flush().unwrap();
        assert!(bf.verify("hashed").unwrap());
        assert_eq!(bf.get::<String>("hashed").unwrap(), "data");
    }

    #[test]
    fn test_contains_and_len() {
        let mut bf = mem_archive(None);
        assert!(bf.is_empty());
        assert_eq!(bf.len(), 0);

        bf.set("a", 1i32).unwrap();
        bf.set("b", 2i32).unwrap();
        assert!(!bf.is_empty());
        assert_eq!(bf.len(), 2);
        assert!(bf.contains("a"));
        assert!(bf.contains("b"));
        assert!(!bf.contains("c"));
    }

    #[test]
    fn test_remove() {
        let mut bf = mem_archive(None);
        bf.set("a", 1i32).unwrap();
        assert!(bf.remove("a").unwrap());
        assert!(!bf.remove("a").unwrap());
        assert!(!bf.contains("a"));
    }

    #[test]
    fn test_reopen_from_stream() {
        let mut buf = Vec::new();
        {
            let mut bf =
                BinForge::create(Cursor::new(&mut buf), HeadFlags::default(), None).unwrap();
            bf.set("version", 42u32).unwrap();
            bf.set("title", "Test").unwrap();
        }

        let mut reopened = BinForge::open(Cursor::new(buf), None).unwrap();
        assert_eq!(reopened.get::<u32>("version").unwrap(), 42);
        assert_eq!(reopened.get::<String>("title").unwrap(), "Test");
    }

    #[test]
    fn test_compress_encrypt_roundtrip() {
        let key = [0x42u8; 32];
        let mut bf = mem_archive(Some(key));
        let payload = "repeat_me_12345_".repeat(100);

        bf.set_with(
            "secret",
            payload.as_str(),
            EntryOptions::new().compress().encrypt().hash(),
        )
        .unwrap();
        bf.flush().unwrap();

        assert_eq!(bf.get::<String>("secret").unwrap(), payload);
        assert!(bf.verify("secret").unwrap());
        assert!(bf.verify_all().unwrap().is_empty());
    }

    #[test]
    fn test_wrong_key_fails() {
        let key = [0x42u8; 32];
        let wrong_key = [0x99u8; 32];
        let mut buf = Vec::new();
        {
            let mut bf =
                BinForge::create(Cursor::new(&mut buf), HeadFlags::default(), Some(key)).unwrap();
            bf.set_with("secret", "top_secret", EntryOptions::new().encrypt())
                .unwrap();
        }
        let mut bad_bf = BinForge::open(Cursor::new(buf), Some(wrong_key)).unwrap();
        assert!(matches!(
            bad_bf.get::<String>("secret"),
            Err(BinForgeError::Crypto)
        ));
    }

    #[test]
    fn test_global_compress_and_seal() {
        let flags = HeadFlags {
            global_compress: true,
            has_global_hash: true,
            ..HeadFlags::default()
        };

        let mut buf = Vec::new();
        {
            let mut bf = BinForge::create(Cursor::new(&mut buf), flags, None).unwrap();
            bf.set("a", 1i32).unwrap();
            bf.set("b", "hello").unwrap();
            bf.seal().unwrap();
        }

        let mut reopened = BinForge::open(Cursor::new(buf), None).unwrap();
        assert!(reopened.is_global_compress());
        assert!(reopened.has_global_hash());
        assert!(reopened.verify_global_hash().unwrap());
        assert_eq!(reopened.get::<i32>("a").unwrap(), 1);
        assert_eq!(reopened.get::<String>("b").unwrap(), "hello");
    }

    #[test]
    fn test_struct_mode_basic() {
        let mut buf = Vec::new();
        {
            let mut bf =
                BinForge::create(Cursor::new(&mut buf), HeadFlags::default(), None).unwrap();
            bf.register_struct("Player", ["id", "name", "hp"]).unwrap();

            let mut p = HashMap::new();
            p.insert("id", Value::U32(1));
            p.insert("name", Value::Str("Hero".into()));
            p.insert("hp", Value::I32(100));
            bf.set("player_1", p).unwrap();
        }

        let mut reopened = BinForge::open(Cursor::new(buf), None).unwrap();
        assert!(reopened.is_struct_mode());
        assert_eq!(reopened.schemas().len(), 1);

        let loaded: HashMap<String, Value> = reopened.get("player_1").unwrap();
        assert_eq!(loaded["name"], Value::Str("Hero".into()));
        assert_eq!(loaded["hp"], Value::I32(100));
    }

    #[test]
    fn test_file_and_dir_roundtrip() {
        let base = std::env::temp_dir().join(format!("binforge_test_{}", std::process::id()));
        let src_dir = base.join("src_assets");
        let out_dir = base.join("out_assets");
        let archive_path = base.join("test.bfrg");

        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(src_dir.join("sub")).unwrap();
        std::fs::write(src_dir.join("readme.txt"), b"hello binforge").unwrap();
        std::fs::write(src_dir.join("sub/data.bin"), [10u8, 20, 30, 40]).unwrap();

        {
            let mut bf = BinForge::create_file(&archive_path, HeadFlags::default(), None).unwrap();
            bf.set_dir("assets", &src_dir, EntryOptions::new().compress())
                .unwrap();
            bf.extract_dir("assets", &out_dir).unwrap();
        }

        assert_eq!(
            std::fs::read(out_dir.join("readme.txt")).unwrap(),
            b"hello binforge"
        );
        assert_eq!(
            std::fs::read(out_dir.join("sub/data.bin")).unwrap(),
            vec![10u8, 20, 30, 40]
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_open_mmap_readonly() {
        let path = std::env::temp_dir().join(format!("binforge_mmap_{}.bfrg", std::process::id()));
        let _ = std::fs::remove_file(&path);

        {
            let mut bf = BinForge::create_file(&path, HeadFlags::default(), None).unwrap();
            bf.set("score", 9001u64).unwrap();
        }

        let mut mmap_bf = BinForge::open_mmap(&path, None).unwrap();
        assert_eq!(mmap_bf.get::<u64>("score").unwrap(), 9001);
        assert!(!mmap_bf.mmap_slice().is_empty());

        drop(mmap_bf);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_compact_preserves_data() {
        let mut bf = mem_archive(None);
        bf.set("a", "short").unwrap();
        bf.set("b", "keep_me").unwrap();
        bf.set("c", "delete_me").unwrap();

        bf.set_with("a", "much_longer_value", EntryOptions::new().append_only())
            .unwrap();
        bf.remove("c").unwrap();
        bf.compact().unwrap();

        assert_eq!(bf.get::<String>("a").unwrap(), "much_longer_value");
        assert_eq!(bf.get::<String>("b").unwrap(), "keep_me");
        assert!(matches!(
            bf.get::<String>("c"),
            Err(BinForgeError::KeyNotFound(_))
        ));
    }

    #[test]
    fn test_get_all_seq_returns_all_entries() {
        let mut bf = mem_archive(None);
        bf.set("a", 1i32).unwrap();
        bf.set("b", 2i32).unwrap();
        bf.set("c", 3i32).unwrap();
        bf.flush().unwrap();

        let all = bf.get_all_seq().unwrap();
        assert_eq!(all.len(), 3);
        assert_eq!(all["a"], Value::I32(1));
        assert_eq!(all["b"], Value::I32(2));
        assert_eq!(all["c"], Value::I32(3));
    }

    #[test]
    fn test_custom_magic() {
        let mut buf = Vec::new();
        {
            let mut bf = BinForge::create_with_magic(
                Cursor::new(&mut buf),
                HeadFlags::default(),
                None,
                Some(*b"MYCF"),
            )
            .unwrap();
            bf.set("a", 1i32).unwrap();
        }

        let reopened = BinForge::open(Cursor::new(buf), None).unwrap();
        assert_eq!(reopened.custom_magic(), Some(b"MYCF"));
    }
}
