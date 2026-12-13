use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::Path;

use memmap2::Mmap;
use rayon::prelude::*;

use crate::error::{BFResult, BinForgeError};
use crate::pipeline::{pack_entry, unpack_entry, verify_hash};
use crate::types::{
    Entry, EntryOptions, Head, HeadFlags, OptionsMask, Record, StructSchema, Table,
};
use crate::value::{PackedField, Value, ValueType};

type PreparedEntry = (String, ValueType, Vec<u8>, OptionsMask, EntryOptions);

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
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)?;

        Self::create(file, flags, cipher_key)
    }

    pub fn open_file<P: AsRef<Path>>(path: P, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;

        Self::open_rw(file, cipher_key)
    }

    pub fn truncate_to_table(&mut self) -> BFResult<()> {
        self.flush()?;
        self.stream
            .set_len(self.head.table_offset + self.head.table_size)?;
        Ok(())
    }
}

impl BinForge<Cursor<Mmap>> {
    /// Открывает существующий архив через memory-mapped файл (zero-copy read-only режим).
    pub fn open_mmap<P: AsRef<Path>>(path: P, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        let file = File::open(path)?;
        // SAFETY: файл открыт только для чтения; вызывающий код не должен изменять его извне во время жизни Mmap.
        let mmap = unsafe { Mmap::map(&file)? };
        Self::open(Cursor::new(mmap), cipher_key)
    }
}

impl<S: Read + Seek> BinForge<S> {
    /// Открывает поток только для чтения (без авто-flush в Drop).
    pub fn open(mut stream: S, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        stream.rewind()?;
        let head = Head::read_from(&mut stream)?;

        stream.seek(SeekFrom::Start(head.table_offset))?;
        let table = Table::read_from(
            &mut stream,
            head.flags.has_global_hash,
            head.flags.struct_mode,
        )?;

        Ok(Self {
            stream,
            head,
            table,
            cipher_key,
            dirty: false,
            flush_fn: None,
        })
    }

    pub fn schemas(&self) -> &HashMap<u16, StructSchema> {
        &self.table.schemas
    }

    pub fn schema_by_name(&self, name: &str) -> Option<&StructSchema> {
        self.table.schemas.values().find(|s| s.name == name)
    }

    /// Читает сырое значение без разворачивания `Value::Struct` в `Value::Map`.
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

        let mut buf = vec![0u8; stored_size as usize];
        self.stream.seek(SeekFrom::Start(record.offset))?;
        self.stream.read_exact(&mut buf)?;

        let raw = unpack_entry(&buf, record.mask.clone(), self.cipher_key.as_ref())?;
        Value::read_from(&mut raw.as_slice(), record.val_type)
    }

    /// Читает значение по ключу; если это `Value::Struct`, распаковывает и разворачивает поля в `Value::Map`.
    pub fn get_value(&mut self, key: &str) -> BFResult<Value> {
        let val = self.get_raw_value(key)?;
        self.hydrate_value(val)
    }

    fn hydrate_value(&self, val: Value) -> BFResult<Value> {
        match val {
            Value::Struct(struct_id, fields) => {
                let schema = self.table.schemas.get(&struct_id).ok_or_else(|| {
                    BinForgeError::InvalidData(format!("Unknown struct schema id: {struct_id}"))
                })?;

                let mut map = HashMap::with_capacity(fields.len());
                for (idx, pf) in fields.into_iter().enumerate() {
                    let field_name = schema.fields.get(idx).cloned().ok_or_else(|| {
                        BinForgeError::InvalidData(format!(
                            "Struct '{}' field index {idx} out of bounds",
                            schema.name
                        ))
                    })?;
                    let raw = unpack_entry(&pf.data, pf.mask, self.cipher_key.as_ref())?;
                    let decoded = Value::read_from(&mut raw.as_slice(), pf.val_type)?;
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

    /// Проверяет SHA-256 хеш отдельного поля внутри записи-структуры.
    pub fn verify_field(&mut self, key: &str, field_name: &str) -> BFResult<bool> {
        let Value::Struct(struct_id, fields) = self.get_raw_value(key)? else {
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
            })?;

        let pf = fields.get(idx).ok_or_else(|| {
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

    /// Проверяет одновременно хеш самой структуры (если задан) и хеши всех полей, у которых включён SHA-256.
    pub fn verify_struct(&mut self, key: &str) -> BFResult<bool> {
        let record = self
            .table
            .records
            .get(key)
            .ok_or_else(|| BinForgeError::KeyNotFound(key.to_string()))?;

        if record.mask.sha256.is_some() && !self.verify(key)? {
            return Ok(false);
        }

        let Value::Struct(struct_id, fields) = self.get_raw_value(key)? else {
            return Err(BinForgeError::TypeMismatch {
                expected: "Struct".to_string(),
                actual: "non-Struct".to_string(),
            });
        };

        let schema = self.table.schemas.get(&struct_id).ok_or_else(|| {
            BinForgeError::InvalidData(format!("Unknown struct schema id: {struct_id}"))
        })?;

        for (idx, pf) in fields.iter().enumerate() {
            if let Some(expected_hash) = pf.mask.sha256 {
                let raw = unpack_entry(&pf.data, pf.mask.clone(), self.cipher_key.as_ref())?;
                if !verify_hash(&raw, &expected_hash) {
                    let _ = schema.fields.get(idx);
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
        let mut head = Head {
            flags,
            table_offset: 0,
            table_size: 0,
            custom_magic: None,
            global_nonce: None,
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

    /// Открывает поток для чтения и записи (с авто-flush в Drop).
    pub fn open_rw(stream: S, cipher_key: Option<[u8; 32]>) -> BFResult<Self> {
        let mut bf = Self::open(stream, cipher_key)?;
        bf.flush_fn = Some(Self::flush);
        Ok(bf)
    }

    /// Регистрирует схему структуры с дефолтными опциями полей.
    pub fn register_struct<I, F>(&mut self, name: &str, fields: I) -> BFResult<u16>
    where
        I: IntoIterator<Item = F>,
        F: Into<String>,
    {
        let items: Vec<(String, EntryOptions)> = fields
            .into_iter()
            .map(|f| (f.into(), EntryOptions::default()))
            .collect();
        self.register_struct_with_options(name, items)
    }

    /// Регистрирует схему структуры с индивидуальными опциями хранения для каждого поля.
    pub fn register_struct_with_options<I, F>(&mut self, name: &str, fields: I) -> BFResult<u16>
    where
        I: IntoIterator<Item = (F, EntryOptions)>,
        F: Into<String>,
    {
        if let Some(existing) = self.table.schemas.values().find(|s| s.name == name) {
            return Ok(existing.id);
        }

        let next_id = self.table.schemas.keys().max().map(|m| m + 1).unwrap_or(0);

        let mut field_names = Vec::new();
        let mut field_options = Vec::new();
        for (f, opts) in fields {
            field_names.push(f.into());
            field_options.push(opts);
        }

        let schema = StructSchema {
            id: next_id,
            name: name.to_string(),
            fields: field_names,
            field_options,
        };

        self.head.flags.struct_mode = true;
        self.table.schemas.insert(next_id, schema);
        self.dirty = true;
        Ok(next_id)
    }

    fn pack_field_value(&self, val: Value, opts: &EntryOptions) -> BFResult<PackedField> {
        let val_type = val.val_type();
        let mut raw = Vec::new();
        val.write_to(&mut raw, opts.capacity.map(u128::from))?;
        let (data, mask) = pack_entry(&raw, opts, self.cipher_key.as_ref())?;
        Ok(PackedField {
            val_type,
            mask,
            data,
        })
    }

    /// Собирает `Value::Struct` из пар `(имя_поля, значение)` с применением опций схемы.
    pub fn make_struct<I, K, V>(&self, struct_name: &str, fields: I) -> BFResult<Value>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: Into<Value>,
    {
        let entries = fields.into_iter().map(|(k, v)| (k, Entry::from(v.into())));
        self.make_struct_entries(struct_name, entries)
    }

    /// Собирает `Value::Struct` с возможностью задать индивидуальные опции (`Entry`) на каждом поле.
    pub fn make_struct_entries<I, K, E>(&self, struct_name: &str, fields: I) -> BFResult<Value>
    where
        I: IntoIterator<Item = (K, E)>,
        K: AsRef<str>,
        E: Into<Entry>,
    {
        let schema = self.schema_by_name(struct_name).ok_or_else(|| {
            BinForgeError::InvalidData(format!("Struct schema '{struct_name}' is not registered"))
        })?;

        let mut map: HashMap<String, Entry> = fields
            .into_iter()
            .map(|(k, e)| (k.as_ref().to_string(), e.into()))
            .collect();

        if map.len() != schema.fields.len() {
            return Err(BinForgeError::InvalidData(format!(
                "Struct '{}' expects {} fields, got {}",
                schema.name,
                schema.fields.len(),
                map.len()
            )));
        }

        let mut packed_fields = Vec::with_capacity(schema.fields.len());
        for (idx, field_name) in schema.fields.iter().enumerate() {
            let entry = map.remove(field_name).ok_or_else(|| {
                BinForgeError::InvalidData(format!(
                    "Missing field '{field_name}' for struct '{}'",
                    schema.name
                ))
            })?;

            let schema_opts = schema.field_options.get(idx).cloned().unwrap_or_default();
            let effective_opts = match entry.options {
                Some(override_opts) if override_opts.inherit => EntryOptions {
                    compress: override_opts.compress || schema_opts.compress,
                    encrypt: override_opts.encrypt || schema_opts.encrypt,
                    hash: override_opts.hash || schema_opts.hash,
                    capacity: override_opts.capacity.or(schema_opts.capacity),
                    append_only: override_opts.append_only || schema_opts.append_only,
                    parent: override_opts.parent.or(schema_opts.parent),
                    inherit: true,
                },
                Some(override_opts) => override_opts,
                None => schema_opts,
            };

            let val = self.compact_value(entry.value)?;
            packed_fields.push(self.pack_field_value(val, &effective_opts)?);
        }

        Ok(Value::Struct(schema.id, packed_fields))
    }

    /// Собирает структуру с опциями полей и сразу записывает её с общими опциями структуры `struct_opts`.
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

    fn compact_value(&self, val: Value) -> BFResult<Value> {
        if !self.head.flags.struct_mode || self.table.schemas.is_empty() {
            return Ok(val);
        }

        match val {
            Value::Map(mut map) => {
                let matched_id = self.table.schemas.values().find_map(|schema| {
                    if schema.fields.len() == map.len()
                        && schema.fields.iter().all(|f| map.contains_key(f))
                    {
                        Some(schema.id)
                    } else {
                        None
                    }
                });

                if let Some(id) = matched_id {
                    let schema = &self.table.schemas[&id];
                    let mut packed_fields = Vec::with_capacity(schema.fields.len());
                    for (idx, field) in schema.fields.iter().enumerate() {
                        let field_val = map.remove(field).unwrap_or(Value::Null);
                        let compacted = self.compact_value(field_val)?;
                        let f_opts = schema.field_options.get(idx).cloned().unwrap_or_default();
                        packed_fields.push(self.pack_field_value(compacted, &f_opts)?);
                    }
                    Ok(Value::Struct(id, packed_fields))
                } else {
                    let mut compacted = HashMap::with_capacity(map.len());
                    for (k, v) in map {
                        compacted.insert(k, self.compact_value(v)?);
                    }
                    Ok(Value::Map(compacted))
                }
            }
            Value::Array(t, items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.compact_value(item)?);
                }
                Ok(Value::Array(t, out))
            }
            Value::DynamicArray(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(self.compact_value(item)?);
                }
                Ok(Value::DynamicArray(out))
            }
            other => Ok(other),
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

    pub fn set_many<I, K, E>(&mut self, entries: I, default_opts: EntryOptions) -> BFResult<()>
    where
        I: IntoIterator<Item = (K, E)>,
        K: AsRef<str>,
        E: Into<Entry>,
    {
        let mut items = Vec::new();
        for (k, e) in entries {
            let key_str = k.as_ref().to_string();
            let entry = e.into();
            let raw_opts = entry.options.unwrap_or_else(|| default_opts.clone());
            let resolved = self.resolve_options(&key_str, &raw_opts);
            let compacted = self.compact_value(entry.value)?;
            items.push((key_str, compacted, resolved));
        }

        let cipher_key = self.cipher_key.as_ref();

        let prepared: Vec<BFResult<PreparedEntry>> = items
            .into_par_iter()
            .map(|(key, val, opts)| {
                let val_type = val.val_type();
                let mut raw = Vec::new();
                val.write_to(&mut raw, opts.capacity.map(u128::from))?;
                let (packed, mask) = pack_entry(&raw, &opts, cipher_key)?;
                Ok((key, val_type, packed, mask, opts))
            })
            .collect();

        for item in prepared {
            let (key, val_type, packed, mask, opts) = item?;
            self.write_prepared(&key, val_type, packed, mask, &opts)?;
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
                let mut raw = Vec::new();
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
        let mut raw = Vec::new();
        compacted.write_to(&mut raw, resolved.capacity.map(u128::from))?;
        let (packed, mask) = pack_entry(&raw, &resolved, self.cipher_key.as_ref())?;
        self.write_prepared(key, compacted.val_type(), packed, mask, &resolved)
    }

    fn write_prepared(
        &mut self,
        key: &str,
        val_type: ValueType,
        packed: Vec<u8>,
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

        self.stream.seek(SeekFrom::Start(offset))?;
        self.stream.write_all(&packed)?;

        let padding = target_slot.saturating_sub(packed.len() as u64);
        if padding > 0 {
            std::io::copy(&mut std::io::repeat(0).take(padding), &mut self.stream)?;
        }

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

        let mut buf = [0u8; 64 * 1024];
        let total = self.head.table_offset - from_offset;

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
        let mut buf = [0u8; 64 * 1024];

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

        let mut table_buf = Vec::new();
        self.table.write_to(
            &mut table_buf,
            self.head.flags.has_global_hash,
            self.head.flags.struct_mode,
        )?;

        self.stream.seek(SeekFrom::Start(self.head.table_offset))?;
        self.stream.write_all(&table_buf)?;

        self.head.table_size = table_buf.len() as u64;
        self.stream.rewind()?;
        self.head.write_to(&mut self.stream)?;

        self.stream.flush()?;
        self.dirty = false;

        Ok(())
    }
}

impl<S: Read + Seek> Drop for BinForge<S> {
    fn drop(&mut self) {
        if let Some(flush) = self.flush_fn {
            let _ = flush(self);
        }
    }
}
