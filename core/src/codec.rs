#[cfg(debug_assertions)]
use log::debug;
use std::collections::HashMap;
use std::io::{self, Cursor, Read, Write};

use crate::error::{BFResult, BinForgeError};
use crate::pipeline::{compute_hash, pack_global_payload, unpack_global_payload};
use crate::types::{
    BASE_HEADER_SIZE, EntryOptions, FieldIndexWidth, Head, HeadFlags, MAGIC, OptionsMask, Record,
    StructSchema, Table, VERSION, head_flags, options_mask,
};
use crate::value::{PackedField, Value, ValueType};

/// Maximum reasonable length for a single allocated buffer.
/// Prevents OOM panics when reading corrupted or specially crafted .bfrg files
/// that contain absurdly large length fields (e.g. u64::MAX).
const MAX_REASONABLE_LEN: usize = 256 * 1024 * 1024; // 256 MiB

impl HeadFlags {
    pub fn get_size(&self) -> u64 {
        let mut size = 0;
        if self.has_custom_magic {
            size += 4;
        }
        if self.global_encrypt {
            size += 12;
        }
        size
    }

    pub fn get_bytes(&self) -> [u8; 2] {
        let mut result = 0u16;
        if self.struct_mode {
            result |= head_flags::STRUCT_MODE;
        }
        if self.global_compress {
            result |= head_flags::GLOBAL_COMPRESS;
        }
        if self.global_encrypt {
            result |= head_flags::GLOBAL_ENCRYPT;
        }
        if self.has_custom_magic {
            result |= head_flags::HAS_CUSTOM_MAGIC;
        }
        if self.has_global_hash {
            result |= head_flags::HAS_GLOBAL_HASH;
        }
        result.to_le_bytes()
    }

    pub fn from_bytes(buf: [u8; 2]) -> Self {
        let raw = u16::from_le_bytes(buf);
        Self {
            struct_mode: (raw & head_flags::STRUCT_MODE) != 0,
            global_compress: (raw & head_flags::GLOBAL_COMPRESS) != 0,
            global_encrypt: (raw & head_flags::GLOBAL_ENCRYPT) != 0,
            has_custom_magic: (raw & head_flags::HAS_CUSTOM_MAGIC) != 0,
            has_global_hash: (raw & head_flags::HAS_GLOBAL_HASH) != 0,
        }
    }
}

impl Head {
    pub fn disk_size(&self) -> u64 {
        BASE_HEADER_SIZE + self.flags.get_size()
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(MAGIC)?;
        w.write_all(&VERSION.to_le_bytes())?;
        w.write_all(&self.flags.get_bytes())?;
        w.write_all(&self.table_offset.to_le_bytes())?;
        w.write_all(&self.table_size.to_le_bytes())?;

        if let Some(custom) = &self.custom_magic {
            w.write_all(custom)?;
        }
        if let Some(nonce) = &self.global_nonce {
            w.write_all(nonce)?;
        }
        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Self> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid magic bytes",
            ));
        }

        let mut buf2 = [0u8; 2];
        r.read_exact(&mut buf2)?;
        let version = u16::from_le_bytes(buf2);
        if version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported version: {version}"),
            ));
        }

        r.read_exact(&mut buf2)?;
        let flags = HeadFlags::from_bytes(buf2);

        let mut buf8 = [0u8; 8];
        r.read_exact(&mut buf8)?;
        let table_offset = u64::from_le_bytes(buf8);

        r.read_exact(&mut buf8)?;
        let table_size = u64::from_le_bytes(buf8);

        let custom_magic = if flags.has_custom_magic {
            let mut cm = [0u8; 4];
            r.read_exact(&mut cm)?;
            Some(cm)
        } else {
            None
        };

        let toc_nonce = if flags.global_encrypt {
            let mut nonce = [0u8; 12];
            r.read_exact(&mut nonce)?;
            Some(nonce)
        } else {
            None
        };

        Ok(Self {
            flags,
            table_offset,
            table_size,
            custom_magic,
            global_nonce: toc_nonce,
        })
    }
}

impl OptionsMask {
    pub fn to_byte(&self) -> u8 {
        let mut mask = 0u8;
        if self.raw_size.is_some() {
            mask |= options_mask::RAW_SIZE;
        }
        if self.stored_size.is_some() {
            mask |= options_mask::STORED_SIZE;
        }
        if self.capacity.is_some() {
            mask |= options_mask::CAPACITY;
        }
        if self.nonce.is_some() {
            mask |= options_mask::NONCE;
        }
        if self.sha256.is_some() {
            mask |= options_mask::SHA256;
        }
        if self.parent.is_some() {
            mask |= options_mask::PARENT;
        }
        mask
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> BFResult<()> {
        w.write_all(&[self.to_byte()])?;

        if let Some(raw) = self.raw_size {
            w.write_all(&raw.to_le_bytes())?;
        }
        if let Some(stored) = self.stored_size {
            w.write_all(&stored.to_le_bytes())?;
        }
        if let Some(cap) = self.capacity {
            w.write_all(&cap.to_le_bytes())?;
        }
        if let Some(nonce) = &self.nonce {
            w.write_all(nonce)?;
        }
        if let Some(sha) = &self.sha256 {
            w.write_all(sha)?;
        }
        if let Some(parent) = &self.parent {
            write_str_u16(w, parent)?;
        }

        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R) -> BFResult<Self> {
        let mut mask_buf = [0u8; 1];
        r.read_exact(&mut mask_buf)?;
        let mask = mask_buf[0];

        let mut buf8 = [0u8; 8];

        let raw_size = if (mask & options_mask::RAW_SIZE) != 0 {
            r.read_exact(&mut buf8)?;
            Some(u64::from_le_bytes(buf8))
        } else {
            None
        };

        let stored_size = if (mask & options_mask::STORED_SIZE) != 0 {
            r.read_exact(&mut buf8)?;
            Some(u64::from_le_bytes(buf8))
        } else {
            None
        };

        let capacity = if (mask & options_mask::CAPACITY) != 0 {
            r.read_exact(&mut buf8)?;
            Some(u64::from_le_bytes(buf8))
        } else {
            None
        };

        let nonce = if (mask & options_mask::NONCE) != 0 {
            let mut n = [0u8; 12];
            r.read_exact(&mut n)?;
            Some(n)
        } else {
            None
        };

        let sha256 = if (mask & options_mask::SHA256) != 0 {
            let mut s = [0u8; 32];
            r.read_exact(&mut s)?;
            Some(s)
        } else {
            None
        };

        let parent = if (mask & options_mask::PARENT) != 0 {
            Some(read_str_u16(r)?)
        } else {
            None
        };

        Ok(Self {
            raw_size,
            stored_size,
            capacity,
            nonce,
            sha256,
            parent,
        })
    }
}

impl Record {
    pub fn write_to<W: Write>(&self, w: &mut W) -> BFResult<()> {
        write_str_u16(w, &self.key)?;
        w.write_all(&[self.val_type as u8])?;
        w.write_all(&self.offset.to_le_bytes())?;
        self.mask.write_to(w)?;
        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R) -> BFResult<Self> {
        let key = read_str_u16(r)?;

        let mut type_buf = [0u8; 1];
        r.read_exact(&mut type_buf)?;
        let val_type = ValueType::try_from(type_buf[0])?;

        let mut offset_buf = [0u8; 8];
        r.read_exact(&mut offset_buf)?;
        let offset = u64::from_le_bytes(offset_buf);

        let mask = OptionsMask::read_from(r)?;

        Ok(Self {
            key,
            val_type,
            offset,
            mask,
        })
    }
}

impl StructSchema {
    pub fn write_to<W: Write>(&self, w: &mut W) -> BFResult<()> {
        #[cfg(debug_assertions)]
        debug!(
            "Write StructSchema id={} name='{}' fields={} capacity={:?} width={:?}",
            self.id,
            self.name,
            self.fields.len(),
            self.field_capacity,
            self.index_width()
        );

        w.write_all(&self.id.to_le_bytes())?;
        write_str_u16(w, &self.name)?;
        w.write_all(&[u8::from(self.field_capacity.is_some())])?;
        if let Some(cap) = self.field_capacity {
            w.write_all(&cap.to_le_bytes())?;
        }
        let field_count = u32::try_from(self.fields.len())
            .map_err(|_| BinForgeError::InvalidData("Too many fields in struct".into()))?;
        w.write_all(&field_count.to_le_bytes())?;
        for (idx, field) in self.fields.iter().enumerate() {
            write_str_u16(w, field)?;
            let opts = self.field_options.get(idx).cloned().unwrap_or_default();
            w.write_all(&[opts.to_flags_byte()])?;
            if let Some(cap) = opts.capacity {
                w.write_all(&cap.to_le_bytes())?;
            }
        }
        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R) -> BFResult<Self> {
        let mut buf2 = [0u8; 2];
        r.read_exact(&mut buf2)?;
        let id = u16::from_le_bytes(buf2);

        let name = read_str_u16(r)?;

        let mut cap_flag = [0u8; 1];
        r.read_exact(&mut cap_flag)?;
        let mut buf8 = [0u8; 8];
        let field_capacity = if cap_flag[0] != 0 {
            r.read_exact(&mut buf8)?;
            Some(u64::from_le_bytes(buf8))
        } else {
            None
        };

        let mut buf4 = [0u8; 4];
        r.read_exact(&mut buf4)?;
        let field_count = u32::from_le_bytes(buf4) as usize;
        let mut fields = Vec::with_capacity(field_count);
        let mut field_options = Vec::with_capacity(field_count);

        let mut flag_buf = [0u8; 1];

        for _ in 0..field_count {
            fields.push(read_str_u16(r)?);
            r.read_exact(&mut flag_buf)?;
            let f = flag_buf[0];
            let capacity = if (f & (1 << 3)) != 0 {
                r.read_exact(&mut buf8)?;
                Some(u64::from_le_bytes(buf8))
            } else {
                None
            };
            field_options.push(EntryOptions {
                compress: (f & (1 << 0)) != 0,
                encrypt: (f & (1 << 1)) != 0,
                hash: (f & (1 << 2)) != 0,
                capacity,
                append_only: (f & (1 << 4)) != 0,
                parent: None,
                inherit: true,
            });
        }

        let schema = Self {
            id,
            name,
            fields,
            field_options,
            field_capacity,
        };

        #[cfg(debug_assertions)]
        debug!(
            "Read StructSchema id={} name='{}' fields={} capacity={:?} width={:?}",
            schema.id,
            schema.name,
            schema.fields.len(),
            schema.field_capacity,
            schema.index_width()
        );

        Ok(schema)
    }
}

impl Table {
    /// Serializes schemas + records deterministically (used when computing/verifying global hash).
    pub fn serialize_body(&self, struct_mode: bool) -> BFResult<Vec<u8>> {
        let mut body = Vec::new();
        if struct_mode {
            let schema_count = u16::try_from(self.schemas.len())
                .map_err(|_| BinForgeError::InvalidData("Too many struct schemas".into()))?;
            body.write_all(&schema_count.to_le_bytes())?;
            let mut schema_ids: Vec<u16> = self.schemas.keys().copied().collect();
            schema_ids.sort_unstable();
            for id in schema_ids {
                if let Some(schema) = self.schemas.get(&id) {
                    schema.write_to(&mut body)?;
                }
            }
        }

        write_len(&mut body, self.records.len(), None)?;
        let mut keys: Vec<&String> = self.records.keys().collect();
        keys.sort_unstable();
        for key in keys {
            if let Some(record) = self.records.get(key) {
                record.write_to(&mut body)?;
            }
        }
        Ok(body)
    }

    pub fn deserialize_body(
        body: &[u8],
        struct_mode: bool,
    ) -> BFResult<(HashMap<u16, StructSchema>, HashMap<String, Record>)> {
        let mut cursor = Cursor::new(body);
        let mut schemas = HashMap::new();
        if struct_mode {
            let mut buf2 = [0u8; 2];
            cursor.read_exact(&mut buf2)?;
            let schema_count = u16::from_le_bytes(buf2) as usize;
            schemas.reserve(schema_count);
            for _ in 0..schema_count {
                let schema = StructSchema::read_from(&mut cursor)?;
                schemas.insert(schema.id, schema);
            }
        }

        let len = read_len(&mut cursor)?;
        let mut records = HashMap::with_capacity(len);
        for _ in 0..len {
            let record = Record::read_from(&mut cursor)?;
            records.insert(record.key.clone(), record);
        }

        Ok((schemas, records))
    }

    pub fn write_to<W: Write>(
        &self,
        w: &mut W,
        has_global_hash: bool,
        struct_mode: bool,
    ) -> BFResult<()> {
        self.write_with_global_ops(w, has_global_hash, struct_mode, false, false, None, None)
    }

    /// Writes the table using the already-computed `self.global_hash` (if `has_global_hash` is true)
    /// without recomputing it on every intermediate `flush()`.
    #[allow(clippy::too_many_arguments)]
    pub fn write_with_global_ops<W: Write>(
        &self,
        w: &mut W,
        has_global_hash: bool,
        struct_mode: bool,
        global_compress: bool,
        global_encrypt: bool,
        global_nonce: Option<&[u8; 12]>,
        cipher_key: Option<&[u8; 32]>,
    ) -> BFResult<()> {
        let mut body = Vec::new();
        if struct_mode {
            let schema_count = u16::try_from(self.schemas.len())
                .map_err(|_| BinForgeError::InvalidData("Too many struct schemas".into()))?;
            body.write_all(&schema_count.to_le_bytes())?;
            for schema in self.schemas.values() {
                schema.write_to(&mut body)?;
            }
        }

        write_len(&mut body, self.records.len(), None)?;
        for record in self.records.values() {
            record.write_to(&mut body)?;
        }

        if has_global_hash {
            let hash = self.global_hash.as_ref().ok_or_else(|| {
                BinForgeError::InvalidData(
                    "Flag has_global_hash is set, but global_hash is not computed (call update_global_hash() or seal())".into(),
                )
            })?;
            w.write_all(hash)?;
        }

        let out = pack_global_payload(
            &body,
            global_compress,
            global_encrypt,
            global_nonce,
            cipher_key,
        )?;
        w.write_all(&out)?;
        Ok(())
    }

    pub fn read_from<R: Read>(
        r: &mut R,
        has_global_hash: bool,
        struct_mode: bool,
    ) -> BFResult<Self> {
        Self::read_with_global_ops(r, has_global_hash, struct_mode, false, false, None, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn read_with_global_ops<R: Read>(
        r: &mut R,
        has_global_hash: bool,
        struct_mode: bool,
        global_compress: bool,
        global_encrypt: bool,
        global_nonce: Option<&[u8; 12]>,
        cipher_key: Option<&[u8; 32]>,
    ) -> BFResult<Self> {
        let global_hash = if has_global_hash {
            let mut hash = [0u8; 32];
            r.read_exact(&mut hash)?;
            Some(hash)
        } else {
            None
        };

        let mut encoded_body = Vec::new();
        r.read_to_end(&mut encoded_body)?;

        let body = unpack_global_payload(
            &encoded_body,
            global_compress,
            global_encrypt,
            global_nonce,
            cipher_key,
        )?;

        let (schemas, records) = Self::deserialize_body(&body, struct_mode)?;
        let table = Self {
            global_hash,
            schemas,
            records,
        };

        if let Some(expected_hash) = global_hash {
            let canonical = table.serialize_body(struct_mode)?;
            let actual_hash = compute_hash(&canonical);
            if actual_hash != expected_hash {
                return Err(BinForgeError::InvalidData(
                    "Global hash mismatch in archive table".into(),
                ));
            }
        }

        Ok(table)
    }
}

impl TryFrom<u8> for ValueType {
    type Error = BinForgeError;

    fn try_from(v: u8) -> BFResult<Self> {
        #[cfg(debug_assertions)]
        debug!("ValueType try_from {v}");
        match v {
            0 => Ok(Self::Null),
            1 => Ok(Self::Bool),
            2 => Ok(Self::I8),
            3 => Ok(Self::I16),
            4 => Ok(Self::I32),
            5 => Ok(Self::I64),
            6 => Ok(Self::I128),
            7 => Ok(Self::U8),
            8 => Ok(Self::U16),
            9 => Ok(Self::U32),
            10 => Ok(Self::U64),
            11 => Ok(Self::U128),
            12 => Ok(Self::F32),
            13 => Ok(Self::F64),
            14 => Ok(Self::Str),
            15 => Ok(Self::Bytes),
            16 => Ok(Self::Array),
            17 => Ok(Self::DynamicArray),
            18 => Ok(Self::Map),
            19 => Ok(Self::File),
            20 => Ok(Self::Dir),
            21 => Ok(Self::Struct),
            _ => Err(BinForgeError::InvalidData(format!(
                "Unknown ValueType: {v}"
            ))),
        }
    }
}

impl Value {
    pub fn val_type(&self) -> ValueType {
        match self {
            Value::Null => ValueType::Null,
            Value::Bool(_) => ValueType::Bool,
            Value::I8(_) => ValueType::I8,
            Value::I16(_) => ValueType::I16,
            Value::I32(_) => ValueType::I32,
            Value::I64(_) => ValueType::I64,
            Value::I128(_) => ValueType::I128,
            Value::U8(_) => ValueType::U8,
            Value::U16(_) => ValueType::U16,
            Value::U32(_) => ValueType::U32,
            Value::U64(_) => ValueType::U64,
            Value::U128(_) => ValueType::U128,
            Value::F32(_) => ValueType::F32,
            Value::F64(_) => ValueType::F64,
            Value::Str(_) => ValueType::Str,
            Value::Bytes(_) => ValueType::Bytes,
            Value::Array(_, _) => ValueType::Array,
            Value::DynamicArray(_) => ValueType::DynamicArray,
            Value::Map(_) => ValueType::Map,
            Value::File(_) => ValueType::File,
            Value::Dir(_) => ValueType::Dir,
            Value::Struct(_, _, _) => ValueType::Struct,
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W, capacity: Option<u128>) -> BFResult<()> {
        #[cfg(debug_assertions)]
        debug!("Write {self}, capacity: {}", capacity.unwrap_or(0));
        match self {
            Value::Null => {}
            Value::Bool(v) => w.write_all(&[u8::from(*v)])?,
            Value::I8(v) => w.write_all(&v.to_le_bytes())?,
            Value::I16(v) => w.write_all(&v.to_le_bytes())?,
            Value::I32(v) => w.write_all(&v.to_le_bytes())?,
            Value::I64(v) => w.write_all(&v.to_le_bytes())?,
            Value::I128(v) => w.write_all(&v.to_le_bytes())?,
            Value::U8(v) => w.write_all(&v.to_le_bytes())?,
            Value::U16(v) => w.write_all(&v.to_le_bytes())?,
            Value::U32(v) => w.write_all(&v.to_le_bytes())?,
            Value::U64(v) => w.write_all(&v.to_le_bytes())?,
            Value::U128(v) => w.write_all(&v.to_le_bytes())?,
            Value::F32(v) => w.write_all(&v.to_le_bytes())?,
            Value::F64(v) => w.write_all(&v.to_le_bytes())?,
            Value::Str(v) => write_str(w, v, capacity)?,
            Value::Bytes(bytes) | Value::File(bytes) => {
                write_len(w, bytes.len(), capacity)?;
                w.write_all(bytes)?;
            }
            Value::Array(value_type, items) => {
                w.write_all(&[*value_type as u8])?;
                write_len(w, items.len(), capacity)?;
                for item in items {
                    if item.val_type() != *value_type {
                        return Err(BinForgeError::InvalidData(
                            "Array element type mismatch".to_string(),
                        ));
                    }
                    item.write_to(w, None)?;
                }
            }
            Value::DynamicArray(items) => {
                write_len(w, items.len(), capacity)?;
                for item in items {
                    w.write_all(&[item.val_type() as u8])?;
                    item.write_to(w, None)?;
                }
            }
            Value::Map(hash_map) => {
                write_len(w, hash_map.len(), capacity)?;

                for (key, v) in hash_map {
                    write_str_u16(w, key)?;
                    w.write_all(&[v.val_type() as u8])?;
                    v.write_to(w, None)?;
                }
            }
            Value::Dir(files) => {
                write_len(w, files.len(), capacity)?;
                for path in files {
                    write_str_u16(w, path)?;
                }
            }
            Value::Struct(struct_id, index_width, fields) => {
                w.write_all(&struct_id.to_le_bytes())?;
                w.write_all(&[*index_width as u8])?;
                write_field_index(w, fields.len() as u64, *index_width)?;
                for pf in fields {
                    write_field_index(w, pf.field_index, *index_width)?;
                    if let Some(inline_val) = &pf.inline_value {
                        w.write_all(&[pf.val_type as u8])?;
                        inline_val.write_to(w, None)?;
                    } else {
                        w.write_all(&[(pf.val_type as u8) | 0x80])?;
                        pf.mask.write_to(w)?;
                        let slot = (pf.data.len() as u64).max(pf.mask.capacity.unwrap_or(0));
                        w.write_all(&pf.data)?;
                        let pad = slot.saturating_sub(pf.data.len() as u64);
                        if pad > 0 {
                            std::io::copy(&mut std::io::repeat(0).take(pad), w)?;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R, val_type: ValueType) -> BFResult<Self> {
        #[cfg(debug_assertions)]
        debug!("Read {val_type}");
        match val_type {
            ValueType::Null => Ok(Self::Null),
            ValueType::Bool => {
                let mut buf = [0u8; 1];
                r.read_exact(&mut buf)?;
                Ok(Self::Bool(buf[0] != 0))
            }
            ValueType::I8 => {
                let mut buf = [0u8; 1];
                r.read_exact(&mut buf)?;
                Ok(Self::I8(i8::from_le_bytes(buf)))
            }
            ValueType::I16 => {
                let mut buf = [0u8; 2];
                r.read_exact(&mut buf)?;
                Ok(Self::I16(i16::from_le_bytes(buf)))
            }
            ValueType::I32 => {
                let mut buf = [0u8; 4];
                r.read_exact(&mut buf)?;
                Ok(Self::I32(i32::from_le_bytes(buf)))
            }
            ValueType::I64 => {
                let mut buf = [0u8; 8];
                r.read_exact(&mut buf)?;
                Ok(Self::I64(i64::from_le_bytes(buf)))
            }
            ValueType::I128 => {
                let mut buf = [0u8; 16];
                r.read_exact(&mut buf)?;
                Ok(Self::I128(i128::from_le_bytes(buf)))
            }
            ValueType::U8 => {
                let mut buf = [0u8; 1];
                r.read_exact(&mut buf)?;
                Ok(Self::U8(u8::from_le_bytes(buf)))
            }
            ValueType::U16 => {
                let mut buf = [0u8; 2];
                r.read_exact(&mut buf)?;
                Ok(Self::U16(u16::from_le_bytes(buf)))
            }
            ValueType::U32 => {
                let mut buf = [0u8; 4];
                r.read_exact(&mut buf)?;
                Ok(Self::U32(u32::from_le_bytes(buf)))
            }
            ValueType::U64 => {
                let mut buf = [0u8; 8];
                r.read_exact(&mut buf)?;
                Ok(Self::U64(u64::from_le_bytes(buf)))
            }
            ValueType::U128 => {
                let mut buf = [0u8; 16];
                r.read_exact(&mut buf)?;
                Ok(Self::U128(u128::from_le_bytes(buf)))
            }
            ValueType::F32 => {
                let mut buf = [0u8; 4];
                r.read_exact(&mut buf)?;
                Ok(Self::F32(f32::from_le_bytes(buf)))
            }
            ValueType::F64 => {
                let mut buf = [0u8; 8];
                r.read_exact(&mut buf)?;
                Ok(Self::F64(f64::from_le_bytes(buf)))
            }
            ValueType::Str => Ok(Self::Str(read_str(r)?)),
            ValueType::Bytes => {
                let len = read_len(r)?;
                let mut bytes = vec![0u8; len];
                r.read_exact(&mut bytes)?;
                Ok(Self::Bytes(bytes))
            }
            ValueType::Array => {
                let mut buf_type = [0u8; 1];
                r.read_exact(&mut buf_type)?;
                let value_type = ValueType::try_from(buf_type[0])?;

                let len = read_len(r)?;
                let mut items: Vec<Self> = Vec::with_capacity(len);

                for _ in 0..len {
                    items.push(Self::read_from(r, value_type)?);
                }
                Ok(Self::Array(value_type, items))
            }
            ValueType::DynamicArray => {
                let len = read_len(r)?;
                let mut items: Vec<Self> = Vec::with_capacity(len);

                for _ in 0..len {
                    let mut buf_type = [0u8; 1];
                    r.read_exact(&mut buf_type)?;
                    let value_type = ValueType::try_from(buf_type[0])?;

                    items.push(Self::read_from(r, value_type)?);
                }
                Ok(Self::DynamicArray(items))
            }
            ValueType::Map => {
                let len = read_len(r)?;
                let mut hash_map: HashMap<String, Self> = HashMap::with_capacity(len);

                for _ in 0..len {
                    let key = read_str_u16(r)?;

                    let mut buf_type = [0u8; 1];
                    r.read_exact(&mut buf_type)?;
                    let value_type = ValueType::try_from(buf_type[0])?;

                    let value = Self::read_from(r, value_type)?;

                    hash_map.insert(key, value);
                }
                Ok(Self::Map(hash_map))
            }
            ValueType::File => {
                let len = read_len(r)?;
                let mut bytes = vec![0u8; len];
                r.read_exact(&mut bytes)?;
                Ok(Self::File(bytes))
            }
            ValueType::Dir => {
                let len = read_len(r)?;
                let mut files = Vec::with_capacity(len);
                for _ in 0..len {
                    files.push(read_str_u16(r)?);
                }
                Ok(Self::Dir(files))
            }
            ValueType::Struct => {
                let mut buf2 = [0u8; 2];
                r.read_exact(&mut buf2)?;
                let struct_id = u16::from_le_bytes(buf2);

                let mut width_buf = [0u8; 1];
                r.read_exact(&mut width_buf)?;
                let index_width = FieldIndexWidth::from_byte(width_buf[0]).ok_or_else(|| {
                    BinForgeError::InvalidData(format!(
                        "Invalid struct field index width: {}",
                        width_buf[0]
                    ))
                })?;

                let count = read_field_index(r, index_width)? as usize;
                let mut fields = Vec::with_capacity(count);
                for _ in 0..count {
                    let field_index = read_field_index(r, index_width)?;
                    let mut buf_type = [0u8; 1];
                    r.read_exact(&mut buf_type)?;
                    let has_mask = (buf_type[0] & 0x80) != 0;
                    let field_type = ValueType::try_from(buf_type[0] & 0x7F)?;

                    if !has_mask {
                        let inline_val = Self::read_from(r, field_type)?;
                        fields.push(PackedField {
                            field_index,
                            val_type: field_type,
                            mask: OptionsMask::default(),
                            data: Vec::new(),
                            inline_value: Some(inline_val),
                        });
                    } else {
                        let mask = OptionsMask::read_from(r)?;
                        let stored_size = mask.stored_size.ok_or_else(|| {
                            BinForgeError::InvalidData("Missing stored_size in struct field".into())
                        })?;
                        let slot = stored_size.max(mask.capacity.unwrap_or(0));

                        let mut data = vec![0u8; stored_size as usize];
                        r.read_exact(&mut data)?;

                        let pad = slot.saturating_sub(stored_size);
                        if pad > 0 {
                            std::io::copy(&mut r.take(pad), &mut std::io::sink())?;
                        }

                        fields.push(PackedField {
                            field_index,
                            val_type: field_type,
                            mask,
                            data,
                            inline_value: None,
                        });
                    }
                }
                Ok(Self::Struct(struct_id, index_width, fields))
            }
        }
    }
}

fn write_field_index<W: Write>(w: &mut W, idx: u64, width: FieldIndexWidth) -> BFResult<()> {
    match width {
        FieldIndexWidth::U8 => {
            let v = u8::try_from(idx)
                .map_err(|_| BinForgeError::InvalidData("Field index exceeds u8".into()))?;
            w.write_all(&[v])?;
        }
        FieldIndexWidth::U16 => {
            let v = u16::try_from(idx)
                .map_err(|_| BinForgeError::InvalidData("Field index exceeds u16".into()))?;
            w.write_all(&v.to_le_bytes())?;
        }
        FieldIndexWidth::U32 => {
            let v = u32::try_from(idx)
                .map_err(|_| BinForgeError::InvalidData("Field index exceeds u32".into()))?;
            w.write_all(&v.to_le_bytes())?;
        }
        FieldIndexWidth::U64 => {
            w.write_all(&idx.to_le_bytes())?;
        }
    }
    Ok(())
}

fn read_field_index<R: Read>(r: &mut R, width: FieldIndexWidth) -> BFResult<u64> {
    match width {
        FieldIndexWidth::U8 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            Ok(b[0] as u64)
        }
        FieldIndexWidth::U16 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b)?;
            Ok(u16::from_le_bytes(b) as u64)
        }
        FieldIndexWidth::U32 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b)?;
            Ok(u32::from_le_bytes(b) as u64)
        }
        FieldIndexWidth::U64 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
    }
}

fn write_str_u16<W: Write>(w: &mut W, s: &str) -> BFResult<()> {
    #[cfg(debug_assertions)]
    debug!("Write String u16 {s}");
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len())
        .map_err(|_| BinForgeError::InvalidData("String too long".to_string()))?;

    w.write_all(&len.to_le_bytes())?;
    w.write_all(bytes)?;

    Ok(())
}

fn read_str_u16<R: Read>(r: &mut R) -> BFResult<String> {
    let mut len_buf = [0u8; 2];
    r.read_exact(&mut len_buf)?;

    let len = u16::from_le_bytes(len_buf) as usize;

    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;

    let res = String::from_utf8(buf).map_err(BinForgeError::Utf8)?;
    #[cfg(debug_assertions)]
    debug!("Read String u16 {res}");
    Ok(res)
}

fn write_len<W: Write>(w: &mut W, len: usize, capacity: Option<u128>) -> BFResult<()> {
    #[cfg(debug_assertions)]
    debug!("Write len {len}");
    let target = (len as u128).max(capacity.unwrap_or(0));

    if target <= u8::MAX as u128 {
        w.write_all(&[8])?;
        w.write_all(&(len as u8).to_le_bytes())?;
    } else if target <= u16::MAX as u128 {
        w.write_all(&[16])?;
        w.write_all(&(len as u16).to_le_bytes())?;
    } else if target <= u32::MAX as u128 {
        w.write_all(&[32])?;
        w.write_all(&(len as u32).to_le_bytes())?;
    } else if target <= u64::MAX as u128 {
        w.write_all(&[64])?;
        w.write_all(&(len as u64).to_le_bytes())?;
    } else {
        w.write_all(&[128])?;
        w.write_all(&(len as u128).to_le_bytes())?;
    }

    Ok(())
}

fn read_len<R: Read>(r: &mut R) -> BFResult<usize> {
    let mut bits_buf = [0u8; 1];
    r.read_exact(&mut bits_buf)?;

    let res = match bits_buf[0] {
        8 => {
            let mut b = [0u8; 1];
            r.read_exact(&mut b)?;
            Ok(b[0] as usize)
        }
        16 => {
            let mut b = [0u8; 2];
            r.read_exact(&mut b)?;
            Ok(u16::from_le_bytes(b) as usize)
        }
        32 => {
            let mut b = [0u8; 4];
            r.read_exact(&mut b)?;
            Ok(u32::from_le_bytes(b) as usize)
        }
        64 => {
            let mut b = [0u8; 8];
            r.read_exact(&mut b)?;
            usize::try_from(u64::from_le_bytes(b))
                .map_err(|_| BinForgeError::InvalidData("Length exceeds usize".to_string()))
        }
        128 => {
            let mut b = [0u8; 16];
            r.read_exact(&mut b)?;
            usize::try_from(u128::from_le_bytes(b))
                .map_err(|_| BinForgeError::InvalidData("Length exceeds usize".to_string()))
        }
        bits => Err(BinForgeError::InvalidData(format!(
            "Invalid length bit-width: {bits}"
        ))),
    }?;
    #[cfg(debug_assertions)]
    debug!("Read len {res}");
    if res > MAX_REASONABLE_LEN {
        return Err(BinForgeError::InvalidData(format!(
            "Requested length {res} exceeds maximum reasonable length {}",
            MAX_REASONABLE_LEN
        )));
    }
    Ok(res)
}

fn write_str<W: Write>(w: &mut W, s: &str, capacity: Option<u128>) -> BFResult<()> {
    #[cfg(debug_assertions)]
    debug!("Write str {s}");
    let bytes = s.as_bytes();
    write_len(w, bytes.len(), capacity)?;
    w.write_all(bytes)?;
    Ok(())
}

fn read_str<R: Read>(r: &mut R) -> BFResult<String> {
    let len = read_len(r)?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    let res = String::from_utf8(buf).map_err(BinForgeError::Utf8)?;
    #[cfg(debug_assertions)]
    debug!("Read str {res}");
    Ok(res)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::Cursor;

    #[test]
    fn test_head_flags_roundtrip() {
        let flags = HeadFlags {
            struct_mode: true,
            global_compress: true,
            global_encrypt: false,
            has_custom_magic: true,
            has_global_hash: true,
        };
        let bytes = flags.get_bytes();
        let decoded = HeadFlags::from_bytes(bytes);
        assert!(decoded.struct_mode);
        assert!(decoded.global_compress);
        assert!(!decoded.global_encrypt);
        assert!(decoded.has_custom_magic);
        assert!(decoded.has_global_hash);
    }

    #[test]
    fn test_head_flags_default() {
        let flags = HeadFlags::default();
        assert!(!flags.struct_mode);
        assert!(!flags.global_compress);
        assert!(!flags.global_encrypt);
        assert!(!flags.has_custom_magic);
        assert!(!flags.has_global_hash);
    }

    #[test]
    fn test_head_write_read_roundtrip() {
        let head = Head {
            flags: HeadFlags::default(),
            table_offset: 100,
            table_size: 200,
            custom_magic: None,
            global_nonce: None,
        };
        let mut buf = Vec::new();
        head.write_to(&mut buf).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Head::read_from(&mut cursor).unwrap();
        assert_eq!(decoded.table_offset, 100);
        assert_eq!(decoded.table_size, 200);
        assert_eq!(decoded.custom_magic, None);
    }

    #[test]
    fn test_head_write_read_with_custom_magic_and_nonce() {
        let head = Head {
            flags: HeadFlags {
                has_custom_magic: true,
                global_encrypt: true,
                ..HeadFlags::default()
            },
            table_offset: 50,
            table_size: 100,
            custom_magic: Some(*b"TEST"),
            global_nonce: Some([1u8; 12]),
        };
        let mut buf = Vec::new();
        head.write_to(&mut buf).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Head::read_from(&mut cursor).unwrap();
        assert_eq!(decoded.custom_magic, Some(*b"TEST"));
        assert_eq!(decoded.global_nonce, Some([1u8; 12]));
    }

    #[test]
    fn test_options_mask_write_read_roundtrip() {
        let mask = OptionsMask {
            raw_size: Some(100),
            stored_size: Some(80),
            capacity: Some(256),
            nonce: Some([1u8; 12]),
            sha256: Some([2u8; 32]),
            parent: Some("parent_key".into()),
        };
        let mut buf = Vec::new();
        mask.write_to(&mut buf).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = OptionsMask::read_from(&mut cursor).unwrap();
        assert_eq!(decoded.raw_size, Some(100));
        assert_eq!(decoded.stored_size, Some(80));
        assert_eq!(decoded.capacity, Some(256));
        assert_eq!(decoded.nonce, Some([1u8; 12]));
        assert_eq!(decoded.sha256, Some([2u8; 32]));
        assert_eq!(decoded.parent, Some("parent_key".into()));
    }

    #[test]
    fn test_options_mask_default() {
        let mask = OptionsMask::default();
        assert!(mask.raw_size.is_none());
        assert!(mask.stored_size.is_none());
        assert!(mask.capacity.is_none());
        assert!(mask.nonce.is_none());
        assert!(mask.sha256.is_none());
        assert!(mask.parent.is_none());
        assert!(mask.is_plain_inline());
    }

    #[test]
    fn test_record_write_read_roundtrip() {
        let mask = OptionsMask {
            raw_size: Some(10),
            stored_size: Some(8),
            ..Default::default()
        };
        let record = Record {
            key: "test_key".into(),
            val_type: ValueType::I32,
            offset: 42,
            mask,
        };
        let mut buf = Vec::new();
        record.write_to(&mut buf).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Record::read_from(&mut cursor).unwrap();
        assert_eq!(decoded.key, "test_key");
        assert_eq!(decoded.val_type, ValueType::I32);
        assert_eq!(decoded.offset, 42);
    }

    #[test]
    fn test_struct_schema_write_read_roundtrip() {
        let schema = StructSchema {
            id: 1,
            name: "TestStruct".into(),
            fields: vec!["field1".into(), "field2".into()],
            field_options: vec![EntryOptions::new().compress(), EntryOptions::default()],
            field_capacity: Some(100),
        };
        let mut buf = Vec::new();
        schema.write_to(&mut buf).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = StructSchema::read_from(&mut cursor).unwrap();
        assert_eq!(decoded.id, 1);
        assert_eq!(decoded.name, "TestStruct");
        assert_eq!(decoded.fields, vec!["field1", "field2"]);
        assert_eq!(decoded.field_capacity, Some(100));
    }

    #[test]
    fn test_table_serialize_deserialize_roundtrip() {
        let mut table = Table::default();
        table.schemas.insert(
            1,
            StructSchema {
                id: 1,
                name: "Test".into(),
                fields: vec!["a".into()],
                field_options: vec![EntryOptions::default()],
                field_capacity: None,
            },
        );
        table.records.insert(
            "key1".into(),
            Record {
                key: "key1".into(),
                val_type: ValueType::I32,
                offset: 0,
                mask: OptionsMask::default(),
            },
        );

        let body = table.serialize_body(true).unwrap();
        let (schemas, records) = Table::deserialize_body(&body, true).unwrap();
        assert_eq!(schemas.len(), 1);
        assert_eq!(records.len(), 1);
        assert!(records.contains_key("key1"));
    }

    #[test]
    fn test_value_type_try_from() {
        assert_eq!(ValueType::try_from(0).unwrap(), ValueType::Null);
        assert_eq!(ValueType::try_from(1).unwrap(), ValueType::Bool);
        assert_eq!(ValueType::try_from(14).unwrap(), ValueType::Str);
        assert_eq!(ValueType::try_from(21).unwrap(), ValueType::Struct);
        assert!(ValueType::try_from(99).is_err());
    }

    #[test]
    fn test_value_roundtrip_i64() {
        let val = Value::I64(42);
        let mut buf = Vec::new();
        val.write_to(&mut buf, None).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Value::read_from(&mut cursor, ValueType::I64).unwrap();
        assert_eq!(decoded, Value::I64(42));
    }

    #[test]
    fn test_value_roundtrip_string() {
        let val = Value::Str("hello world".into());
        let mut buf = Vec::new();
        val.write_to(&mut buf, None).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Value::read_from(&mut cursor, ValueType::Str).unwrap();
        assert_eq!(decoded, Value::Str("hello world".into()));
    }

    #[test]
    fn test_value_roundtrip_bytes() {
        let val = Value::Bytes(vec![1, 2, 3, 4, 5]);
        let mut buf = Vec::new();
        val.write_to(&mut buf, None).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Value::read_from(&mut cursor, ValueType::Bytes).unwrap();
        assert_eq!(decoded, Value::Bytes(vec![1, 2, 3, 4, 5]));
    }

    #[test]
    fn test_value_roundtrip_bool() {
        let val = Value::Bool(true);
        let mut buf = Vec::new();
        val.write_to(&mut buf, None).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Value::read_from(&mut cursor, ValueType::Bool).unwrap();
        assert_eq!(decoded, Value::Bool(true));
    }

    #[test]
    fn test_value_roundtrip_map() {
        let mut map = HashMap::new();
        map.insert("a".into(), Value::I32(1));
        map.insert("b".into(), Value::Str("hello".into()));
        let val = Value::Map(map);
        let mut buf = Vec::new();
        val.write_to(&mut buf, None).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Value::read_from(&mut cursor, ValueType::Map).unwrap();
        assert_eq!(decoded, val);
    }

    #[test]
    fn test_value_roundtrip_array() {
        let val = Value::Array(
            ValueType::I32,
            vec![Value::I32(1), Value::I32(2), Value::I32(3)],
        );
        let mut buf = Vec::new();
        val.write_to(&mut buf, None).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Value::read_from(&mut cursor, ValueType::Array).unwrap();
        assert_eq!(decoded, val);
    }

    #[test]
    fn test_value_roundtrip_struct() {
        let val = Value::Struct(
            1,
            FieldIndexWidth::U8,
            vec![PackedField {
                field_index: 0,
                val_type: ValueType::I32,
                mask: OptionsMask::default(),
                data: Vec::new(),
                inline_value: Some(Value::I32(42)),
            }],
        );
        let mut buf = Vec::new();
        val.write_to(&mut buf, None).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = Value::read_from(&mut cursor, ValueType::Struct).unwrap();
        assert_eq!(decoded, val);
    }

    #[test]
    fn test_write_read_len_various_sizes() {
        let sizes = [0usize, 1, 10, 100, 255, 256, 1000, 65535, 65536, 1000000];
        for size in sizes {
            let mut buf = Vec::new();
            write_len(&mut buf, size, None).unwrap();
            let mut cursor = Cursor::new(&buf);
            let decoded = read_len(&mut cursor).unwrap();
            assert_eq!(decoded, size);
        }
    }

    #[test]
    fn test_write_str_u16_roundtrip() {
        let s = "hello world";
        let mut buf = Vec::new();
        write_str_u16(&mut buf, s).unwrap();
        let mut cursor = Cursor::new(&buf);
        let decoded = read_str_u16(&mut cursor).unwrap();
        assert_eq!(decoded, s);
    }

    #[test]
    fn test_value_val_type() {
        assert_eq!(Value::Null.val_type(), ValueType::Null);
        assert_eq!(Value::Bool(true).val_type(), ValueType::Bool);
        assert_eq!(Value::I32(1).val_type(), ValueType::I32);
        assert_eq!(Value::Str("a".into()).val_type(), ValueType::Str);
        assert_eq!(Value::Bytes(vec![]).val_type(), ValueType::Bytes);
        assert_eq!(
            Value::Array(ValueType::I32, vec![]).val_type(),
            ValueType::Array
        );
        assert_eq!(Value::Map(HashMap::new()).val_type(), ValueType::Map);
        assert_eq!(
            Value::Struct(1, FieldIndexWidth::U8, vec![]).val_type(),
            ValueType::Struct
        );
    }
}
