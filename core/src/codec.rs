// #![allow(unused)]
use std::collections::HashMap;
use std::io::{self, Read, Write};

use crate::error::{BinForgeError, Result as BFResult};
use crate::types::*;
use crate::value::*;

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
        mask
    }
}

impl TryFrom<u8> for ValueType {
    type Error = BinForgeError;

    fn try_from(v: u8) -> BFResult<Self> {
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
        }
    }

    pub fn write_to<W: Write>(&self, w: &mut W, capacity: Option<u128>) -> BFResult<()> {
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
            Value::Bytes(bytes) => {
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
        }

        Ok(())
    }
    pub fn read_from<R: Read>(r: &mut R, val_type: ValueType) -> BFResult<Self> {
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
        }
    }
}

fn write_str_u16<W: Write>(w: &mut W, s: &str) -> BFResult<()> {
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

    String::from_utf8(buf).map_err(BinForgeError::Utf8)
}

// fn write_str_u32<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
//     let bytes = s.as_bytes();
//     let len = u32::try_from(bytes.len())
//         .map_err(|_| Error::new(ErrorKind::InvalidData, "String too long"))?;

//     w.write_all(&len.to_le_bytes())?;
//     w.write_all(bytes)?;

//     Ok(())
// }

// fn read_str_u32<R: Read>(r: &mut R) -> io::Result<String> {
//     let mut len_buf = [0u8; 4];
//     r.read_exact(&mut len_buf)?;

//     let len = u32::from_le_bytes(len_buf) as usize;

//     let mut buf = vec![0u8; len];
//     r.read_exact(&mut buf)?;

//     String::from_utf8(buf).map_err(|e| Error::new(ErrorKind::InvalidData, e))
// }

fn write_len<W: Write>(w: &mut W, len: usize, capacity: Option<u128>) -> BFResult<()> {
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

    match bits_buf[0] {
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
    }
}

fn write_str<W: Write>(w: &mut W, s: &str, capacity: Option<u128>) -> BFResult<()> {
    let bytes = s.as_bytes();
    write_len(w, bytes.len(), capacity)?;
    w.write_all(bytes)?;
    Ok(())
}

fn read_str<R: Read>(r: &mut R) -> BFResult<String> {
    let len = read_len(r)?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    String::from_utf8(buf).map_err(BinForgeError::Utf8)
}
