use crate::value::ValueType;
use std::collections::HashMap;
use std::io::{self, Read, Write};

pub const MAGIC: &[u8; 4] = b"BFRG";
pub const VERSION: u16 = 1;
pub const BASE_HEADER_SIZE: u64 = 24; // magic(4) + version(2) + flags(2) + table_offset(8) + table_size(8)

pub mod head_flags {
    pub const STRUCT_MODE: u16 = 1 << 0;
    pub const GLOBAL_COMPRESS: u16 = 1 << 1;
    pub const GLOBAL_ENCRYPT: u16 = 1 << 2;
    pub const HAS_CUSTOM_MAGIC: u16 = 1 << 3;
    pub const HAS_GLOBAL_HASH: u16 = 1 << 4;
}

pub mod options_mask {
    pub const RAW_SIZE: u8 = 1 << 0;
    pub const STORED_SIZE: u8 = 1 << 1;
    pub const CAPACITY: u8 = 1 << 2;
    pub const NONCE: u8 = 1 << 3;
    pub const SHA256: u8 = 1 << 4;
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadFlags {
    pub struct_mode: bool,
    pub global_compress: bool,
    pub global_encrypt: bool,
    pub has_custom_magic: bool,
    pub has_global_hash: bool,
}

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

#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    pub flags: HeadFlags,
    pub table_offset: u64,
    pub table_size: u64,
    pub custom_magic: Option<[u8; 4]>,
    pub toc_nonce: Option<[u8; 12]>,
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
        if let Some(nonce) = &self.toc_nonce {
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
            toc_nonce,
        })
    }
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct OptionsMask {
    pub raw_size: Option<u64>,    // Размер до сжатия
    pub stored_size: Option<u64>, // Текущий занятый размер на диске
    pub capacity: Option<u64>,    // Полный зарезервированный слот в куче (для in-place апдейтов)
    pub nonce: Option<[u8; 12]>,  // Точечное шифрование
    pub sha256: Option<[u8; 32]>, // Точечный хеш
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

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub key: String,
    pub val_type: ValueType,
    pub offset: u64,
    pub mask: OptionsMask,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Table {
    pub global_hash: Option<[u8; 32]>,
    pub records: HashMap<String, Record>,
}
