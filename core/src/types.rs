use crate::value::{Value, ValueType};
use std::collections::HashMap;
use std::fmt;

pub const MAGIC: &[u8; 4] = b"BFRG";
pub const VERSION: u16 = 1;
pub const BASE_HEADER_SIZE: u64 = 24;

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
    pub const PARENT: u8 = 1 << 5;
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadFlags {
    pub struct_mode: bool,
    pub global_compress: bool,
    pub global_encrypt: bool,
    pub has_custom_magic: bool,
    pub has_global_hash: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    pub flags: HeadFlags,
    pub table_offset: u64,
    pub table_size: u64,
    pub custom_magic: Option<[u8; 4]>,
    pub global_nonce: Option<[u8; 12]>,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct OptionsMask {
    pub raw_size: Option<u64>,
    pub stored_size: Option<u64>,
    pub capacity: Option<u64>,
    pub nonce: Option<[u8; 12]>,
    pub sha256: Option<[u8; 32]>,
    pub parent: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Record {
    pub key: String,
    pub val_type: ValueType,
    pub offset: u64,
    pub mask: OptionsMask,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructSchema {
    pub id: u16,
    pub name: String,
    pub fields: Vec<String>,
    pub field_options: Vec<EntryOptions>,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct Table {
    pub global_hash: Option<[u8; 32]>,
    pub schemas: HashMap<u16, StructSchema>,
    pub records: HashMap<String, Record>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryOptions {
    pub compress: bool,
    pub encrypt: bool,
    pub hash: bool,
    pub capacity: Option<u64>,
    pub append_only: bool,
    pub parent: Option<String>,
    pub inherit: bool,
}

impl Default for EntryOptions {
    fn default() -> Self {
        Self {
            compress: false,
            encrypt: false,
            hash: false,
            capacity: None,
            append_only: false,
            parent: None,
            inherit: true,
        }
    }
}

impl EntryOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn compress(mut self) -> Self {
        self.compress = true;
        self
    }

    pub fn encrypt(mut self) -> Self {
        self.encrypt = true;
        self
    }

    pub fn hash(mut self) -> Self {
        self.hash = true;
        self
    }

    pub fn with_capacity(mut self, cap: u64) -> Self {
        self.capacity = Some(cap);
        self
    }

    pub fn append_only(mut self) -> Self {
        self.append_only = true;
        self
    }

    pub fn with_parent(mut self, parent: impl Into<String>) -> Self {
        self.parent = Some(parent.into());
        self
    }

    pub fn no_inherit(mut self) -> Self {
        self.inherit = false;
        self
    }

    pub fn to_flags_byte(&self) -> u8 {
        let mut b = 0u8;
        if self.compress {
            b |= 1 << 0;
        }
        if self.encrypt {
            b |= 1 << 1;
        }
        if self.hash {
            b |= 1 << 2;
        }
        if self.capacity.is_some() {
            b |= 1 << 3;
        }
        if self.append_only {
            b |= 1 << 4;
        }
        b
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub value: Value,
    pub options: Option<EntryOptions>,
}

impl Entry {
    pub fn new<V: Into<Value>>(val: V) -> Self {
        Self {
            value: val.into(),
            options: Some(EntryOptions::default()),
        }
    }

    pub fn compress(mut self) -> Self {
        self.options
            .get_or_insert_with(EntryOptions::default)
            .compress = true;
        self
    }

    pub fn encrypt(mut self) -> Self {
        self.options
            .get_or_insert_with(EntryOptions::default)
            .encrypt = true;
        self
    }

    pub fn hash(mut self) -> Self {
        self.options.get_or_insert_with(EntryOptions::default).hash = true;
        self
    }

    pub fn capacity(mut self, cap: u64) -> Self {
        self.options
            .get_or_insert_with(EntryOptions::default)
            .capacity = Some(cap);
        self
    }

    pub fn append_only(mut self) -> Self {
        self.options
            .get_or_insert_with(EntryOptions::default)
            .append_only = true;
        self
    }

    pub fn no_inherit(mut self) -> Self {
        self.options
            .get_or_insert_with(EntryOptions::default)
            .inherit = false;
        self
    }
}

impl<V: Into<Value>> From<V> for Entry {
    fn from(val: V) -> Self {
        Self {
            value: val.into(),
            options: None,
        }
    }
}

struct Hex<'a>(&'a [u8]);

impl fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{:02x}", byte)?;
        }
        Ok(())
    }
}

impl fmt::Display for OptionsMask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "<OptionsMask: raw_size {}, stored_size {}, capacity {}, nonce {}, sha256 {}, parent {:?}>",
            self.raw_size.unwrap_or(0),
            self.stored_size.unwrap_or(0),
            self.capacity.unwrap_or(0),
            Hex(&self.nonce.unwrap_or([0u8; 12])),
            Hex(&self.sha256.unwrap_or([0u8; 32])),
            self.parent,
        )
    }
}

impl fmt::Display for EntryOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "<EntryOptions: compress {}, encrypt {}, hash {}, capacity {}, append_only {}, parent {:?}, inherit {}>",
            self.compress,
            self.encrypt,
            self.hash,
            self.capacity.unwrap_or(0),
            self.append_only,
            self.parent,
            self.inherit,
        )
    }
}
