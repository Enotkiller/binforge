use std::collections::HashMap;

pub const MAGIC: &[u8; 4] = b"BFRG";
pub const VERSION: u16 = 1;
pub const BASE_HEADER_SIZE: u64 = 24;

pub mod head_flags {
    pub const STRUCT_MODE: u16 = 1 << 0;
    pub const ENCRYPTED_TOC: u16 = 1 << 1;
    pub const HAS_GLOBAL_HASH: u16 = 1 << 2;
}

pub mod options_mask {
    pub const RAW_SIZE: u8 = 1 << 0;
    pub const STORED_SIZE: u8 = 1 << 1;
    pub const NONCE: u8 = 1 << 2;
    pub const SHA256: u8 = 1 << 3;
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    Null = 0,
    Bool = 1,
    I8 = 2,
    I16 = 3,
    I32 = 4,
    I64 = 5,
    I128 = 6,
    U8 = 7,
    U16 = 8,
    U32 = 9,
    U64 = 10,
    U128 = 11,
    F32 = 12,
    F64 = 13,
    Str = 14,
    Bytes = 15,
    Array = 16,
    Map = 17,
}

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadFlags {
    pub has_global_hash: bool,
    pub struct_mode: bool,
    pub encrypted_toc: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Head {
    pub flags: HeadFlags,
    pub table_offset: u64,
    pub table_size: u64,
    pub global_hash: Option<[u8; 8]>,
}

#[derive(Default, Debug, Clone, PartialEq)]
pub struct OptionsMask {
    pub raw_size: Option<u64>,
    pub stored_size: Option<u64>,
    pub nonce: Option<[u8; 12]>,
    pub sha256: Option<[u8; 32]>,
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
    pub records: HashMap<String, Record>,
}
