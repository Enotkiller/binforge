use crate::{BFResult, FormatError, take};

pub const MAGIC: &[u8; 4] = b"BFRG";

pub const VERSION: u16 = 2;

pub mod head_flags {
    pub const STRUCT_MODE: u16 = 1 << 0;
    pub const GLOBAL_COMPRESS: u16 = 1 << 1;
    pub const GLOBAL_ENCRYPT: u16 = 1 << 2;
    pub const HAS_CUSTOM_MAGIC: u16 = 1 << 3;
    pub const HAS_GLOBAL_HASH: u16 = 1 << 4;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Widths {
    pub key_off_w: u8,
    pub key_len_w: u8,
    pub offset_w: u8,
    pub size_w: u8,
    pub extra_off_w: u8,
}

impl Widths {
    pub fn record_stride(&self) -> usize {
        self.key_off_w as usize
        + self.key_len_w as usize
        + 1 // val_type
        + 1 // flags
        + self.offset_w as usize
        + self.size_w as usize
        + self.extra_off_w as usize
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub flags: u16,
    pub table_offset: u64,
    pub table_size: u64,
    pub widths: Widths,
    pub custom_magic: Option<[u8; 4]>,
    pub global_nonce: Option<[u8; 12]>,
}

impl Head {
    // Magic(4) + Version(2) + flags(2) + table_offset(8) + table_size(8) + widths(5) = 29 bytes;
    pub const BASE_SIZE: usize = 29;

    pub fn disk_size(&self) -> usize {
        Self::BASE_SIZE
            + usize::from(self.custom_magic.is_some()) * 4
            + usize::from(self.global_nonce.is_some()) * 12
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out.extend_from_slice(&self.table_offset.to_le_bytes());
        out.extend_from_slice(&self.table_size.to_le_bytes());
        out.extend_from_slice(&[
            self.widths.key_off_w,
            self.widths.key_len_w,
            self.widths.offset_w,
            self.widths.size_w,
            self.widths.extra_off_w,
        ]);

        if let Some(tag) = &self.custom_magic {
            out.extend_from_slice(tag);
        }

        if let Some(nonce) = &self.global_nonce {
            out.extend_from_slice(nonce);
        }
    }

    pub fn decode(input: &mut &[u8]) -> BFResult<Self> {
        if take(input, 4)? != MAGIC {
            return Err(FormatError::BadMagic);
        }

        let ver = u16::from_le_bytes(take(input, 2)?.try_into().unwrap());
        if ver != VERSION {
            return Err(FormatError::UnsupportedVersion(ver));
        }

        let flags = u16::from_le_bytes(take(input, 2)?.try_into().unwrap());
        let table_offset = u64::from_le_bytes(take(input, 8)?.try_into().unwrap());
        let table_size = u64::from_le_bytes(take(input, 8)?.try_into().unwrap());

        let w = take(input, 5)?;
        let widths = Widths {
            key_off_w: w[0],
            key_len_w: w[1],
            offset_w: w[2],
            size_w: w[3],
            extra_off_w: w[4],
        };

        let custom_magic: Option<[u8; 4]> = if flags & head_flags::HAS_CUSTOM_MAGIC != 0 {
            Some(take(input, 4)?.try_into().unwrap())
        } else {
            None
        };

        let global_nonce: Option<[u8; 12]> = if flags & head_flags::GLOBAL_ENCRYPT != 0 {
            Some(take(input, 12)?.try_into().unwrap())
        } else {
            None
        };

        Ok(Self {
            flags,
            table_offset,
            table_size,
            widths,
            custom_magic,
            global_nonce,
        })
    }
}
