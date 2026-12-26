pub mod codec;
pub mod head;
pub mod table;

pub use codec::{Bytes, Decode, Encode};
pub use head::{Head, MAGIC, VERSION, Widths, head_flags};
pub use table::{RecordEntry, TableView, rec_flags};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum FormatError {
    #[error("unexpected end of input (needed {need} bytes, got {have})")]
    Eof { need: usize, have: usize },

    #[error("invalid magic: expected BFRG")]
    BadMagic,

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u16),

    #[error("invalid utf-8: {0}")]
    Utf8(#[from] std::str::Utf8Error),

    #[error("unknown value type: {0}")]
    UnknownType(u8),

    #[error("invalid field width: {0}")]
    InvalidWidth(u8),

    #[error("invalid data: {0}")]
    InvalidData(String),
}

pub type BFResult<T> = std::result::Result<T, FormatError>;

pub fn take<'a>(input: &mut &'a [u8], len: usize) -> BFResult<&'a [u8]> {
    if input.len() < len {
        return Err(FormatError::Eof {
            need: len,
            have: input.len(),
        });
    }

    let (head, tail) = input.split_at(len);

    *input = tail;

    Ok(head)
}

pub fn min_width(v: u64) -> u8 {
    match v {
        0..=0xFF => 1,                 // (0; 255]
        0x100..=0xFFFF => 2,           // [256; 65_535]
        0x1_0000..=0xFF_FFFF => 3,     // [65_536; 16_777_215]
        0x100_0000..=0xFFFF_FFFF => 4, // [16_777_216; 4_294_967_295]
        _ => 8,                        // [4_294_967_295; 1,844674407370955e19)
    }
}

pub fn write_uint_w(out: &mut Vec<u8>, v: u64, width: u8) {
    let bytes = v.to_le_bytes();
    out.extend_from_slice(&bytes[..width as usize]);
}

pub fn read_uint_w(input: &mut &[u8], width: u8) -> BFResult<u64> {
    let w = width as usize;
    if !(1..=8).contains(&w) {
        return Err(FormatError::InvalidWidth(width));
    }
    let slice = take(input, w)?;
    let mut buf = [0u8; 8];
    buf[..w].copy_from_slice(slice);
    Ok(u64::from_le_bytes(buf))
}
