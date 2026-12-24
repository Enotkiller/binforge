use crate::{BFResult, FormatError, Widths, read_uint_w, take, write_uint_w};
use std::cmp::Ordering;

pub mod rec_flags {
    pub const COMPRESSED: u8 = 1 << 0;
    pub const ENCRYPTED: u8 = 1 << 1;
    pub const HASHED: u8 = 1 << 2;
    pub const HAS_EXTRA: u8 = 1 << 3;
    pub const APPEND_ONLY: u8 = 1 << 4;
    pub const STREAM: u8 = 1 << 5;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordEntry {
    pub key_off: u64,
    pub key_len: u64,
    pub val_type: u8,
    pub flags: u8,
    pub offset: u64,
    pub stored_size: u64,
    pub extra_off: u64,
}

impl RecordEntry {
    pub fn encode(&self, out: &mut Vec<u8>, w: Widths) {
        write_uint_w(out, self.key_off, w.key_off_w);
        write_uint_w(out, self.key_len, w.key_len_w);
        out.push(self.val_type);
        out.push(self.flags);
        write_uint_w(out, self.offset, w.offset_w);
        write_uint_w(out, self.stored_size, w.size_w);
        write_uint_w(out, self.extra_off, w.extra_off_w);
    }

    pub fn decode(input: &mut &[u8], w: Widths) -> BFResult<Self> {
        Ok(Self {
            key_off: read_uint_w(input, w.key_off_w)?,
            key_len: read_uint_w(input, w.key_len_w)?,
            val_type: take(input, 1)?[0],
            flags: take(input, 1)?[0],
            offset: read_uint_w(input, w.offset_w)?,
            stored_size: read_uint_w(input, w.size_w)?,
            extra_off: read_uint_w(input, w.extra_off_w)?,
        })
    }
}

pub struct TableView<'a> {
    pub count: usize,
    pub widths: Widths,
    pub stride: usize,
    pub records: &'a [u8],
    pub keys: &'a [u8],
    pub extras: &'a [u8],
}

impl<'a> TableView<'a> {
    pub fn parse(mut bytes: &'a [u8], w: Widths) -> BFResult<Self> {
        let count = u64::from_le_bytes(take(&mut bytes, 8)?.try_into().unwrap()) as usize;
        let key_block_size = u64::from_le_bytes(take(&mut bytes, 8)?.try_into().unwrap()) as usize;
        let extra_block_size =
            u64::from_le_bytes(take(&mut bytes, 8)?.try_into().unwrap()) as usize;

        let stride = w.record_stride();
        let rec_bytes = count.checked_mul(stride).ok_or(FormatError::Eof {
            need: usize::MAX,
            have: bytes.len(),
        })?;

        let records = take(&mut bytes, rec_bytes)?;
        let keys = take(&mut bytes, key_block_size)?;
        let extras = take(&mut bytes, extra_block_size)?;

        Ok(Self {
            count,
            widths: w,
            stride,
            records,
            keys,
            extras,
        })
    }

    pub fn entry(&self, idx: usize) -> BFResult<RecordEntry> {
        let mut slice = &self.records[idx * self.stride..][..self.stride];
        RecordEntry::decode(&mut slice, self.widths)
    }

    pub fn key_of(&self, e: &RecordEntry) -> BFResult<&'a [u8]> {
        let start = e.key_off as usize;
        let end = start + e.key_len as usize;

        self.keys.get(start..end).ok_or(FormatError::Eof {
            need: end,
            have: self.keys.len(),
        })
    }

    pub fn find(&self, key: &[u8]) -> BFResult<Option<RecordEntry>> {
        let (mut lo, mut hi) = (0usize, self.count);

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let e = self.entry(mid)?;
            let k = self.key_of(&e)?;
            match k.cmp(key) {
                Ordering::Equal => return Ok(Some(e)),
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
            }
        }

        Ok(None)
    }
}
