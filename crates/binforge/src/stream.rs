use std::borrow::Cow;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, consts::U12},
};
use binforge_format::{rec_flags, take};

use crate::{BResult, Error};

// 64 Kb default
pub const DEFAULT_CHUNK_SIZE: u32 = 64 * 1024;

fn chunk_nonce(base: [u8; 12], index: u64) -> Nonce<U12> {
    let mut n = base;
    let idx_bytes = index.to_le_bytes();
    for i in 0..8 {
        n[i] ^= idx_bytes[i];
    }
    Nonce::from(n)
}

pub fn seal_stream(
    raw: &[u8],
    chunk_size: u32,
    compress_level: Option<i32>,
    cipher_key: Option<&[u8; 32]>,
) -> BResult<(Vec<u8>, Vec<u8>, u8)> {
    let mut flags = rec_flags::STREAM;
    let mut extra = Vec::new();

    let cs = chunk_size.max(1) as usize;
    let chunks: Vec<&[u8]> = if raw.is_empty() {
        Vec::new()
    } else {
        raw.chunks(cs).collect()
    };
    let count = chunks.len() as u64;

    let base_nonce = if cipher_key.is_some() {
        let b: [u8; 12] = rand::random();
        extra.extend_from_slice(&b);
        flags |= rec_flags::ENCRYPTED | rec_flags::HAS_EXTRA;
        Some(b)
    } else {
        None
    };

    if compress_level.is_some() {
        flags |= rec_flags::COMPRESSED;
    }

    let mut payload = Vec::new();
    let mut offsets = Vec::with_capacity(chunks.len());
    let mut sizes = Vec::with_capacity(chunks.len());

    // head STREAM: chunk_size(4) + count(8) + total_raw_len(8) + offsets(8*N) + sizes(8*N)
    let header_len = 4 + 8 + 8 + (chunks.len() * 16);

    for (i, chunk) in chunks.iter().enumerate() {
        let mut data = Cow::Borrowed(*chunk);

        if let Some(level) = compress_level {
            let comp = zstd::encode_all(data.as_ref(), level)
                .map_err(|e| Error::Compression(e.to_string()))?;
            data = Cow::Owned(comp);
        }

        if let (Some(key), Some(base)) = (cipher_key, base_nonce) {
            let cipher = Aes256Gcm::new(key.into());
            let nonce = chunk_nonce(base, i as u64);
            let enc = cipher
                .encrypt(&nonce, data.as_ref())
                .map_err(|_| Error::Crypto)?;
            data = Cow::Owned(enc);
        }

        offsets.push((header_len + payload.len()) as u64);
        sizes.push(data.len() as u64);
        payload.extend_from_slice(&data);
    }

    let mut out = Vec::with_capacity(header_len + payload.len());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&(raw.len() as u64).to_le_bytes());
    for off in offsets {
        out.extend_from_slice(&off.to_le_bytes());
    }
    for sz in sizes {
        out.extend_from_slice(&sz.to_le_bytes());
    }
    out.extend_from_slice(&payload);

    Ok((out, extra, flags))
}

pub fn open_chunk(
    stored: &[u8],
    flags: u8,
    mut extra: &[u8],
    chunk_idx: usize,
    cipher_key: Option<&[u8; 32]>,
) -> BResult<Vec<u8>> {
    if flags & rec_flags::HASHED != 0 {
        let _ = take(&mut extra, 32)?;
    }

    let base_nonce = if flags & rec_flags::ENCRYPTED != 0 {
        let n: [u8; 12] = take(&mut extra, 12)?.try_into().unwrap();
        Some(n)
    } else {
        None
    };

    let mut cur = stored;
    let _chunk_size = u32::from_le_bytes(take(&mut cur, 4)?.try_into().unwrap());
    let count = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap()) as usize;
    let _total_len = u64::from_le_bytes(take(&mut cur, 8)?.try_into().unwrap());

    if chunk_idx >= count {
        return Err(binforge_format::FormatError::Eof {
            need: chunk_idx + 1,
            have: count,
        }
        .into());
    }

    let offsets_slice = take(&mut cur, count * 8)?;
    let sizes_slice = take(&mut cur, count * 8)?;

    let off = u64::from_le_bytes(offsets_slice[chunk_idx * 8..][..8].try_into().unwrap()) as usize;
    let sz = u64::from_le_bytes(sizes_slice[chunk_idx * 8..][..8].try_into().unwrap()) as usize;

    let mut data = Cow::Borrowed(&stored[off..off + sz]);

    if let Some(base) = base_nonce {
        let key = cipher_key.ok_or_else(|| Error::MissingKey(String::new()))?;
        let cipher = Aes256Gcm::new(key.into());
        let nonce = chunk_nonce(base, chunk_idx as u64);
        let dec = cipher
            .decrypt(&nonce, data.as_ref())
            .map_err(|_| Error::Crypto)?;
        data = Cow::Owned(dec);
    }

    if flags & rec_flags::COMPRESSED != 0 {
        let decomp =
            zstd::decode_all(data.as_ref()).map_err(|e| Error::Compression(e.to_string()))?;
        data = Cow::Owned(decomp);
    }

    Ok(data.into_owned())
}
