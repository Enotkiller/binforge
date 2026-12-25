use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

use binforge_format::rec_flags;

use crate::errors::{BResult, Error};

fn derive_nonce(base: &[u8; 12], chunk_index: usize) -> [u8; 12] {
    let mut nonce = *base;
    let idx_bytes = (chunk_index as u64).to_le_bytes();
    for i in 0..8 {
        nonce[i] ^= idx_bytes[i];
    }
    nonce
}

pub fn seal_stream(
    raw: &[u8],
    chunk_size: u32,
    zstd_level: Option<i32>,
    cipher_key: Option<&[u8; 32]>,
) -> BResult<(Vec<u8>, Vec<u8>, u8)> {
    let cs = chunk_size.max(1) as usize;
    let chunks: Vec<&[u8]> = if raw.is_empty() {
        vec![]
    } else {
        raw.chunks(cs).collect()
    };

    let mut flags = rec_flags::STREAM;
    if zstd_level.is_some() {
        flags |= rec_flags::COMPRESSED;
    }

    let base_nonce = if cipher_key.is_some() {
        flags |= rec_flags::ENCRYPTED;
        Some(rand::random::<[u8; 12]>())
    } else {
        None
    };

    let cipher = cipher_key.map(|k| Aes256Gcm::new(k.into()));

    let mut stored = Vec::new();
    let mut offsets: Vec<u64> = Vec::with_capacity(chunks.len() + 1);
    offsets.push(0);

    for (idx, chunk) in chunks.iter().enumerate() {
        let mut buf = if let Some(level) = zstd_level {
            zstd::encode_all(*chunk, level).map_err(|e| Error::Compression(e.to_string()))?
        } else {
            chunk.to_vec()
        };

        if let (Some(c), Some(base)) = (&cipher, &base_nonce) {
            let n = derive_nonce(base, idx);
            let nonce = Nonce::from(n);
            buf = c
                .encrypt(&nonce, buf.as_ref())
                .map_err(|_| Error::Crypto("chunk encryption failed".to_string()))?;
        }

        stored.extend_from_slice(&buf);
        offsets.push(stored.len() as u64);
    }

    let mut extra = Vec::with_capacity(8 + base_nonce.map_or(0, |_| 12) + offsets.len() * 8);
    extra.extend_from_slice(&chunk_size.to_le_bytes());
    extra.extend_from_slice(&(chunks.len() as u32).to_le_bytes());
    if let Some(base) = base_nonce {
        extra.extend_from_slice(&base);
    }
    for off in offsets {
        extra.extend_from_slice(&off.to_le_bytes());
    }

    Ok((stored, extra, flags))
}

pub fn open_chunk(
    stored: &[u8],
    flags: u8,
    extra: &[u8],
    chunk_index: usize,
    cipher_key: Option<&[u8; 32]>,
) -> BResult<Vec<u8>> {
    if extra.len() < 8 {
        return Err(Error::Crypto("invalid stream metadata".to_string()));
    }

    let total_chunks = u32::from_le_bytes(extra[4..8].try_into().unwrap()) as usize;
    if chunk_index >= total_chunks {
        return Err(Error::NotFound(format!("chunk {chunk_index}")));
    }

    let is_encrypted = (flags & rec_flags::ENCRYPTED) != 0;
    let is_compressed = (flags & rec_flags::COMPRESSED) != 0;

    let mut cursor = 8usize;
    let base_nonce = if is_encrypted {
        if extra.len() < cursor + 12 {
            return Err(Error::Crypto("missing stream nonce".to_string()));
        }
        let n: [u8; 12] = extra[cursor..cursor + 12].try_into().unwrap();
        cursor += 12;
        Some(n)
    } else {
        None
    };

    let off_start = cursor + chunk_index * 8;
    let off_end = off_start + 16;
    if extra.len() < off_end {
        return Err(Error::Crypto("truncated stream offsets".to_string()));
    }

    let start = u64::from_le_bytes(extra[off_start..off_start + 8].try_into().unwrap()) as usize;
    let end = u64::from_le_bytes(extra[off_start + 8..off_end].try_into().unwrap()) as usize;
    let chunk_bytes = &stored[start..end];

    let decrypted = if let Some(base) = base_nonce {
        let key = cipher_key.ok_or_else(|| Error::MissingKey(format!("chunk {chunk_index}")))?;
        let cipher = Aes256Gcm::new(key.into());
        let n = derive_nonce(&base, chunk_index);
        let nonce = Nonce::from(n);
        cipher
            .decrypt(&nonce, chunk_bytes)
            .map_err(|_| Error::Crypto("chunk decryption failed".to_string()))?
    } else {
        chunk_bytes.to_vec()
    };

    if is_compressed {
        zstd::decode_all(decrypted.as_slice()).map_err(|e| Error::Compression(e.to_string()))
    } else {
        Ok(decrypted)
    }
}
