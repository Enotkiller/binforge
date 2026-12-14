use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Generate, KeyInit, Nonce},
};
use log::debug;
use sha2::{Digest, Sha256};

use crate::error::{BFResult, BinForgeError};
use crate::types::{EntryOptions, OptionsMask};

/// Generates a fresh cryptographically secure 96-bit nonce for AES-256-GCM.
pub fn generate_global_nonce() -> [u8; 12] {
    Nonce::<Aes256Gcm>::generate().into()
}

pub fn pack_entry(
    raw: &[u8],
    opts: &EntryOptions,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<(Vec<u8>, OptionsMask)> {
    let mut mask = OptionsMask::default();
    let mut data = raw.to_vec();

    if opts.hash {
        mask.sha256 = Some(Sha256::digest(&data).into());
    }

    if opts.compress {
        let compressed = zstd::encode_all(data.as_slice(), 3)
            .map_err(|e| BinForgeError::Compression(e.to_string()))?;

        if compressed.len() < data.len() {
            mask.raw_size = Some(data.len() as u64);
            data = compressed;
        }
    }

    if opts.encrypt {
        let key = cipher_key.ok_or(BinForgeError::MissingKey)?;
        let cipher = Aes256Gcm::new(key.into());

        let nonce = Nonce::<Aes256Gcm>::generate();
        data = cipher
            .encrypt(&nonce, data.as_ref())
            .map_err(|_| BinForgeError::Crypto)?;

        mask.nonce = Some(nonce.into());
    }

    let stored_len = data.len() as u64;
    mask.stored_size = Some(stored_len);

    mask.capacity = opts.capacity;
    mask.parent = opts.parent.clone();

    debug!("Pack Entry: in {opts}, out {mask}");

    Ok((data, mask))
}

pub fn unpack_entry(
    stored: &[u8],
    mask: OptionsMask,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<Vec<u8>> {
    let mut data = stored.to_vec();

    if let Some(nonce_bytes) = &mask.nonce {
        let key = cipher_key.ok_or(BinForgeError::MissingKey)?;
        let cipher = Aes256Gcm::new(key.into());
        let nonce = Nonce::<Aes256Gcm>::from(*nonce_bytes);
        data = cipher
            .decrypt(&nonce, data.as_ref())
            .map_err(|_| BinForgeError::Crypto)?;
    }

    if let Some(raw_size) = mask.raw_size {
        data = zstd::bulk::decompress(&data, raw_size as usize)
            .map_err(|e| BinForgeError::Compression(e.to_string()))?;
    }

    Ok(data)
}

/// Compresses and/or encrypts a full section/table payload globally using `global_nonce`.
pub fn pack_global_payload(
    raw: &[u8],
    compress: bool,
    encrypt: bool,
    nonce_bytes: Option<&[u8; 12]>,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<Vec<u8>> {
    let mut data = raw.to_vec();

    if compress {
        let compressed = zstd::encode_all(data.as_slice(), 3)
            .map_err(|e| BinForgeError::Compression(e.to_string()))?;
        if compressed.len() < data.len() {
            data = compressed;
        }
    }

    if encrypt {
        let key = cipher_key.ok_or(BinForgeError::MissingKey)?;
        let n_bytes = nonce_bytes.ok_or(BinForgeError::Crypto)?;
        let cipher = Aes256Gcm::new(key.into());
        let nonce = Nonce::<Aes256Gcm>::from(*n_bytes);
        data = cipher
            .encrypt(&nonce, data.as_ref())
            .map_err(|_| BinForgeError::Crypto)?;
    }

    Ok(data)
}

/// Decrypts and/or decompresses a full section/table payload globally using `global_nonce`.
pub fn unpack_global_payload(
    stored: &[u8],
    compress: bool,
    encrypt: bool,
    nonce_bytes: Option<&[u8; 12]>,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<Vec<u8>> {
    let mut data = stored.to_vec();

    if encrypt {
        let key = cipher_key.ok_or(BinForgeError::MissingKey)?;
        let n_bytes = nonce_bytes.ok_or(BinForgeError::Crypto)?;
        let cipher = Aes256Gcm::new(key.into());
        let nonce = Nonce::<Aes256Gcm>::from(*n_bytes);
        data = cipher
            .decrypt(&nonce, data.as_ref())
            .map_err(|_| BinForgeError::Crypto)?;
    }

    if compress {
        data = zstd::decode_all(data.as_slice())
            .map_err(|e| BinForgeError::Compression(e.to_string()))?;
    }

    Ok(data)
}

pub fn compute_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn verify_hash(raw: &[u8], expected: &[u8; 32]) -> bool {
    let now: [u8; 32] = Sha256::digest(raw).into();
    &now == expected
}
