use std::borrow::Cow;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use binforge_format::{rec_flags, take};
use sha2::{Digest, Sha256};

use crate::errors::{BResult, Error};
use crate::options::EntryOptions;

pub struct Sealed {
    pub data: Vec<u8>,
    pub extra: Vec<u8>,
    pub flags: u8,
}

pub fn seal(raw: &[u8], opts: &EntryOptions, cipher_key: Option<&[u8; 32]>) -> BResult<Sealed> {
    let mut flags = 0u8;
    let mut extra = Vec::new();
    let mut data = Cow::Borrowed(raw);

    if opts.hash {
        let digest = Sha256::digest(data.as_ref());
        extra.extend_from_slice(&digest);
        flags |= rec_flags::HASHED;
    }

    if let Some(level) = opts.compress_level {
        let compressed = zstd::encode_all(data.as_ref(), level)
            .map_err(|e| Error::Compression(e.to_string()))?;
        if compressed.len() < data.len() {
            data = Cow::Owned(compressed);
            flags |= rec_flags::COMPRESSED;
        }
    }

    if opts.encrypt {
        let key = cipher_key.ok_or_else(|| Error::MissingKey(String::new()))?;
        let cipher = Aes256Gcm::new(key.into());
        let nonce_bytes: [u8; 12] = rand::random();
        let nonce = Nonce::from(nonce_bytes);

        let encrypted = cipher
            .encrypt(&nonce, data.as_ref())
            .map_err(|_| Error::Crypto("encryption failed".to_string()))?;

        extra.extend_from_slice(&nonce_bytes);
        data = Cow::Owned(encrypted);
        flags |= rec_flags::ENCRYPTED;
    }

    if !extra.is_empty() {
        flags |= rec_flags::HAS_EXTRA;
    }
    if opts.append_only {
        flags |= rec_flags::APPEND_ONLY;
    }
    if opts.stream {
        flags |= rec_flags::STREAM;
    }

    Ok(Sealed {
        data: data.into_owned(),
        extra,
        flags,
    })
}

pub fn open<'a>(
    stored: &'a [u8],
    flags: u8,
    mut extra: &[u8],
    cipher_key: Option<&[u8; 32]>,
) -> BResult<Cow<'a, [u8]>> {
    if flags & rec_flags::HASHED != 0 {
        let _ = take(&mut extra, 32)?;
    }

    let nonce_bytes = if flags & rec_flags::ENCRYPTED != 0 {
        let n: [u8; 12] = take(&mut extra, 12)?.try_into().unwrap();
        Some(n)
    } else {
        None
    };

    let mut data = Cow::Borrowed(stored);

    if let Some(n) = nonce_bytes {
        let key = cipher_key.ok_or_else(|| Error::MissingKey(String::new()))?;
        let cipher = Aes256Gcm::new(key.into());
        let decrypted = cipher
            .decrypt(&Nonce::from(n), data.as_ref())
            .map_err(|_| Error::Crypto("decryption failed".to_string()))?;
        data = Cow::Owned(decrypted);
    }

    if flags & rec_flags::COMPRESSED != 0 {
        let decompressed =
            zstd::decode_all(data.as_ref()).map_err(|e| Error::Compression(e.to_string()))?;
        data = Cow::Owned(decompressed);
    }

    Ok(data)
}

pub fn verify(
    stored: &[u8],
    flags: u8,
    extra: &[u8],
    cipher_key: Option<&[u8; 32]>,
) -> BResult<bool> {
    if flags & rec_flags::HASHED == 0 {
        return Ok(false);
    }
    let mut e = extra;
    let expected: [u8; 32] = take(&mut e, 32)?.try_into().unwrap();

    let raw = open(stored, flags, extra, cipher_key)?;
    let actual: [u8; 32] = Sha256::digest(raw.as_ref()).into();

    if actual != expected {
        return Err(Error::HashMismatch);
    }
    Ok(true)
}
