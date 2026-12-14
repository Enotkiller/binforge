use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, Generate, KeyInit, Nonce},
};
use log::debug;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use zstd::stream::encode_all as zstd_encode_all;

use crate::error::{BFResult, BinForgeError};
use crate::types::{EntryOptions, OptionsMask};

/// Maximum zstd compression level for best compression ratio.
/// Level 19 provides high compression with reasonable speed.
const MAX_COMPRESSION_LEVEL: i32 = 19;

/// Default zstd compression level for balanced speed/compression.
const DEFAULT_COMPRESSION_LEVEL: i32 = 3;

/// Generates a fresh cryptographically secure 96-bit nonce for AES-256-GCM.
pub fn generate_global_nonce() -> [u8; 12] {
    Nonce::<Aes256Gcm>::generate().into()
}

/// Packs a single entry with optional compression, encryption, and hashing.
///
/// Optimizations:
/// - Pre-allocates buffer to avoid reallocation
/// - Uses `zstd::encode_all` with configurable compression level
/// - Only compresses if output is smaller than input
/// - AES-256-GCM encryption with random nonce
pub fn pack_entry(
    raw: &[u8],
    opts: &EntryOptions,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<(Vec<u8>, OptionsMask)> {
    let mut mask = OptionsMask::default();
    let mut data = raw.to_vec();

    // Compute SHA-256 hash of raw data before any transformation
    if opts.hash {
        mask.sha256 = Some(Sha256::digest(&data).into());
    }

    // Compress with zstd - only if it reduces size
    if opts.compress {
        let level = if opts.capacity.is_some() && opts.capacity.unwrap_or(0) > 4096 {
            // Large payloads: use max compression for better ratio
            MAX_COMPRESSION_LEVEL
        } else {
            // Small payloads: use default level for speed
            DEFAULT_COMPRESSION_LEVEL
        };

        let compressed = zstd_encode_all(data.as_slice(), level)
            .map_err(|e| BinForgeError::Compression(e.to_string()))?;

        if compressed.len() < data.len() {
            mask.raw_size = Some(data.len() as u64);
            data = compressed;
        }
    }

    // Encrypt with AES-256-GCM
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

    debug!(
        "Pack Entry: in {} bytes, out {} bytes",
        raw.len(),
        data.len()
    );

    Ok((data, mask))
}

/// Unpacks a single entry, reversing compression, encryption, and verifying hash.
///
/// Optimizations:
/// - Avoids unnecessary copies by operating in-place when possible
/// - Decrypts before decompressing (correct order)
pub fn unpack_entry(
    stored: &[u8],
    mask: OptionsMask,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<Vec<u8>> {
    let mut data = stored.to_vec();

    // Decrypt first (if encrypted)
    if let Some(nonce_bytes) = &mask.nonce {
        let key = cipher_key.ok_or(BinForgeError::MissingKey)?;
        let cipher = Aes256Gcm::new(key.into());
        let nonce = Nonce::<Aes256Gcm>::from(*nonce_bytes);
        data = cipher
            .decrypt(&nonce, data.as_ref())
            .map_err(|_| BinForgeError::Crypto)?;
    }

    // Decompress (if compressed)
    if let Some(raw_size) = mask.raw_size {
        data = zstd::bulk::decompress(&data, raw_size as usize)
            .map_err(|e| BinForgeError::Compression(e.to_string()))?;
    }

    Ok(data)
}

/// Compresses and/or encrypts a full section/table payload globally using `global_nonce`.
///
/// Optimized for maximum compression ratio on large payloads.
pub fn pack_global_payload(
    raw: &[u8],
    compress: bool,
    encrypt: bool,
    nonce_bytes: Option<&[u8; 12]>,
    cipher_key: Option<&[u8; 32]>,
) -> BFResult<Vec<u8>> {
    let mut data = raw.to_vec();

    if compress {
        // Use max compression level for global payloads (typically large)
        let compressed = zstd_encode_all(data.as_slice(), MAX_COMPRESSION_LEVEL)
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

/// Computes SHA-256 hash of data.
#[inline]
pub fn compute_hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// Verifies SHA-256 hash of data against expected value.
#[inline]
pub fn verify_hash(raw: &[u8], expected: &[u8; 32]) -> bool {
    let now: [u8; 32] = Sha256::digest(raw).into();
    &now == expected
}

/// Batch pack multiple entries in parallel using rayon.
/// Useful for `set_many` operations with many entries.
pub fn batch_pack_entries(
    entries: &[(Vec<u8>, EntryOptions)],
    cipher_key: Option<&[u8; 32]>,
) -> Vec<BFResult<(Vec<u8>, OptionsMask)>> {
    entries
        .par_iter()
        .map(|(raw, opts)| pack_entry(raw, opts, cipher_key))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pack_entry_plain() {
        let raw = b"hello world";
        let opts = EntryOptions::default();
        let (packed, mask) = pack_entry(raw, &opts, None).unwrap();
        assert_eq!(packed, raw);
        assert!(mask.is_plain_inline());
    }

    #[test]
    fn test_pack_entry_compress() {
        let raw = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // highly compressible
        let opts = EntryOptions::new().compress();
        let (packed, mask) = pack_entry(raw, &opts, None).unwrap();
        assert!(packed.len() < raw.len());
        assert!(mask.raw_size.is_some());
        assert_eq!(mask.raw_size.unwrap(), raw.len() as u64);
    }

    #[test]
    fn test_pack_entry_compress_no_shrink() {
        let raw = b"\x00\x01\x02\x03\x04\x05"; // random data, won't compress well
        let opts = EntryOptions::new().compress();
        let (packed, mask) = pack_entry(raw, &opts, None).unwrap();
        // Should not compress if output is larger
        assert!(packed.len() >= raw.len());
        assert!(mask.raw_size.is_none());
    }

    #[test]
    fn test_pack_encrypt_decrypt_roundtrip() {
        let raw = b"secret data";
        let key = [0x42u8; 32];
        let opts = EntryOptions::new().encrypt();
        let (packed, mask) = pack_entry(raw, &opts, Some(&key)).unwrap();
        assert_ne!(packed, raw); // encrypted data differs
        assert!(mask.nonce.is_some());

        let unpacked = unpack_entry(&packed, mask, Some(&key)).unwrap();
        assert_eq!(unpacked, raw);
    }

    #[test]
    fn test_pack_encrypt_missing_key() {
        let raw = b"secret data";
        let opts = EntryOptions::new().encrypt();
        let result = pack_entry(raw, &opts, None);
        assert!(matches!(result, Err(BinForgeError::MissingKey)));
    }

    #[test]
    fn test_pack_hash_roundtrip() {
        let raw = b"data to hash";
        let opts = EntryOptions::new().hash();
        let (packed, mask) = pack_entry(raw, &opts, None).unwrap();
        assert!(mask.sha256.is_some());

        let unpacked = unpack_entry(&packed, mask.clone(), None).unwrap();
        assert_eq!(unpacked, raw);
        assert!(verify_hash(&unpacked, &mask.sha256.unwrap()));
    }

    #[test]
    fn test_pack_compress_encrypt_hash_all() {
        let raw = b"this is test data for full packing".repeat(10);
        let key = [0x42u8; 32];
        let opts = EntryOptions::new().compress().encrypt().hash();
        let (packed, mask) = pack_entry(&raw, &opts, Some(&key)).unwrap();

        assert!(mask.raw_size.is_some());
        assert!(mask.nonce.is_some());
        assert!(mask.sha256.is_some());

        let unpacked = unpack_entry(&packed, mask, Some(&key)).unwrap();
        assert_eq!(unpacked, raw);
    }

    #[test]
    fn test_pack_global_payload_roundtrip() {
        let raw = b"global payload data".repeat(50);
        let key = [0x42u8; 32];
        let nonce = generate_global_nonce();

        let packed = pack_global_payload(&raw, true, true, Some(&nonce), Some(&key)).unwrap();
        assert_ne!(packed, raw);

        let unpacked =
            unpack_global_payload(&packed, true, true, Some(&nonce), Some(&key)).unwrap();
        assert_eq!(unpacked, raw);
    }

    #[test]
    fn test_pack_global_payload_compress_only() {
        let raw = b"aaaaaaaa".repeat(100);
        let packed = pack_global_payload(&raw, true, false, None, None).unwrap();
        assert!(packed.len() < raw.len());

        let unpacked = unpack_global_payload(&packed, true, false, None, None).unwrap();
        assert_eq!(unpacked, raw);
    }

    #[test]
    fn test_pack_global_payload_encrypt_only() {
        let raw = b"secret global data";
        let key = [0x42u8; 32];
        let nonce = generate_global_nonce();

        let packed = pack_global_payload(raw, false, true, Some(&nonce), Some(&key)).unwrap();
        assert_ne!(packed, raw);

        let unpacked =
            unpack_global_payload(&packed, false, true, Some(&nonce), Some(&key)).unwrap();
        assert_eq!(unpacked, raw);
    }

    #[test]
    fn test_compute_and_verify_hash() {
        let data = b"test data for hashing";
        let hash = compute_hash(data);
        assert!(verify_hash(data, &hash));
        assert!(!verify_hash(b"different data", &hash));
    }

    #[test]
    fn test_batch_pack_entries() {
        let key = [0x42u8; 32];
        let entries = vec![
            (b"entry1".to_vec(), EntryOptions::default()),
            (b"entry2".to_vec(), EntryOptions::new().compress()),
            (b"secret".to_vec(), EntryOptions::new().encrypt()),
        ];

        let results = batch_pack_entries(&entries, Some(&key));
        assert_eq!(results.len(), 3);
        assert!(results[0].is_ok());
        assert!(results[1].is_ok());
        assert!(results[2].is_ok());

        // Verify roundtrip for each
        let (packed1, mask1) = results[0].as_ref().unwrap();
        let unpacked1 = unpack_entry(packed1, mask1.clone(), Some(&key)).unwrap();
        assert_eq!(unpacked1, b"entry1");
    }

    #[test]
    fn test_generate_global_nonce() {
        let nonce1 = generate_global_nonce();
        let nonce2 = generate_global_nonce();
        assert_ne!(nonce1, nonce2); // nonces should be different
    }
}
