use std::fs::File;
use std::path::Path;

use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use binforge_format::{Decode, Head, TableView, head_flags};
use memmap2::Mmap;

use crate::errors::{BResult, Error};

enum Backing {
    Mmap(Mmap),
    Owned(Vec<u8>),
}

impl Backing {
    fn as_slice(&self) -> &[u8] {
        match self {
            Backing::Mmap(m) => &m[..],
            Backing::Owned(v) => v.as_slice(),
        }
    }
}

pub struct Reader {
    backing: Backing,
    pub head: Head,
    pub cipher_key: Option<[u8; 32]>,
}

impl Reader {
    pub fn open(
        path: impl AsRef<Path>,
        cipher_key: Option<[u8; 32]>,
        expect_tag: Option<[u8; 4]>,
    ) -> BResult<Self> {
        let file = File::open(path)?;
        let map = unsafe { Mmap::map(&file)? };

        let mut cursor = &map[..];
        let head = Head::decode(&mut cursor)?;

        if let Some(expected) = expect_tag
            && head.custom_magic != Some(expected)
        {
            return Err(Error::InvalidMagic);
        }

        let is_global_enc = head.flags & head_flags::GLOBAL_ENCRYPT != 0;
        let is_global_cmp = head.flags & head_flags::GLOBAL_COMPRESS != 0;

        let backing = if is_global_enc || is_global_cmp {
            let mut body = cursor.to_vec();

            if is_global_enc {
                let key = cipher_key.ok_or_else(|| Error::MissingKey("global".to_string()))?;
                let nonce_bytes = head
                    .global_nonce
                    .ok_or_else(|| Error::Crypto("missing global nonce".to_string()))?;
                let cipher = Aes256Gcm::new((&key).into());
                let nonce = Nonce::from(nonce_bytes);
                body = cipher
                    .decrypt(&nonce, body.as_ref())
                    .map_err(|_| Error::Crypto("global decryption failed".to_string()))?;
            }

            if is_global_cmp {
                body = zstd::decode_all(body.as_slice())
                    .map_err(|e| Error::Compression(e.to_string()))?;
            }

            Backing::Owned(body)
        } else {
            Backing::Mmap(map)
        };

        Ok(Self {
            backing,
            head,
            cipher_key,
        })
    }

    pub fn table(&self) -> BResult<TableView<'_>> {
        let bytes = self.backing.as_slice();
        let start = self.head.table_offset as usize;
        let end = start + self.head.table_size as usize;
        Ok(TableView::parse(&bytes[start..end], self.head.widths)?)
    }

    pub fn get<T: Decode>(&self, key: &str) -> BResult<Option<T>> {
        self.get_inner(key, self.cipher_key.as_ref())
    }

    pub fn get_with_key<T: Decode>(&self, key: &str, custom_key: &[u8; 32]) -> BResult<Option<T>> {
        self.get_inner(key, Some(custom_key))
    }

    fn get_inner<T: Decode>(&self, key: &str, cipher_key: Option<&[u8; 32]>) -> BResult<Option<T>> {
        let table = self.table()?;
        let Some(rec) = table.find(key.as_bytes())? else {
            return Ok(None);
        };

        let bytes = self.backing.as_slice();
        let start = rec.offset as usize;
        let end = start + rec.stored_size as usize;
        let stored = &bytes[start..end];

        let extra = if rec.flags & binforge_format::rec_flags::HAS_EXTRA != 0 {
            &table.extras[rec.extra_off as usize..]
        } else {
            &[]
        };

        let opened = crate::pipeline::open(stored, rec.flags, extra, cipher_key)?;
        let mut cursor = opened.as_ref();

        Ok(Some(T::decode(&mut cursor)?))
    }

    pub fn verify(&self, key: &str, custom_key: Option<&[u8; 32]>) -> BResult<bool> {
        let table = self.table()?;
        let Some(rec) = table.find(key.as_bytes())? else {
            return Ok(false);
        };

        let bytes = self.backing.as_slice();
        let stored = &bytes[rec.offset as usize..][..rec.stored_size as usize];
        let extra = if rec.flags & binforge_format::rec_flags::HAS_EXTRA != 0 {
            &table.extras[rec.extra_off as usize..]
        } else {
            &[]
        };

        let cipher_key = custom_key.or(self.cipher_key.as_ref());
        crate::pipeline::verify(stored, rec.flags, extra, cipher_key)
    }
}
