use std::fs::File;
use std::path::Path;

use binforge_format::{Decode, Head, TableView};
use memmap2::Mmap;

use crate::BResult;

pub struct Reader {
    map: Mmap,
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
            return Err(crate::Error::TagMismatch);
        }

        Ok(Self {
            map,
            head,
            cipher_key,
        })
    }

    pub fn table(&self) -> BResult<TableView<'_>> {
        let start = self.head.table_offset as usize;
        let end = start + self.head.table_size as usize;
        let slice = &self.map[start..end];
        Ok(TableView::parse(slice, self.head.widths)?)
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

        let start = rec.offset as usize;
        let end = start + rec.stored_size as usize;
        let stored = &self.map[start..end];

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

        let stored = &self.map[rec.offset as usize..][..rec.stored_size as usize];
        let extra = if rec.flags & binforge_format::rec_flags::HAS_EXTRA != 0 {
            &table.extras[rec.extra_off as usize..]
        } else {
            &[]
        };

        let cipher_key = custom_key.or(self.cipher_key.as_ref());
        crate::pipeline::verify(stored, rec.flags, extra, cipher_key)
    }
}
