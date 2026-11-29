use super::types::*;
use std::io::{self, Read, Write};

impl HeadFlags {
    pub fn get_size(&self) -> u64 {
        if self.has_global_hash { 8 } else { 0 }
    }

    pub fn get_bytes(&self) -> [u8; 2] {
        let mut result = 0u16;
        if self.struct_mode {
            result |= head_flags::STRUCT_MODE;
        }
        if self.encrypted_toc {
            result |= head_flags::ENCRYPTED_TOC;
        }
        if self.has_global_hash {
            result |= head_flags::HAS_GLOBAL_HASH;
        }
        result.to_le_bytes()
    }

    pub fn from_bytes(buf: [u8; 2]) -> Self {
        let raw = u16::from_le_bytes(buf);
        Self {
            has_global_hash: (raw & head_flags::HAS_GLOBAL_HASH) != 0,
            struct_mode: (raw & head_flags::STRUCT_MODE) != 0,
            encrypted_toc: (raw & head_flags::ENCRYPTED_TOC) != 0,
        }
    }
}

impl Head {
    pub fn disk_size(&self) -> u64 {
        BASE_HEADER_SIZE + self.flags.get_size()
    }

    pub fn write_to<W: Write>(&self, w: &mut W) -> io::Result<()> {
        w.write_all(MAGIC)?;
        w.write_all(&VERSION.to_le_bytes())?;
        w.write_all(&self.flags.get_bytes())?;
        w.write_all(&self.table_offset.to_le_bytes())?;
        w.write_all(&self.table_size.to_le_bytes())?;

        if let Some(hash) = &self.global_hash {
            w.write_all(hash)?;
        }
        Ok(())
    }

    pub fn read_from<R: Read>(r: &mut R) -> io::Result<Self> {
        let mut magic = [0u8; 4];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Invalid magic bytes",
            ));
        }

        let mut buf2 = [0u8; 2];
        r.read_exact(&mut buf2)?;
        let version = u16::from_le_bytes(buf2);
        if version != VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Unsupported version: {version}"),
            ));
        }

        r.read_exact(&mut buf2)?;
        let flags = HeadFlags::from_bytes(buf2);

        let mut buf8 = [0u8; 8];
        r.read_exact(&mut buf8)?;
        let table_offset = u64::from_le_bytes(buf8);

        r.read_exact(&mut buf8)?;
        let table_size = u64::from_le_bytes(buf8);

        let global_hash = if flags.has_global_hash {
            let mut hash = [0u8; 8];
            r.read_exact(&mut hash)?;
            Some(hash)
        } else {
            None
        };

        Ok(Self {
            flags,
            table_offset,
            table_size,
            global_hash,
        })
    }
}

impl OptionsMask {
    pub fn to_byte(&self) -> u8 {
        let mut mask = 0u8;
        if self.raw_size.is_some() {
            mask |= options_mask::RAW_SIZE;
        }
        if self.stored_size.is_some() {
            mask |= options_mask::STORED_SIZE;
        }
        if self.nonce.is_some() {
            mask |= options_mask::NONCE;
        }
        if self.sha256.is_some() {
            mask |= options_mask::SHA256;
        }
        mask
    }
}
