pub mod options;
pub mod pipeline;
pub mod reader;
pub mod stream;
pub mod writer;

pub use options::EntryOptions;
pub use reader::Reader;
pub use writer::Writer;

pub use binforge_derive::{Decode, Encode};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("format error: {0}")]
    Format(#[from] binforge_format::FormatError),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("custom magic tag mismatch")]
    TagMismatch,

    #[error("missing encryption key for record '{0}'")]
    MissingKey(String),

    #[error("compression error: {0}")]
    Compression(String),

    #[error("encryption/decryption failed")]
    Crypto,

    #[error("sha256 hash mismatch")]
    HashMismatch,
}

pub type BResult<T> = std::result::Result<T, Error>;
