use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("format error: {0}")]
    Format(#[from] binforge_format::FormatError),

    #[error("missing encryption key for record '{0}'")]
    MissingKey(String),

    #[error("record not found: '{0}'")]
    NotFound(String),

    #[error("invalid custom magic")]
    InvalidMagic,

    #[error("compression error: {0}")]
    Compression(String),

    #[error("encryption error: {0}")]
    Crypto(String),

    #[error("hash mismatch")]
    HashMismatch,
}

pub type BResult<T> = std::result::Result<T, Error>;
