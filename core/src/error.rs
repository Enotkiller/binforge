use std::io;
use std::string::FromUtf8Error;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum BinForgeError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("Invalid UTF-8 string: {0}")]
    Utf8(#[from] FromUtf8Error),

    #[error("Invalid format or corrupted data: {0}")]
    InvalidData(String),

    #[error("Type mismatch: expected {expected}, got {actual}")]
    TypeMismatch { expected: String, actual: String },

    #[error("Key not found: {0}")]
    KeyNotFound(String),

    #[error("Encryption key is required for encrypted entries")]
    MissingKey,

    #[error("Crypto operation failed")]
    Crypto,

    #[error("Compression error: {0}")]
    Compression(String),
}

pub type BFResult<T> = std::result::Result<T, BinForgeError>;
