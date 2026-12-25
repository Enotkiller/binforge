pub mod error;
pub mod options;
pub mod pipeline;
pub mod reader;
pub mod writer;

pub use options::EntryOptions;
pub use reader::Reader;
pub use writer::Writer;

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
}

pub type BResult<T> = std::result::Result<T, Error>;
