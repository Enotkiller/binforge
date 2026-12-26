#![doc = include_str!("../docs/lib.md")]

pub mod errors;
pub mod options;
pub mod pipeline;
pub mod reader;
pub mod stream;
pub mod writer;

#[doc(hidden)]
pub use binforge_format;

pub use options::EntryOptions;
pub use reader::Reader;
pub use writer::Writer;

pub use binforge_derive::{Decode, Encode};
pub use binforge_format::{Decode, Encode};
pub use errors::{BResult, Error};
