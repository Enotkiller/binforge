pub mod archive;
pub mod codec;
pub mod error;
pub mod pipeline;
pub mod types;
pub mod value;

pub use archive::BinForge;
#[cfg(feature = "derive")]
pub use binforge_derive::Struct;
pub use error::{BFResult, BinForgeError};
pub use types::{
    BASE_HEADER_SIZE, BinForgeStruct, Entry, EntryOptions, FieldIndexWidth, Head, HeadFlags, MAGIC,
    OptionsMask, Record, RegisterStructExt, StructSchema, Table, VERSION,
};
pub use value::{PackedField, Value, ValueType};
