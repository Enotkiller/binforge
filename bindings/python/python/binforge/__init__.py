"""BinForge — fast, compact binary archive & key-value format (`BFRG`).

Provides memory-mapped reads, in-place updates via pre-allocated capacity,
Zstd compression, AES-256-GCM encryption, SHA-256 verification, chunked
streaming, and typed/versioned ``@dataclass`` schemas.
"""

from ._binforge import Archive, ChunkIter, EntryOptions, Reader
from .schema import (
    decode_dataclass,
    decode_versioned,
    encode_dataclass,
    encode_versioned,
    f32,
    f64,
    i8,
    i16,
    i32,
    i64,
    schema_id,
    u8,
    u16,
    u32,
    u64,
)

__all__ = [
    "Archive",
    "ChunkIter",
    "EntryOptions",
    "Reader",
    "decode_dataclass",
    "decode_versioned",
    "encode_dataclass",
    "encode_versioned",
    "f32",
    "f64",
    "i8",
    "i16",
    "i32",
    "i64",
    "schema_id",
    "u8",
    "u16",
    "u32",
    "u64",
]
