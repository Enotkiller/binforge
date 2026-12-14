use serde::{Deserialize, Serialize};
use tower_lsp::lsp_types::Url;

use binforge::ValueType;

/// View mode for archive inspection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ViewMode {
    #[default]
    Kv,
    Table,
}

impl ViewMode {
    pub fn toggle(self) -> Self {
        match self {
            Self::Kv => Self::Table,
            Self::Table => Self::Kv,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Kv => "Mode 1: Key-Value",
            Self::Table => "Mode 2: Header + KV + Full Table",
        }
    }
}

/// Information about a single entry in the archive.
#[derive(Debug, Clone)]
pub struct ParsedEntryInfo {
    pub key: String,
    pub val_type: ValueType,
    pub offset: u64,
    pub stored_size: u64,
    pub raw_size: Option<u64>,
    pub compressed: bool,
    pub encrypted: bool,
    pub hashed: bool,
    pub capacity: Option<u64>,
    pub parent: Option<String>,
    pub decoded_value: Option<String>,
}

/// Snapshot of an entire BinForge archive for inspection.
#[derive(Debug, Clone)]
pub struct ArchiveSnapshot {
    pub magic_str: String,
    pub struct_mode: bool,
    pub global_compress: bool,
    pub global_encrypt: bool,
    pub has_global_hash: bool,
    pub table_offset: u64,
    pub table_size: u64,
    pub schema_count: usize,
    pub entries: Vec<ParsedEntryInfo>,
    pub needs_key: bool,
    pub error_message: Option<String>,
}

/// Server state shared across LSP requests.
#[derive(Debug, Default)]
pub struct ServerState {
    pub mode: ViewMode,
    pub default_key: Option<[u8; 32]>,
    pub file_keys: std::collections::HashMap<Url, [u8; 32]>,
    pub snapshots: std::collections::HashMap<Url, ArchiveSnapshot>,
}
