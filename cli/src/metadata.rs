use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct ExtraMetadata {
    pub tag: Option<String>,
    pub entries: BTreeMap<String, EntryMeta>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct EntryMeta {
    pub is_base64: bool,
    pub capacity: Option<u64>,
    pub compress: Option<i32>,
    pub encrypt: bool,
    pub hash: bool,
}

pub fn extra_path_for(path: &Path) -> PathBuf {
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("archive");
    path.with_file_name(format!("{stem}.extra.json"))
}
