use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use binforge::{EntryOptions, Reader, Writer};

use crate::metadata::{EntryMeta, ExtraMetadata, extra_path_for};

pub fn export_archive(
    file: &Path,
    out: &Path,
    key: Option<[u8; 32]>,
    tag: Option<[u8; 4]>,
) -> Result<(), Box<dyn Error>> {
    let reader = Reader::open(file, key, tag)?;
    let table = reader.table()?;
    let mut data: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut meta = ExtraMetadata {
        tag: tag.map(|t| String::from_utf8_lossy(&t).to_string()),
        entries: BTreeMap::new(),
    };

    for i in 0..table.count {
        let rec = table.entry(i)?;
        let k = std::str::from_utf8(table.key_of(&rec)?)?.to_string();
        let raw = reader.get::<Vec<u8>>(&k)?.unwrap_or_default();
        let (val, is_base64) = match std::str::from_utf8(&raw) {
            Ok(text) => match serde_json::from_str::<serde_json::Value>(text) {
                Ok(parsed) => (parsed, false),
                Err(_) => (serde_json::Value::String(text.to_string()), false),
            },
            Err(_) => (serde_json::Value::String(B64.encode(&raw)), true),
        };

        data.insert(k.clone(), val);
        meta.entries.insert(
            k,
            EntryMeta {
                is_base64,
                capacity: None,
                compress: None,
                encrypt: false,
                hash: false,
            },
        );
    }

    let ext = out
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("json")
        .to_lowercase();
    let rendered = match ext.as_str() {
        "json" => serde_json::to_string_pretty(&data)?,
        "yaml" | "yml" => serde_yaml::to_string(&data)?,
        "toml" => toml::to_string_pretty(&data)?,
        other => {
            return Err(format!("Unsupported format: .{other} (use json, yaml, or toml)").into());
        }
    };
    fs::write(out, rendered)?;

    let extra_file = extra_path_for(out);
    fs::write(&extra_file, serde_json::to_string_pretty(&meta)?)?;

    println!(
        "Exported: {} (metadata -> {})",
        out.display(),
        extra_file.display()
    );
    Ok(())
}

pub fn import_archive(
    input: &Path,
    out: &Path,
    extra_opt: Option<&Path>,
    key: Option<[u8; 32]>,
) -> Result<(), Box<dyn Error>> {
    let raw_text = fs::read_to_string(input)?;
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("json")
        .to_lowercase();

    let data: BTreeMap<String, serde_json::Value> = match ext.as_str() {
        "json" => serde_json::from_str(&raw_text)?,
        "yaml" | "yml" => serde_yaml::from_str(&raw_text)?,
        "toml" => toml::from_str(&raw_text)?,
        other => {
            return Err(format!("Unsupported format: .{other} (use json, yaml, or toml)").into());
        }
    };

    let extra_path = extra_opt
        .map(PathBuf::from)
        .unwrap_or_else(|| extra_path_for(input));

    let meta: ExtraMetadata = if extra_path.exists() {
        let m_text = fs::read_to_string(&extra_path)?;
        serde_json::from_str(&m_text)?
    } else {
        ExtraMetadata::default()
    };

    let tag_bytes = meta
        .tag
        .as_deref()
        .and_then(|s| s.as_bytes().try_into().ok());
    let mut writer = Writer::create(out, tag_bytes, key)?;

    for (k, v) in data {
        let entry_meta = meta.entries.get(&k);
        let is_b64 = entry_meta.map(|m| m.is_base64).unwrap_or(false);

        let bytes = if is_b64 {
            let s = v.as_str().unwrap_or_default();
            B64.decode(s)?
        } else if let serde_json::Value::String(s) = v {
            s.into_bytes()
        } else {
            serde_json::to_vec(&v)?
        };

        let mut opts = EntryOptions::new();
        if let Some(m) = entry_meta {
            if let Some(cap) = m.capacity {
                opts = opts.capacity(cap);
            }
            if let Some(lvl) = m.compress {
                opts = opts.compress(lvl);
            }
            if m.encrypt {
                opts = opts.encrypt();
            }
            if m.hash {
                opts = opts.hash();
            }
        }

        writer.set_with(&k, &bytes, opts)?;
    }

    writer.close()?;
    println!("Imported into archive: {}", out.display());
    Ok(())
}
