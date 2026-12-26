mod cli;
mod convert;
mod metadata;

use std::error::Error;
use std::fs;
use std::path::Path;

use binforge::{EntryOptions, Reader, Writer};
use clap::Parser;

use crate::cli::{Cli, Commands};

fn decode_hex(s: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if !s.len().is_multiple_of(2) {
        return Err("Hex string must have even length".into());
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(&s[i..i + 2], 16)?;
        out.push(byte);
    }
    Ok(out)
}

fn parse_key(hex_opt: Option<&str>) -> Result<Option<[u8; 32]>, Box<dyn Error>> {
    match hex_opt {
        Some(h) => {
            let bytes = decode_hex(h)?;
            let arr: [u8; 32] = bytes
                .try_into()
                .map_err(|_| "Key must be exactly 32 bytes (64 hex chars)")?;
            Ok(Some(arr))
        }
        None => Ok(None),
    }
}

fn parse_tag(tag_opt: Option<&str>) -> Result<Option<[u8; 4]>, Box<dyn Error>> {
    match tag_opt {
        Some(t) => {
            let arr: [u8; 4] = t
                .as_bytes()
                .try_into()
                .map_err(|_| "Tag must be exactly 4 bytes")?;
            Ok(Some(arr))
        }
        None => Ok(None),
    }
}

fn pack_path(
    writer: &mut Writer,
    prefix: &str,
    path: &Path,
    opts: &EntryOptions,
) -> Result<usize, Box<dyn Error>> {
    let mut count = 0;
    if path.is_file() {
        let raw = fs::read(path)?;
        writer.set_with(prefix, &raw, opts.clone())?;
        count += 1;
    } else if path.is_dir() {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            let child = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let key = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            count += pack_path(writer, &key, &child, opts)?;
        }
    }
    Ok(count)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Cli::parse();

    match args.command {
        Commands::Pack {
            out,
            inputs,
            compress,
            global_seal,
            key,
            tag,
        } => {
            let key_bytes = parse_key(key.as_deref())?;
            let tag_bytes = parse_tag(tag.as_deref())?;
            let mut writer = Writer::create(&out, tag_bytes, key_bytes)?;

            let mut opts = EntryOptions::new();
            if !global_seal && let Some(level) = compress {
                opts = opts.compress(level);
            }

            let mut total = 0;
            for input in &inputs {
                let prefix = input
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("entry");
                total += pack_path(&mut writer, prefix, input, &opts)?;
            }

            if global_seal {
                writer.seal(compress, key_bytes.is_some())?;
            } else {
                writer.close()?;
            }

            println!("Packed {total} file(s) into {}", out.display());
        }

        Commands::Info { file, key, tag } => {
            let reader = Reader::open(
                &file,
                parse_key(key.as_deref())?,
                parse_tag(tag.as_deref())?,
            )?;
            let table = reader.table()?;
            let size = fs::metadata(&file).map(|m| m.len()).unwrap_or(0);
            println!("File: {}", file.display());
            println!("Size: {size} bytes");
            println!("Entries: {}", table.count);
        }

        Commands::List { file, key, tag } => {
            let reader = Reader::open(
                &file,
                parse_key(key.as_deref())?,
                parse_tag(tag.as_deref())?,
            )?;
            let table = reader.table()?;
            for i in 0..table.count {
                let rec = table.entry(i)?;
                let k = std::str::from_utf8(table.key_of(&rec)?)?;
                println!("{k}\t{} bytes", rec.stored_size);
            }
        }

        Commands::Extract {
            file,
            entry,
            out,
            key,
            tag,
        } => {
            let reader = Reader::open(
                &file,
                parse_key(key.as_deref())?,
                parse_tag(tag.as_deref())?,
            )?;
            let raw = reader
                .get::<Vec<u8>>(&entry)?
                .ok_or_else(|| format!("Entry not found: {entry}"))?;
            if let Some(parent) = out.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            fs::write(&out, raw)?;
            println!("Extracted '{entry}' -> {}", out.display());
        }

        Commands::Verify {
            file,
            entry,
            key,
            tag,
        } => {
            let reader = Reader::open(
                &file,
                parse_key(key.as_deref())?,
                parse_tag(tag.as_deref())?,
            )?;
            let ok = reader.verify(&entry, None)?;
            if ok {
                println!("OK: {entry}");
            } else {
                return Err(format!("Verification failed: {entry}").into());
            }
        }

        Commands::Export {
            file,
            out,
            key,
            tag,
        } => {
            convert::export_archive(
                &file,
                &out,
                parse_key(key.as_deref())?,
                parse_tag(tag.as_deref())?,
            )?;
        }

        Commands::Import {
            input,
            out,
            extra,
            key,
        } => {
            convert::import_archive(&input, &out, extra.as_deref(), parse_key(key.as_deref())?)?;
        }
    }

    Ok(())
}
