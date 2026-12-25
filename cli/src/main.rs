use std::path::PathBuf;

use binforge::{BResult, EntryOptions, Reader, Writer};
use binforge_format::{Bytes, head_flags, rec_flags};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "binforge", version, about = "BinForge v2 archive CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    Info {
        file: PathBuf,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    List {
        file: PathBuf,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    Pack {
        output: PathBuf,
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        compress: Option<i32>,
        #[arg(long)]
        global_seal: bool,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        #[arg(long)]
        stream: Option<u32>,
    },
    Extract {
        file: PathBuf,
        entry: String,
        output: PathBuf,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
    Verify {
        file: PathBuf,
        entry: String,
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        tag: Option<String>,
    },
}

fn parse_tag(tag: Option<String>) -> Option<[u8; 4]> {
    tag.and_then(|s| s.as_bytes().try_into().ok())
}

fn parse_key(hex: Option<String>) -> Option<[u8; 32]> {
    let s = hex?;
    let bytes = s.trim();
    if bytes.len() != 64 {
        eprintln!("Warning: --key must be 64 hex chars (32 bytes), ignoring");
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&bytes[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

fn format_flags(flags: u8) -> String {
    let mut parts = Vec::new();
    if flags & rec_flags::COMPRESSED != 0 {
        parts.push("ZSTD");
    }
    if flags & rec_flags::ENCRYPTED != 0 {
        parts.push("ENC");
    }
    if flags & rec_flags::HASHED != 0 {
        parts.push("HASH");
    }
    if flags & rec_flags::STREAM != 0 {
        parts.push("STREAM");
    }
    if parts.is_empty() {
        "-".to_string()
    } else {
        parts.join("|")
    }
}

fn main() -> BResult<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Info { file, key, tag } => {
            let r = Reader::open(&file, parse_key(key), parse_tag(tag))?;
            let table = r.table()?;
            let disk_size = std::fs::metadata(&file)?.len();

            println!("File        : {}", file.display());
            println!("Disk size   : {} bytes", disk_size);
            println!("Records     : {}", table.count);
            println!("Table off   : {}", r.head.table_offset);
            println!("Table size  : {} bytes", r.head.table_size);
            println!(
                "Custom tag  : {:?}",
                r.head
                    .custom_magic
                    .map(|m| String::from_utf8_lossy(&m).into_owned())
            );
            println!(
                "Global cmp  : {}",
                r.head.flags & head_flags::GLOBAL_COMPRESS != 0
            );
            println!(
                "Global enc  : {}",
                r.head.flags & head_flags::GLOBAL_ENCRYPT != 0
            );
        }
        Commands::List { file, key, tag } => {
            let r = Reader::open(&file, parse_key(key), parse_tag(tag))?;
            let table = r.table()?;
            println!("{:<40} {:>10} {:>6}  FLAGS", "KEY", "SIZE", "TYPE");
            println!("{}", "-".repeat(72));
            for i in 0..table.count {
                let e = table.entry(i)?;
                let k = std::str::from_utf8(table.key_of(&e)?).unwrap_or("<invalid>");
                println!(
                    "{:<40} {:>10} {:>6}  {}",
                    k,
                    e.stored_size,
                    e.val_type,
                    format_flags(e.flags)
                );
            }
        }
        Commands::Pack {
            output,
            inputs,
            compress,
            global_seal,
            key,
            tag,
            stream,
        } => {
            let cipher_key = parse_key(key);
            let mut w = Writer::create(&output, parse_tag(tag), cipher_key)?;

            let mut opts = EntryOptions::new();
            if let Some(level) = compress
                && !global_seal
            {
                opts = opts.compress(level);
            }
            if cipher_key.is_some() && !global_seal {
                opts = opts.encrypt();
            }

            let mut total = 0usize;
            for path in inputs {
                if path.is_dir() {
                    let prefix = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    total += w.set_dir(&prefix, &path, opts.clone(), stream)?;
                } else if path.is_file() {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "file".to_string());
                    w.set_file(name, &path, opts.clone(), stream)?;
                    total += 1;
                }
            }

            if global_seal {
                w.seal(compress, cipher_key.is_some())?;
            } else {
                w.close()?;
            }

            let disk_size = std::fs::metadata(&output)?.len();
            println!(
                "Packed {total} entries into {} ({disk_size} bytes)",
                output.display()
            );
        }
        Commands::Extract {
            file,
            entry,
            output,
            key,
            tag,
        } => {
            let r = Reader::open(&file, parse_key(key), parse_tag(tag))?;
            match r.get::<Bytes>(&entry)? {
                Some(bytes) => {
                    std::fs::write(&output, &bytes.0)?;
                    println!(
                        "Extracted '{}' ({} bytes) -> {}",
                        entry,
                        bytes.0.len(),
                        output.display()
                    );
                }
                None => {
                    eprintln!("Entry '{entry}' not found");
                    std::process::exit(1);
                }
            }
        }
        Commands::Verify {
            file,
            entry,
            key,
            tag,
        } => {
            let r = Reader::open(&file, parse_key(key), parse_tag(tag))?;
            let ok = r.verify(&entry, None)?;
            if ok {
                println!("OK: '{entry}' hash verified");
            } else {
                println!("No hash stored for '{entry}'");
            }
        }
    }

    Ok(())
}
