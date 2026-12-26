use std::path::PathBuf;

use clap::{Parser, Subcommand};

const HELP_TEMPLATE: &str = "\
{before-help}{about-with-newline}
{usage-heading} {usage}

Commands:
  pack, p       Pack files or directories into a new .bfrg archive
  info, i       Show archive header and metadata
  list, l       List archive entries, sizes, types, and flags
  extract, x    Extract a single entry from an archive
  verify, v     Verify the SHA-256 hash of an entry
  export, ex    Export a .bfrg archive to JSON, YAML, or TOML with metadata in *.extra.json
  import, im    Build a .bfrg archive from JSON, YAML, or TOML using *.extra.json if present
  help          Print this message or the help of the given subcommand(s)

{options}{after-help}";

#[derive(Parser)]
#[command(
    name = "binforge",
    about = "CLI tool for managing BinForge (.bfrg) binary archives",
    help_template = HELP_TEMPLATE,
    after_help = "See 'binforge help <command>' for more information on a specific command."
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    #[command(
        alias = "p",
        about = "Pack files or directories into a new .bfrg archive"
    )]
    Pack {
        out: PathBuf,
        inputs: Vec<PathBuf>,
        #[arg(short = 'c', long, help = "Zstd compression level (1-22)")]
        compress: Option<i32>,
        #[arg(short = 'g', long, help = "Compress and/or encrypt the entire archive")]
        global_seal: bool,
        #[arg(short = 'k', long, help = "32-byte encryption key in hex")]
        key: Option<String>,
        #[arg(short = 't', long, help = "4-byte archive tag")]
        tag: Option<String>,
    },

    #[command(alias = "i", about = "Show archive header and metadata")]
    Info {
        file: PathBuf,
        #[arg(short = 'k', long, help = "32-byte encryption key in hex")]
        key: Option<String>,
        #[arg(short = 't', long, help = "4-byte archive tag")]
        tag: Option<String>,
    },

    #[command(alias = "l", about = "List archive entries, sizes, types, and flags")]
    List {
        file: PathBuf,
        #[arg(short = 'k', long, help = "32-byte encryption key in hex")]
        key: Option<String>,
        #[arg(short = 't', long, help = "4-byte archive tag")]
        tag: Option<String>,
    },

    #[command(alias = "x", about = "Extract a single entry from an archive")]
    Extract {
        file: PathBuf,
        entry: String,
        out: PathBuf,
        #[arg(short = 'k', long, help = "32-byte encryption key in hex")]
        key: Option<String>,
        #[arg(short = 't', long, help = "4-byte archive tag")]
        tag: Option<String>,
    },

    #[command(alias = "v", about = "Verify the SHA-256 hash of an entry")]
    Verify {
        file: PathBuf,
        entry: String,
        #[arg(short = 'k', long, help = "32-byte encryption key in hex")]
        key: Option<String>,
        #[arg(short = 't', long, help = "4-byte archive tag")]
        tag: Option<String>,
    },

    #[command(
        alias = "ex",
        about = "Export a .bfrg archive to JSON, YAML, or TOML with metadata in *.extra.json"
    )]
    Export {
        file: PathBuf,
        out: PathBuf,
        #[arg(short = 'k', long, help = "32-byte encryption key in hex")]
        key: Option<String>,
        #[arg(short = 't', long, help = "4-byte archive tag")]
        tag: Option<String>,
    },

    #[command(
        alias = "im",
        about = "Build a .bfrg archive from JSON, YAML, or TOML using *.extra.json if present"
    )]
    Import {
        input: PathBuf,
        out: PathBuf,
        #[arg(short = 'e', long, help = "Path to extra metadata JSON file")]
        extra: Option<PathBuf>,
        #[arg(short = 'k', long, help = "32-byte encryption key in hex")]
        key: Option<String>,
    },
}
