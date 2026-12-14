use std::io::Write;

pub mod inspector;
pub mod server;
pub mod types;

pub use inspector::{
    cli_inspect, draw_box_table, format_value_pretty, inspect_archive, is_binforge_candidate,
    parse_key_string, parse_snapshot_from_view_text, render_snapshot,
};
pub use server::Backend;
pub use types::{ArchiveSnapshot, ParsedEntryInfo, ServerState, ViewMode};

/// Interactive wizard: helps pick a .bfrg file, mode, and cipher key.
fn wizard() -> Result<(), Box<dyn std::error::Error>> {
    println!("=== BinForge Wizard ===");
    println!("Pick a .bfrg file, mode, and optional cipher key.");
    println!();

    print!("Path to .bfrg file: ");
    std::io::stdout().flush()?;
    let mut path = String::new();
    std::io::stdin().read_line(&mut path)?;
    let path = path.trim();
    if path.is_empty() {
        eprintln!("No path provided.");
        std::process::exit(1);
    }

    print!("Mode (kv/table) [kv]: ");
    std::io::stdout().flush()?;
    let mut mode = String::new();
    std::io::stdin().read_line(&mut mode)?;
    let mode = mode.trim();
    let mode = if mode.eq_ignore_ascii_case("table") {
        "table"
    } else {
        "kv"
    };

    print!("Cipher key (hex, optional): ");
    std::io::stdout().flush()?;
    let mut key = String::new();
    std::io::stdin().read_line(&mut key)?;
    let key = key.trim();

    let mut args = vec!["binforge-lsp".to_string(), "inspect".to_string()];
    args.push(path.to_string());
    args.push("--mode".to_string());
    args.push(mode.to_string());
    if !key.is_empty() {
        args.push("--key".to_string());
        args.push(key.to_string());
    }

    if let Err(e) = inspector::cli_inspect(&args) {
        eprintln!("{e}");
        std::process::exit(1);
    }
    Ok(())
}

pub async fn run() {
    let args: Vec<String> = std::env::args().collect();

    // CLI mode: binforge-lsp inspect [file | --pick] [--mode kv|table] [--key <hex>] [--ask-key] [--out <file>] [--open]
    match args.get(1).map(|s| s.as_str()) {
        Some("inspect") => {
            if let Err(e) = inspector::cli_inspect(&args) {
                eprintln!("{e}");
                std::process::exit(1);
            }
            return;
        }
        Some("wizard") => {
            if let Err(e) = wizard() {
                eprintln!("{e}");
                std::process::exit(1);
            }
            return;
        }
        _ => {}
    }

    Backend::run().await;
}
