pub mod inspector;
pub mod server;
pub mod types;

pub use inspector::{
    cli_inspect, draw_box_table, format_value_pretty, inspect_archive, is_binforge_candidate,
    parse_key_string, parse_snapshot_from_view_text, render_snapshot,
};
pub use server::Backend;
pub use types::{ArchiveSnapshot, ParsedEntryInfo, ServerState, ViewMode};

pub async fn run() {
    let args: Vec<String> = std::env::args().collect();

    // CLI mode: binforge-lsp inspect [file | --pick] [--mode kv|table] [--key <hex>] [--ask-key] [--out <file>] [--open]
    if args.get(1).map(|s| s.as_str()) == Some("inspect") {
        if let Err(e) = inspector::cli_inspect(&args) {
            eprintln!("{e}");
            std::process::exit(1);
        }
        return;
    }

    Backend::run().await;
}
