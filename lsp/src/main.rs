use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use tokio::sync::RwLock;
use tower_lsp::jsonrpc::Result as RpcResult;
use tower_lsp::lsp_types::*;
use tower_lsp::{Client, LanguageServer, LspService, Server};

use binforge::{BinForge, Head, Table, Value, ValueType};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
enum ViewMode {
    #[default]
    Kv,
    Table,
}

impl ViewMode {
    fn toggle(self) -> Self {
        match self {
            Self::Kv => Self::Table,
            Self::Table => Self::Kv,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Kv => "Mode 1: Key-Value",
            Self::Table => "Mode 2: Header + KV + Full Table",
        }
    }
}

#[derive(Debug, Clone)]
struct ParsedEntryInfo {
    key: String,
    val_type: ValueType,
    offset: u64,
    stored_size: u64,
    raw_size: Option<u64>,
    compressed: bool,
    encrypted: bool,
    hashed: bool,
    capacity: Option<u64>,
    parent: Option<String>,
    decoded_value: Option<String>,
}

#[derive(Debug, Clone)]
struct ArchiveSnapshot {
    magic_str: String,
    struct_mode: bool,
    global_compress: bool,
    global_encrypt: bool,
    has_global_hash: bool,
    table_offset: u64,
    table_size: u64,
    schema_count: usize,
    entries: Vec<ParsedEntryInfo>,
    needs_key: bool,
    error_message: Option<String>,
}

#[derive(Debug, Default)]
struct ServerState {
    mode: ViewMode,
    default_key: Option<[u8; 32]>,
    file_keys: HashMap<Url, [u8; 32]>,
    snapshots: HashMap<Url, ArchiveSnapshot>,
}

struct Backend {
    client: Client,
    state: Arc<RwLock<ServerState>>,
}

fn parse_key_string(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    // 64 hex chars -> 32 bytes
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16).ok()?;
        }
        return Some(out);
    }
    // Raw 32-byte UTF-8 passphrase
    if trimmed.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(trimmed.as_bytes());
        return Some(out);
    }
    None
}

fn is_binforge_candidate(path: &Path) -> bool {
    if path.extension().and_then(|s| s.to_str()) == Some("bfrg") {
        return true;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    &magic == b"BFRG"
}

fn format_value_pretty(val: &Value, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    let inner_pad = "  ".repeat(indent + 1);

    match val {
        Value::Null => "null".to_string(),
        Value::Bool(b) => b.to_string(),
        Value::I8(n) => format!("{n}"),
        Value::I16(n) => format!("{n}"),
        Value::I32(n) => format!("{n}"),
        Value::I64(n) => format!("{n}"),
        Value::I128(n) => format!("{n}"),
        Value::U8(n) => format!("{n}"),
        Value::U16(n) => format!("{n}"),
        Value::U32(n) => format!("{n}"),
        Value::U64(n) => format!("{n}"),
        Value::U128(n) => format!("{n}"),
        Value::F32(f) => format!("{f}"),
        Value::F64(f) => format!("{f}"),
        Value::Str(s) => format!("{s:?}"),
        Value::Bytes(b) => format!("<Bytes: {} B>", b.len()),
        Value::File(b) => format!("<File: {} B>", b.len()),
        Value::Dir(items) => format!("<Dir: {} entries>", items.len()),
        Value::Array(_, items) | Value::DynamicArray(items) => {
            if items.is_empty() {
                return "[]".to_string();
            }
            if items.len() <= 6
                && items.iter().all(|v| {
                    matches!(
                        v,
                        Value::Bool(_)
                            | Value::I8(_)
                            | Value::I16(_)
                            | Value::I32(_)
                            | Value::I64(_)
                            | Value::U8(_)
                            | Value::U16(_)
                            | Value::U32(_)
                            | Value::U64(_)
                            | Value::F32(_)
                            | Value::F64(_)
                            | Value::Str(_)
                    )
                })
            {
                let parts: Vec<String> = items
                    .iter()
                    .map(|v| format_value_pretty(v, indent + 1))
                    .collect();
                return format!("[{}]", parts.join(", "));
            }

            let mut lines = Vec::with_capacity(items.len());
            for item in items.iter().take(20) {
                lines.push(format!(
                    "{inner_pad}{},",
                    format_value_pretty(item, indent + 1)
                ));
            }
            if items.len() > 20 {
                lines.push(format!("{inner_pad}... ({} more items)", items.len() - 20));
            }
            format!("[\n{}\n{pad}]", lines.join("\n"))
        }
        Value::Map(map) => {
            if map.is_empty() {
                return "{}".to_string();
            }
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut lines = Vec::with_capacity(keys.len());
            for k in keys {
                let v_str = format_value_pretty(&map[k], indent + 1);
                lines.push(format!("{inner_pad}{k}: {v_str},"));
            }
            format!("{{\n{}\n{pad}}}", lines.join("\n"))
        }
        Value::Struct(sid, _, fields) => {
            if fields.is_empty() {
                return format!("Struct#{sid} {{}}");
            }
            let mut lines = Vec::with_capacity(fields.len());
            for (idx, f) in fields.iter().enumerate() {
                let debug_str = format!("{f:?}");
                let compact = debug_str.split_whitespace().collect::<Vec<_>>().join(" ");
                lines.push(format!("{inner_pad}field_{idx}: {compact},"));
            }
            format!("Struct#{sid} {{\n{}\n{pad}}}", lines.join("\n"))
        }
    }
}

fn draw_box_table(headers: &[&str], rows: &[Vec<String>]) -> String {
    let cols = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();

    for row in rows {
        for (c, cell) in row.iter().enumerate().take(cols) {
            let w = cell.chars().count();
            if w > widths[c] {
                widths[c] = w;
            }
        }
    }

    let make_border = |left: char, mid: char, right: char| -> String {
        let mut s = String::new();
        s.push(left);
        for (i, &w) in widths.iter().enumerate() {
            s.push_str(&"─".repeat(w + 2));
            if i + 1 < cols {
                s.push(mid);
            }
        }
        s.push(right);
        s
    };

    let format_row = |cells: &[String]| -> String {
        let mut s = String::from("│");
        for (i, &w) in widths.iter().enumerate() {
            let text = cells.get(i).map(|v| v.as_str()).unwrap_or("");
            let pad = w.saturating_sub(text.chars().count());
            s.push(' ');
            s.push_str(text);
            s.push_str(&" ".repeat(pad));
            s.push_str(" │");
        }
        s
    };

    let header_strings: Vec<String> = headers.iter().map(|h| (*h).to_string()).collect();
    let mut out = Vec::with_capacity(rows.len() + 4);
    out.push(make_border('┌', '┬', '┐'));
    out.push(format_row(&header_strings));
    out.push(make_border('├', '┼', '┤'));
    for r in rows {
        out.push(format_row(r));
    }
    out.push(make_border('└', '┴', '┘'));
    out.join("\n")
}

fn inspect_archive(path: &Path, cipher_key: Option<[u8; 32]>) -> ArchiveSnapshot {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return ArchiveSnapshot {
                magic_str: "????".into(),
                struct_mode: false,
                global_compress: false,
                global_encrypt: false,
                has_global_hash: false,
                table_offset: 0,
                table_size: 0,
                schema_count: 0,
                entries: Vec::new(),
                needs_key: false,
                error_message: Some(format!("Cannot open file '{}': {e}", path.display())),
            };
        }
    };

    let head = match Head::read_from(&mut file) {
        Ok(h) => h,
        Err(e) => {
            return ArchiveSnapshot {
                magic_str: "INVALID".into(),
                struct_mode: false,
                global_compress: false,
                global_encrypt: false,
                has_global_hash: false,
                table_offset: 0,
                table_size: 0,
                schema_count: 0,
                entries: Vec::new(),
                needs_key: false,
                error_message: Some(format!("Invalid BinForge header: {e}")),
            };
        }
    };

    let magic_bytes = head.custom_magic.unwrap_or(*b"BFRG");
    let magic_str = String::from_utf8_lossy(&magic_bytes).to_string();

    if head.flags.global_encrypt && cipher_key.is_none() {
        return ArchiveSnapshot {
            magic_str,
            struct_mode: head.flags.struct_mode,
            global_compress: head.flags.global_compress,
            global_encrypt: head.flags.global_encrypt,
            has_global_hash: head.flags.has_global_hash,
            table_offset: head.table_offset,
            table_size: head.table_size,
            schema_count: 0,
            entries: Vec::new(),
            needs_key: true,
            error_message: Some(
                "Archive TOC is encrypted (AES-256-GCM). Provide a 32-byte key.".into(),
            ),
        };
    }

    if let Err(e) = file.seek(SeekFrom::Start(head.table_offset)) {
        return ArchiveSnapshot {
            magic_str,
            struct_mode: head.flags.struct_mode,
            global_compress: head.flags.global_compress,
            global_encrypt: head.flags.global_encrypt,
            has_global_hash: head.flags.has_global_hash,
            table_offset: head.table_offset,
            table_size: head.table_size,
            schema_count: 0,
            entries: Vec::new(),
            needs_key: false,
            error_message: Some(format!("Seek error: {e}")),
        };
    }

    let mut slice = file.take(head.table_size);
    let table = match Table::read_with_global_ops(
        &mut slice,
        head.flags.has_global_hash,
        head.flags.struct_mode,
        head.flags.global_compress,
        head.flags.global_encrypt,
        head.global_nonce.as_ref(),
        cipher_key.as_ref(),
    ) {
        Ok(t) => t,
        Err(e) => {
            return ArchiveSnapshot {
                magic_str,
                struct_mode: head.flags.struct_mode,
                global_compress: head.flags.global_compress,
                global_encrypt: head.flags.global_encrypt,
                has_global_hash: head.flags.has_global_hash,
                table_offset: head.table_offset,
                table_size: head.table_size,
                schema_count: 0,
                entries: Vec::new(),
                needs_key: head.flags.global_encrypt,
                error_message: Some(format!(
                    "Failed to decode TOC (wrong key or corrupted): {e}"
                )),
            };
        }
    };

    let mut bf_reader = BinForge::open_mmap(path, cipher_key).ok();
    let mut keys: Vec<&String> = table.records.keys().collect();
    keys.sort();

    let mut needs_key = false;
    let mut entries = Vec::with_capacity(keys.len());

    for k in keys {
        let rec = &table.records[k];
        let encrypted = rec.mask.nonce.is_some();
        if encrypted && cipher_key.is_none() {
            needs_key = true;
        }

        let decoded_value = bf_reader
            .as_mut()
            .and_then(|bf| bf.get_value(k).ok())
            .map(|v| format_value_pretty(&v, 0));

        entries.push(ParsedEntryInfo {
            key: rec.key.clone(),
            val_type: rec.val_type,
            offset: rec.offset,
            stored_size: rec.mask.stored_size.unwrap_or(0),
            raw_size: rec.mask.raw_size,
            compressed: rec.mask.raw_size.is_some(),
            encrypted,
            hashed: rec.mask.sha256.is_some(),
            capacity: rec.mask.capacity,
            parent: rec.mask.parent.clone(),
            decoded_value,
        });
    }

    ArchiveSnapshot {
        magic_str,
        struct_mode: head.flags.struct_mode,
        global_compress: head.flags.global_compress,
        global_encrypt: head.flags.global_encrypt,
        has_global_hash: head.flags.has_global_hash,
        table_offset: head.table_offset,
        table_size: head.table_size,
        schema_count: table.schemas.len(),
        entries,
        needs_key,
        error_message: None,
    }
}

fn render_snapshot(snap: &ArchiveSnapshot, mode: ViewMode) -> String {
    let mut out = String::new();

    out.push_str("╭──────────────────────────────────────────────────────────────────────╮\n");
    out.push_str(&format!(
        "│  BinForge Archive Inspector  •  {:<37}│\n",
        mode.label()
    ));
    out.push_str("╰──────────────────────────────────────────────────────────────────────╯\n");

    if let Some(err) = &snap.error_message {
        out.push_str(&format!("\n! ERROR: {err}\n"));
    }
    if snap.needs_key {
        out.push_str(
            "! LOCKED: Encrypted entries detected. Provide 64-char hex key via --key or BINFORGE_KEY.\n",
        );
    }

    if mode == ViewMode::Table {
        out.push_str("\n[ HEADER ]\n");
        let headers = [
            "Magic",
            "Mode",
            "Compress",
            "Encrypt",
            "Hash",
            "TOC Offset",
            "TOC Size",
            "Records",
            "Schemas",
        ];
        let row = vec![
            snap.magic_str.clone(),
            if snap.struct_mode {
                "Struct".into()
            } else {
                "Map".into()
            },
            if snap.global_compress {
                "YES".into()
            } else {
                "no".into()
            },
            if snap.global_encrypt {
                "AES-GCM".into()
            } else {
                "no".into()
            },
            if snap.has_global_hash {
                "SHA-256".into()
            } else {
                "no".into()
            },
            format!("0x{:X} ({})", snap.table_offset, snap.table_offset),
            format!("{} B", snap.table_size),
            snap.entries.len().to_string(),
            snap.schema_count.to_string(),
        ];
        out.push_str(&draw_box_table(&headers, &[row]));
        out.push('\n');
    }

    out.push_str("\n[ DATA (KEY-VALUE) ]\n");
    if snap.entries.is_empty() {
        out.push_str("  (no records)\n");
    } else {
        for e in &snap.entries {
            let val_repr = e
                .decoded_value
                .as_deref()
                .unwrap_or("<ENCRYPTED: cipher key required>");
            out.push_str(&format!("{} = {}\n\n", e.key, val_repr));
        }
    }

    if mode == ViewMode::Table && !snap.entries.is_empty() {
        out.push_str("[ RECORDS TABLE ]\n");
        let headers = [
            "Key", "Type", "Offset", "Stored", "Raw", "Comp", "Enc", "Hash", "Cap", "Parent",
        ];
        let rows: Vec<Vec<String>> = snap
            .entries
            .iter()
            .map(|e| {
                vec![
                    e.key.clone(),
                    e.val_type.to_string(),
                    format!("0x{:X}", e.offset),
                    format!("{} B", e.stored_size),
                    e.raw_size
                        .map(|v| format!("{v} B"))
                        .unwrap_or_else(|| "-".into()),
                    if e.compressed {
                        "YES".into()
                    } else {
                        "-".into()
                    },
                    if e.encrypted {
                        "YES".into()
                    } else {
                        "-".into()
                    },
                    if e.hashed { "YES".into() } else { "-".into() },
                    e.capacity
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "-".into()),
                    e.parent.clone().unwrap_or_else(|| "-".into()),
                ]
            })
            .collect();
        out.push_str(&draw_box_table(&headers, &rows));
        out.push('\n');
    }

    out
}

fn parse_snapshot_from_view_text(text: &str) -> Option<ArchiveSnapshot> {
    let mut entries = Vec::new();
    let mut in_kv = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed == "[ DATA (KEY-VALUE) ]" {
            in_kv = true;
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') && trimmed != "[ DATA (KEY-VALUE) ]" {
            in_kv = false;
            continue;
        }
        if in_kv
            && !line.starts_with(' ')
            && !line.starts_with('}')
            && !line.starts_with(']')
            && !trimmed.is_empty()
            && !trimmed.starts_with('!')
            && let Some((k, v)) = trimmed.split_once(" = ")
        {
            entries.push(ParsedEntryInfo {
                key: k.to_string(),
                val_type: ValueType::Str,
                offset: 0,
                stored_size: 0,
                raw_size: None,
                compressed: false,
                encrypted: v.starts_with("<ENCRYPTED"),
                hashed: false,
                capacity: None,
                parent: None,
                decoded_value: Some(v.to_string()),
            });
        }
    }

    if entries.is_empty() {
        return None;
    }

    Some(ArchiveSnapshot {
        magic_str: "BFRG".into(),
        struct_mode: false,
        global_compress: false,
        global_encrypt: false,
        has_global_hash: false,
        table_offset: 0,
        table_size: 0,
        schema_count: 0,
        entries,
        needs_key: false,
        error_message: None,
    })
}

#[tower_lsp::async_trait]
impl LanguageServer for Backend {
    async fn initialize(&self, params: InitializeParams) -> RpcResult<InitializeResult> {
        let mut st = self.state.write().await;

        if let Ok(env_key) = std::env::var("BINFORGE_KEY") {
            st.default_key = parse_key_string(&env_key);
        }

        if let Some(opts) = params.initialization_options {
            if let Some(k) = opts.get("cipher_key").and_then(|v| v.as_str())
                && let Some(parsed) = parse_key_string(k)
            {
                st.default_key = Some(parsed);
            }
            if let Some(m) = opts.get("default_mode").and_then(|v| v.as_str())
                && m.eq_ignore_ascii_case("table")
            {
                st.mode = ViewMode::Table;
            }
        }

        Ok(InitializeResult {
            capabilities: ServerCapabilities {
                text_document_sync: Some(TextDocumentSyncCapability::Kind(
                    TextDocumentSyncKind::FULL,
                )),
                document_symbol_provider: Some(OneOf::Left(true)),
                code_lens_provider: Some(CodeLensOptions {
                    resolve_provider: Some(false),
                }),
                hover_provider: Some(HoverProviderCapability::Simple(true)),
                execute_command_provider: Some(ExecuteCommandOptions {
                    commands: vec![
                        "binforge.toggleMode".to_string(),
                        "binforge.setCipherKey".to_string(),
                        "binforge.inspect".to_string(),
                    ],
                    work_done_progress_options: Default::default(),
                }),
                ..Default::default()
            },
            server_info: Some(ServerInfo {
                name: "binforge-lsp".to_string(),
                version: Some(env!("CARGO_PKG_VERSION").to_string()),
            }),
        })
    }

    async fn initialized(&self, _: InitializedParams) {
        self.client
            .log_message(MessageType::INFO, "binforge-lsp initialized")
            .await;
    }

    async fn shutdown(&self) -> RpcResult<()> {
        Ok(())
    }

    async fn did_open(&self, params: DidOpenTextDocumentParams) {
        let uri = params.text_document.uri;
        let text = params.text_document.text;

        let snap = if let Some(parsed) = parse_snapshot_from_view_text(&text) {
            parsed
        } else if let Ok(path) = uri.to_file_path() {
            let key = {
                let st = self.state.read().await;
                st.file_keys.get(&uri).copied().or(st.default_key)
            };
            inspect_archive(&path, key)
        } else {
            return;
        };

        let mut st = self.state.write().await;
        st.snapshots.insert(uri, snap);
    }

    async fn did_change(&self, params: DidChangeTextDocumentParams) {
        let uri = params.text_document.uri;
        if let Some(change) = params.content_changes.into_iter().last()
            && let Some(parsed) = parse_snapshot_from_view_text(&change.text)
        {
            let mut st = self.state.write().await;
            st.snapshots.insert(uri, parsed);
        }
    }

    async fn document_symbol(
        &self,
        params: DocumentSymbolParams,
    ) -> RpcResult<Option<DocumentSymbolResponse>> {
        let st = self.state.read().await;
        let Some(snap) = st.snapshots.get(&params.text_document.uri) else {
            return Ok(None);
        };

        let symbols: Vec<SymbolInformation> = snap
            .entries
            .iter()
            .enumerate()
            .map(|(idx, e)| {
                let kind = match e.val_type {
                    ValueType::Struct => SymbolKind::STRUCT,
                    ValueType::File => SymbolKind::FILE,
                    ValueType::Dir => SymbolKind::NAMESPACE,
                    ValueType::Map => SymbolKind::OBJECT,
                    ValueType::Array | ValueType::DynamicArray => SymbolKind::ARRAY,
                    _ => SymbolKind::KEY,
                };
                #[allow(deprecated)]
                SymbolInformation {
                    name: format!(
                        "{} = {}",
                        e.key,
                        e.decoded_value.as_deref().unwrap_or("<encrypted>")
                    ),
                    kind,
                    tags: None,
                    deprecated: None,
                    location: Location {
                        uri: params.text_document.uri.clone(),
                        range: Range::new(
                            Position::new(idx as u32, 0),
                            Position::new(idx as u32, 0),
                        ),
                    },
                    container_name: Some(format!("BinForge [{}]", snap.magic_str)),
                }
            })
            .collect();

        Ok(Some(DocumentSymbolResponse::Flat(symbols)))
    }

    async fn code_lens(&self, params: CodeLensParams) -> RpcResult<Option<Vec<CodeLens>>> {
        let st = self.state.read().await;
        let Some(snap) = st.snapshots.get(&params.text_document.uri) else {
            return Ok(None);
        };

        let lenses = vec![CodeLens {
            range: Range::new(Position::new(0, 0), Position::new(0, 0)),
            command: Some(Command {
                title: format!(
                    "BinForge Inspector | Records: {} | Press Ctrl+Shift+O to search keys",
                    snap.entries.len()
                ),
                command: "binforge.inspect".to_string(),
                arguments: Some(vec![JsonValue::String(
                    params.text_document.uri.to_string(),
                )]),
            }),
            data: None,
        }];

        Ok(Some(lenses))
    }

    async fn hover(&self, params: HoverParams) -> RpcResult<Option<Hover>> {
        let st = self.state.read().await;
        let Some(snap) = st
            .snapshots
            .get(&params.text_document_position_params.text_document.uri)
        else {
            return Ok(None);
        };

        let line_idx = params.text_document_position_params.position.line as usize;
        if let Some(entry) = snap.entries.get(line_idx) {
            return Ok(Some(Hover {
                contents: HoverContents::Markup(MarkupContent {
                    kind: MarkupKind::Markdown,
                    value: format!(
                        "**Key:** `{}`\n\n**Value:** `{}`",
                        entry.key,
                        entry.decoded_value.as_deref().unwrap_or("<encrypted>")
                    ),
                }),
                range: None,
            }));
        }

        Ok(None)
    }

    async fn execute_command(&self, params: ExecuteCommandParams) -> RpcResult<Option<JsonValue>> {
        match params.command.as_str() {
            "binforge.toggleMode" => {
                let mut st = self.state.write().await;
                st.mode = st.mode.toggle();
                let new_mode = st.mode;
                let _ = self.client.code_lens_refresh().await;
                Ok(Some(JsonValue::String(new_mode.label().to_string())))
            }
            "binforge.setCipherKey" => {
                let key_arg = params.arguments.get(1).and_then(|v| v.as_str());
                let Some(raw_key) = key_arg else {
                    return Ok(None);
                };
                let Some(parsed_key) = parse_key_string(raw_key) else {
                    return Ok(None);
                };
                let mut st = self.state.write().await;
                st.default_key = Some(parsed_key);
                Ok(Some(JsonValue::Bool(true)))
            }
            "binforge.inspect" => {
                let st = self.state.read().await;
                if let Some(uri_str) = params.arguments.first().and_then(|v| v.as_str())
                    && let Ok(uri) = Url::parse(uri_str)
                    && let Some(snap) = st.snapshots.get(&uri)
                {
                    let rendered = render_snapshot(snap, st.mode);
                    return Ok(Some(JsonValue::String(rendered)));
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    // CLI mode: binforge-lsp inspect [file | --pick] [--mode kv|table] [--key <hex>] [--ask-key] [--out <file>] [--open]
    if args.get(1).map(|s| s.as_str()) == Some("inspect") {
        let mut target_arg: Option<String> = None;
        let mut mode = ViewMode::Kv;
        let mut cipher_key = std::env::var("BINFORGE_KEY")
            .ok()
            .and_then(|k| parse_key_string(&k));
        let mut out_path: Option<String> = None;
        let mut open_in_zed = false;
        let mut ask_key = false;

        let mut i = 2;
        while i < args.len() {
            match args[i].as_str() {
                "--pick" => i += 1,
                "--mode" if i + 1 < args.len() => {
                    mode = if args[i + 1].eq_ignore_ascii_case("table") {
                        ViewMode::Table
                    } else {
                        ViewMode::Kv
                    };
                    i += 2;
                }
                "--key" if i + 1 < args.len() => {
                    cipher_key = parse_key_string(&args[i + 1]);
                    i += 2;
                }
                "--ask-key" => {
                    ask_key = true;
                    i += 1;
                }
                "--out" if i + 1 < args.len() => {
                    out_path = Some(args[i + 1].clone());
                    i += 2;
                }
                "--open" => {
                    open_in_zed = true;
                    i += 1;
                }
                other if !other.starts_with('-') && target_arg.is_none() => {
                    target_arg = Some(other.to_string());
                    i += 1;
                }
                _ => i += 1,
            }
        }

        let src: PathBuf = if let Some(f) = target_arg {
            PathBuf::from(f)
        } else {
            let mut found: Vec<PathBuf> = std::fs::read_dir(".")
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_file() && is_binforge_candidate(p))
                .collect();
            found.sort();

            if found.is_empty() {
                eprintln!("No BinForge (.bfrg or BFRG magic) files found in current directory.");
                std::process::exit(1);
            }

            if found.len() == 1 {
                found.remove(0)
            } else {
                println!("Select BinForge archive:");
                for (idx, p) in found.iter().enumerate() {
                    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("?");
                    println!("  [{}] {}", idx + 1, name);
                }
                print!("Enter number (1-{}): ", found.len());
                let _ = std::io::stdout().flush();

                let mut input = String::new();
                std::io::stdin().read_line(&mut input).unwrap_or(0);
                let choice: usize = input.trim().parse().unwrap_or(0);
                if choice == 0 || choice > found.len() {
                    eprintln!("Invalid selection.");
                    std::process::exit(1);
                }
                found.remove(choice - 1)
            }
        };

        if ask_key {
            print!("Enter 64-char hex cipher key (or press Enter to skip): ");
            let _ = std::io::stdout().flush();
            let mut key_input = String::new();
            std::io::stdin().read_line(&mut key_input).unwrap_or(0);
            if let Some(parsed) = parse_key_string(&key_input) {
                cipher_key = Some(parsed);
            }
        }

        let snap = inspect_archive(&src, cipher_key);
        let rendered = render_snapshot(&snap, mode);

        let target_file: PathBuf = if let Some(out) = out_path {
            PathBuf::from(out)
        } else if open_in_zed {
            let fname = src
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("archive.bfrg");
            std::env::temp_dir().join(format!("{fname}.bfrg-view"))
        } else {
            print!("{rendered}");
            return;
        };

        if let Err(e) = std::fs::write(&target_file, &rendered) {
            eprintln!("Failed to write {}: {e}", target_file.display());
            std::process::exit(1);
        }

        if open_in_zed {
            let target_str = target_file.to_string_lossy().to_string();
            let _ = std::process::Command::new("zed.exe")
                .args(["--add", &target_str])
                .spawn()
                .or_else(|_| {
                    std::process::Command::new("cmd")
                        .args(["/C", "zed", "--add", &target_str])
                        .spawn()
                });
        }
        return;
    }

    let stdin = tokio::io::stdin();
    let stdout = tokio::io::stdout();

    let (service, socket) = LspService::new(|client| Backend {
        client,
        state: Arc::new(RwLock::new(ServerState::default())),
    });
    Server::new(stdin, stdout, socket).serve(service).await;
}
