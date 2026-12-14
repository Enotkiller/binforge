use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp::jsonrpc::Result as RpcResult;
use tower_lsp::lsp_types::*;
use tower_lsp::{Client, LanguageServer, LspService, Server};

use crate::inspector::{
    inspect_archive, parse_key_string, parse_snapshot_from_view_text, render_snapshot,
};
use crate::types::{ArchiveSnapshot, ServerState, ViewMode};

pub struct Backend {
    pub client: Client,
    pub state: Arc<RwLock<ServerState>>,
}

/// Computes exact `(start_line, end_line)` 0-based line ranges in the rendered `.bfrg-view`
/// for every entry in `snap`, accounting for multi-line values (`Struct`, `Map`, `Array`),
/// optional error/lock banners, and `[ HEADER ]` table blocks in `ViewMode::Table`.
fn entry_line_ranges(snap: &ArchiveSnapshot, mode: ViewMode) -> Vec<(u32, u32)> {
    // 3 lines banner + "\n[ DATA (KEY-VALUE) ]\n" (2 lines) = 5 lines base
    let mut line: u32 = 5;

    if snap.error_message.is_some() {
        line += 2; // "\n! ERROR: ...\n"
    }
    if snap.needs_key {
        line += 1; // "! LOCKED: ...\n"
    }
    if mode == ViewMode::Table {
        // "\n[ HEADER ]\n" (2) + box table with 1 data row (5 lines) + "\n" (1) = 8 lines
        line += 8;
    }

    let mut ranges = Vec::with_capacity(snap.entries.len());
    for e in &snap.entries {
        let val_repr = e
            .decoded_value
            .as_deref()
            .unwrap_or("<ENCRYPTED: cipher key required>");
        // `format!("{} = {}\n\n", e.key, val_repr)`
        let newline_count = val_repr.bytes().filter(|&b| b == b'\n').count() as u32;
        let start_line = line;
        let end_line = line + newline_count;
        ranges.push((start_line, end_line));
        // Advance past the value lines + trailing blank line
        line = end_line + 2;
    }

    ranges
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

        let ranges = entry_line_ranges(snap, st.mode);
        let symbols: Vec<SymbolInformation> = snap
            .entries
            .iter()
            .zip(ranges)
            .map(|(e, (start_line, end_line))| {
                let kind = match e.val_type {
                    binforge::ValueType::Struct => SymbolKind::STRUCT,
                    binforge::ValueType::File => SymbolKind::FILE,
                    binforge::ValueType::Dir => SymbolKind::NAMESPACE,
                    binforge::ValueType::Map => SymbolKind::OBJECT,
                    binforge::ValueType::Array | binforge::ValueType::DynamicArray => {
                        SymbolKind::ARRAY
                    }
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
                            Position::new(start_line, 0),
                            Position::new(end_line, u32::MAX),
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
                arguments: Some(vec![serde_json::Value::String(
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

        let line = params.text_document_position_params.position.line;
        let ranges = entry_line_ranges(snap, st.mode);

        let entry_idx = ranges
            .binary_search_by(|&(start, end)| {
                if line < start {
                    std::cmp::Ordering::Greater
                } else if line > end {
                    std::cmp::Ordering::Less
                } else {
                    std::cmp::Ordering::Equal
                }
            })
            .ok();

        if let Some(idx) = entry_idx
            && let Some(entry) = snap.entries.get(idx)
        {
            let (start, end) = ranges[idx];
            return Ok(Some(Hover {
                contents: HoverContents::Markup(MarkupContent {
                    kind: MarkupKind::Markdown,
                    value: format!(
                        "**Key:** `{}`\n\n**Value:** `{}`",
                        entry.key,
                        entry.decoded_value.as_deref().unwrap_or("<encrypted>")
                    ),
                }),
                range: Some(Range::new(
                    Position::new(start, 0),
                    Position::new(end, u32::MAX),
                )),
            }));
        }

        Ok(None)
    }

    async fn execute_command(
        &self,
        params: ExecuteCommandParams,
    ) -> RpcResult<Option<serde_json::Value>> {
        match params.command.as_str() {
            "binforge.toggleMode" => {
                let mut st = self.state.write().await;
                st.mode = st.mode.toggle();
                let new_mode = st.mode;
                let _ = self.client.code_lens_refresh().await;
                Ok(Some(serde_json::Value::String(
                    new_mode.label().to_string(),
                )))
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
                Ok(Some(serde_json::Value::Bool(true)))
            }
            "binforge.inspect" => {
                let st = self.state.read().await;
                if let Some(uri_str) = params.arguments.first().and_then(|v| v.as_str())
                    && let Ok(uri) = Url::parse(uri_str)
                    && let Some(snap) = st.snapshots.get(&uri)
                {
                    let rendered = render_snapshot(snap, st.mode);
                    return Ok(Some(serde_json::Value::String(rendered)));
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

impl Backend {
    pub async fn run() {
        let stdin = tokio::io::stdin();
        let stdout = tokio::io::stdout();

        let (service, socket) = LspService::new(|client| Backend {
            client,
            state: Arc::new(RwLock::new(ServerState::default())),
        });
        Server::new(stdin, stdout, socket).serve(service).await;
    }
}
