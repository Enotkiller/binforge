use std::sync::Arc;
use tokio::sync::RwLock;
use tower_lsp::jsonrpc::Result as RpcResult;
use tower_lsp::lsp_types::*;
use tower_lsp::{Client, LanguageServer, LspService, Server};

use crate::inspector::{
    inspect_archive, parse_key_string, parse_snapshot_from_view_text, render_snapshot,
};
use crate::types::{ServerState, ViewMode};

pub struct Backend {
    pub client: Client,
    pub state: Arc<RwLock<ServerState>>,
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
