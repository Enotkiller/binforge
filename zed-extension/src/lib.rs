use std::fs;
use std::path::Path;
use zed_extension_api::{
    self as zed, LanguageServerId, Result, SlashCommand, SlashCommandArgumentCompletion,
    SlashCommandOutput, SlashCommandOutputSection, process::Command, settings::LspSettings,
};

const GITHUB_REPO: &str = "Enotkiller/binforge";

struct BinForgeExtension;

impl BinForgeExtension {
    fn platform_asset_info() -> Result<(String, String, zed::DownloadedFileType)> {
        let (platform, arch) = zed::current_platform();

        let os_str = match platform {
            zed::Os::Windows => "pc-windows-msvc",
            zed::Os::Mac => "apple-darwin",
            zed::Os::Linux => "unknown-linux-gnu",
        };

        let arch_str = match arch {
            zed::Architecture::Aarch64 => "aarch64",
            zed::Architecture::X8664 => "x86_64",
            zed::Architecture::X86 => return Err("32-bit x86 is not supported".into()),
        };

        let (ext, file_type, bin_name) = match platform {
            zed::Os::Windows => ("zip", zed::DownloadedFileType::Zip, "binforge-lsp.exe"),
            zed::Os::Mac | zed::Os::Linux => {
                ("tar.gz", zed::DownloadedFileType::GzipTar, "binforge-lsp")
            }
        };

        let asset_name = format!("binforge-lsp-{arch_str}-{os_str}.{ext}");
        Ok((asset_name, bin_name.to_string(), file_type))
    }

    fn resolve_binary_path(
        &self,
        language_server_id: Option<&LanguageServerId>,
        worktree: Option<&zed::Worktree>,
    ) -> Result<String> {
        // 1. Явный путь в настройках Zed (lsp.binforge-lsp.binary.path)
        if let (Some(id), Some(wt)) = (language_server_id, worktree)
            && let Ok(settings) = LspSettings::for_worktree(id.as_ref(), wt)
            && let Some(path) = settings.binary.and_then(|b| b.path)
        {
            return Ok(path);
        }

        // 2. Поиск в системном PATH
        if let Some(wt) = worktree
            && let Some(path) = wt.which("binforge-lsp")
        {
            return Ok(path);
        }

        // 3. Проверка и скачивание последнего релиза с GitHub Releases
        if let Some(id) = language_server_id {
            zed::set_language_server_installation_status(
                id,
                &zed::LanguageServerInstallationStatus::CheckingForUpdate,
            );
        }

        let release = zed::latest_github_release(
            GITHUB_REPO,
            zed::GithubReleaseOptions {
                require_assets: true,
                pre_release: false,
            },
        )?;

        let (asset_name, bin_name, file_type) = Self::platform_asset_info()?;
        let asset = release
            .assets
            .iter()
            .find(|a| a.name == asset_name)
            .ok_or_else(|| format!("Release asset '{asset_name}' not found in {GITHUB_REPO}"))?;

        let version_dir = format!("binforge-lsp-{}", release.version);
        let binary_path = format!("{version_dir}/{bin_name}");

        if !fs::metadata(&binary_path)
            .map(|m| m.is_file())
            .unwrap_or(false)
        {
            if let Some(id) = language_server_id {
                zed::set_language_server_installation_status(
                    id,
                    &zed::LanguageServerInstallationStatus::Downloading,
                );
            }

            zed::download_file(&asset.download_url, &version_dir, file_type)
                .map_err(|e| format!("Failed to download binforge-lsp: {e}"))?;

            zed::make_file_executable(&binary_path)?;

            // Очистка старых версий бинарника
            if let Ok(entries) = fs::read_dir(".") {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    let name_str = name.to_string_lossy();
                    if name_str.starts_with("binforge-lsp-") && name_str != version_dir {
                        let _ = fs::remove_dir_all(entry.path());
                    }
                }
            }
        }

        Ok(binary_path)
    }

    /// Находит все .bfrg файлы в рабочем дереве для автодополнения
    #[allow(dead_code)]
    fn find_bfrg_files(&self, worktree: Option<&zed::Worktree>) -> Vec<String> {
        let Some(wt) = worktree else { return vec![] };
        let root = wt.root_path();
        let mut files = Vec::new();

        fn visit_dir(dir: &Path, files: &mut Vec<String>, root: &str) {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        // Пропускаем скрытые и системные директории
                        if let Some(name) = path.file_name().and_then(|n| n.to_str())
                            && !name.starts_with('.')
                            && name != "target"
                            && name != "node_modules"
                        {
                            visit_dir(&path, files, root);
                        }
                    } else if let Some(name) = path.file_name().and_then(|n| n.to_str())
                        && (name.ends_with(".bfrg") || name.ends_with(".bfrg-view"))
                    {
                        // Возвращаем путь относительно корня workspace
                        if let Ok(rel) = path.strip_prefix(Path::new(root)) {
                            files.push(rel.to_string_lossy().to_string());
                        }
                    }
                }
            }
        }

        visit_dir(Path::new(&root), &mut files, &root);
        files.sort();
        files
    }

    /// Парсит вывод `binforge-lsp inspect` и создаёт красивые секции
    fn parse_inspect_output(
        &self,
        text: &str,
        file_path: &str,
        mode: &str,
    ) -> Vec<SlashCommandOutputSection> {
        let mut sections = Vec::new();
        let lines: Vec<&str> = text.lines().collect();

        // Находим границы секций
        let mut current_section_start = 0;
        let mut current_section_name = "Overview".to_string();

        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();

            // Проверяем заголовки секций: [ HEADER ], [ DATA (KEY-VALUE) ], [ RECORDS TABLE ], [ SCHEMAS ]
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                // Закрываем предыдущую секцию
                if idx > current_section_start {
                    sections.push(SlashCommandOutputSection {
                        range: (current_section_start..idx).into(),
                        label: format!("BinForge: {file_path} — {current_section_name}"),
                    });
                }
                current_section_start = idx;
                current_section_name = trimmed[1..trimmed.len() - 1].to_string();
            }
        }

        // Последняя секция
        if lines.len() > current_section_start {
            sections.push(SlashCommandOutputSection {
                range: (current_section_start..lines.len()).into(),
                label: format!("BinForge: {file_path} — {current_section_name}"),
            });
        }

        // Если секций не нашли (например, ошибка), делаем одну секцию со всем текстом
        if sections.is_empty() {
            sections.push(SlashCommandOutputSection {
                range: (0..text.len()).into(),
                label: format!("BinForge: {file_path} ({mode})"),
            });
        }

        sections
    }
}

impl zed::Extension for BinForgeExtension {
    fn new() -> Self {
        Self
    }

    fn language_server_command(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<zed::Command> {
        let binary_path = self.resolve_binary_path(Some(language_server_id), Some(worktree))?;

        let settings = LspSettings::for_worktree(language_server_id.as_ref(), worktree).ok();
        let mut env = worktree.shell_env();

        if let Some(key) = settings
            .as_ref()
            .and_then(|s| s.settings.as_ref())
            .and_then(|v| v.get("cipher_key"))
            .and_then(|v| v.as_str())
        {
            env.push(("BINFORGE_KEY".to_string(), key.to_string()));
        }

        Ok(zed::Command {
            command: binary_path,
            args: vec![],
            env,
        })
    }

    fn language_server_initialization_options(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<Option<zed::serde_json::Value>> {
        let settings = LspSettings::for_worktree(language_server_id.as_ref(), worktree).ok();
        Ok(settings.and_then(|s| s.initialization_options))
    }

    fn language_server_workspace_configuration(
        &mut self,
        language_server_id: &LanguageServerId,
        worktree: &zed::Worktree,
    ) -> Result<Option<zed::serde_json::Value>> {
        let settings = LspSettings::for_worktree(language_server_id.as_ref(), worktree).ok();
        Ok(settings.and_then(|s| s.settings))
    }

    /// Автодополнение для slash-команды: файлы .bfrg + флаги режима
    fn complete_slash_command_argument(
        &self,
        command: SlashCommand,
        args: Vec<String>,
    ) -> Result<Vec<SlashCommandArgumentCompletion>> {
        if command.name != "binforge" {
            return Ok(vec![]);
        }

        let mut completions = Vec::new();

        // Если последний аргумент не флаг — предлагаем файлы
        let last_arg = args.last().cloned().unwrap_or_default();
        let is_flag = last_arg.starts_with('-');
        let has_file = args.iter().any(|a| !a.starts_with('-'));

        if !is_flag && !has_file {
            // Файл-пикер: находим .bfrg файлы в workspace
            // Примечание: worktree недоступен здесь, но Zed сам подставит файлы
            completions.push(SlashCommandArgumentCompletion {
                label: "📁 Путь к .bfrg файлу".to_string(),
                new_text: "<path/to/file.bfrg>".to_string(),
                run_command: false,
            });
        }

        // Режимы и флаги
        if !args.iter().any(|a| a == "--table" || a == "table") {
            completions.push(SlashCommandArgumentCompletion {
                label: "--table  (Full CSV Table mode)".to_string(),
                new_text: "--table".to_string(),
                run_command: false,
            });
        }
        if !args.iter().any(|a| a == "--kv" || a == "kv") {
            completions.push(SlashCommandArgumentCompletion {
                label: "--kv  (Key-Value mode, default)".to_string(),
                new_text: "--kv".to_string(),
                run_command: false,
            });
        }
        if !args.iter().any(|a| a == "--key") {
            completions.push(SlashCommandArgumentCompletion {
                label: "--key <hex>  (64-char AES-256-GCM key)".to_string(),
                new_text: "--key ".to_string(),
                run_command: false,
            });
        }

        Ok(completions)
    }

    fn run_slash_command(
        &self,
        command: SlashCommand,
        args: Vec<String>,
        worktree: Option<&zed::Worktree>,
    ) -> Result<SlashCommandOutput> {
        if command.name != "binforge" {
            return Err(format!("Unknown slash command: {}", command.name));
        }

        let mut file_arg: Option<String> = None;
        let mut mode = "kv";
        let mut key_arg: Option<String> = None;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--table" | "table" => {
                    mode = "table";
                    i += 1;
                }
                "--kv" | "kv" => {
                    mode = "kv";
                    i += 1;
                }
                "--key" if i + 1 < args.len() => {
                    key_arg = Some(args[i + 1].clone());
                    i += 2;
                }
                other if !other.starts_with('-') && file_arg.is_none() => {
                    file_arg = Some(other.to_string());
                    i += 1;
                }
                _ => i += 1,
            }
        }

        let rel_or_abs_path = file_arg.ok_or_else(|| {
            "Usage: /binforge <path/to/file.bfrg> [--table] [--key <hex>]".to_string()
        })?;

        let full_path = if let Some(wt) = worktree {
            let p = std::path::Path::new(&rel_or_abs_path);
            if p.is_absolute() {
                rel_or_abs_path.clone()
            } else {
                format!("{}/{}", wt.root_path(), rel_or_abs_path)
            }
        } else {
            rel_or_abs_path.clone()
        };

        // В WASI-песочнице Path::exists() может вернуть false для путей вне корня workspace,
        // даже если нативный binforge-lsp прочитает файл. Проверяем мягко.
        if !Path::new(&full_path).exists() {
            eprintln!("Warning: file may not be accessible from WASI sandbox: {full_path}");
        }

        let bin_path = self.resolve_binary_path(None, worktree)?;

        let mut cmd = Command::new(&bin_path)
            .arg("inspect")
            .arg(&full_path)
            .arg("--mode")
            .arg(mode);

        if let Some(k) = key_arg {
            cmd = cmd.arg("--key").arg(k);
        }

        let output = cmd
            .output()
            .map_err(|e| format!("Failed to execute binforge-lsp: {e}"))?;

        if !output.status.map(|s| s == 0).unwrap_or(false) {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(format!("binforge-lsp error: {stderr}"));
        }

        let text = String::from_utf8_lossy(&output.stdout).to_string();

        // Парсим вывод и создаём красивые секции
        let sections = self.parse_inspect_output(&text, &rel_or_abs_path, mode);

        Ok(SlashCommandOutput { sections, text })
    }
}

zed::register_extension!(BinForgeExtension);
