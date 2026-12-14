use std::fs;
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
        if let (Some(id), Some(wt)) = (language_server_id, worktree) {
            if let Ok(settings) = LspSettings::for_worktree(id.as_ref(), wt) {
                if let Some(path) = settings.binary.and_then(|b| b.path) {
                    return Ok(path);
                }
            }
        }

        // 2. Поиск в системном PATH
        if let Some(wt) = worktree {
            if let Some(path) = wt.which("binforge-lsp") {
                return Ok(path);
            }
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

    fn complete_slash_command_argument(
        &self,
        command: SlashCommand,
        _args: Vec<String>,
    ) -> Result<Vec<SlashCommandArgumentCompletion>> {
        if command.name != "binforge" {
            return Ok(vec![]);
        }

        Ok(vec![
            SlashCommandArgumentCompletion {
                label: "config.bfrg (Mode 1: Key-Value)".to_string(),
                new_text: "config.bfrg".to_string(),
                run_command: false,
            },
            SlashCommandArgumentCompletion {
                label: "config.bfrg --table (Mode 2: Full CSV Table)".to_string(),
                new_text: "config.bfrg --table".to_string(),
                run_command: false,
            },
        ])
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
        let section_label = format!("BinForge: {rel_or_abs_path} ({mode})");

        Ok(SlashCommandOutput {
            sections: vec![SlashCommandOutputSection {
                range: (0..text.len()).into(),
                label: section_label,
            }],
            text,
        })
    }
}

zed::register_extension!(BinForgeExtension);
