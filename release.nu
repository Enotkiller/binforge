#!/usr/bin/env nu

def main [
    new_version: string, # Новая версия (например: 1.0.0 или v1.0.0)
    --message (-m): string = "", # Опциональное сообщение коммита
    --dry-run # Проверить без коммита и git push
] {
    let ver = ($new_version | str trim --left --char 'v')

    let files = [
        "Cargo.toml"
        "core/Cargo.toml"
        "derive/Cargo.toml"
        "lsp/Cargo.toml"
        "python/Cargo.toml"
        "python/pyproject.toml"
        "zed-extension/Cargo.toml"
        "zed-extension/extension.toml"
        "README.md"
    ] | where { $in | path exists }

    if ($files | is-empty) {
        error make { msg: "Манифесты не найдены. Запускай скрипт из корня репозитория." }
    }

    let source_file = if ("core/Cargo.toml" | path exists) {
        "core/Cargo.toml"
    } else if ("lsp/Cargo.toml" | path exists) {
        "lsp/Cargo.toml"
    } else {
        $files | first
    }
    let old_version = (open $source_file | get package.version)

    if $old_version == $ver {
        print $"Версия уже установлена в ($ver)."
        return
    }

    print $"Обновление версии: ($old_version) -> ($ver)"

    let escaped_old = ($old_version | str replace --all "." "\\.")

    for f in $files {
        let raw = (open --raw $f)
        let updated = if ($f == "README.md") {
            $raw
            | str replace --all --regex ('binforge = "' + $escaped_old + '"') $'binforge = "($ver)"'
            | str replace --all --regex ('v' + $escaped_old + '\b') $'v($ver)'
        } else if ($f == "zed-extension/extension.toml") {
            $raw
            | str replace --all --regex ('(?m)^(\s*version\s*=\s*)"' + $escaped_old + '"') $'${1}"($ver)"'
        } else {
            $raw
            | str replace --all --regex ('(?m)^(\s*version\s*=\s*)"' + $escaped_old + '"') $'${1}"($ver)"'
            | str replace --all --regex ('(binforge(-derive|-lsp)?\s*=\s*\{[^}]*version\s*=\s*)"' + $escaped_old + '"') $'${1}"($ver)"'
            | str replace --all --regex ('(?m)^(\s*binforge(-derive|-lsp)?\s*=\s*)"' + $escaped_old + '"') $'${1}"($ver)"'
        }
        $updated | save -f $f
        print $"  [OK] ($f)"
    }

    print "Обновление Cargo.lock..."
    cargo update --workspace

    if ("zed-extension/Cargo.toml" | path exists) {
        print "Обновление zed-extension/Cargo.lock..."
        cargo update --manifest-path zed-extension/Cargo.toml
    }

    if ("python/uv.lock" | path exists) {
        print "Обновление python/uv.lock..."
        do { cd python; uv lock }
    }

    if $dry_run {
        print $"Dry-run завершён. Файлы обновлены до ($ver), git push пропущен."
        return
    }

    let commit_msg = if ($message | is-empty) {
        $"chore: bump version to v($ver)"
    } else {
        $message
    }

    let tag_name = $"v($ver)"
    let branch = (git rev-parse --abbrev-ref HEAD | str trim)

    git add .
    git commit -m $commit_msg
    git tag -a $tag_name -m $commit_msg
    git push origin $branch $tag_name

    print $"Релиз ($tag_name) успешно отправлен в ветку ($branch)!"
}
