#!/usr/bin/env nu

def main [
    new_version: string, # Новая версия (например: 1.0.0 или v1.0.0)
    --message (-m): string = "", # Опциональное сообщение коммита
    --dry-run, # Проверить без коммита и git push
    --commit-only # Пропустить обновление файлов и сразу закоммитить/запушить тег
] {
    let ver = ($new_version | str trim --left --char 'v')
    let tag_name = $"v($ver)"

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
    let tag_exists = ((git tag -l $tag_name | str trim) == $tag_name)
    let branch = (git rev-parse --abbrev-ref HEAD | str trim)

    if $old_version == $ver and $tag_exists and not $commit_only {
        print $"Версия ($ver) и тег ($tag_name) уже существуют."
        let answer = (input $"Закоммитить текущие изменения и принудительно переставить тег ($tag_name) в ($branch)? [y/N]: " | str trim | str downcase)

        if $answer not-in ["y", "yes", "д", "да"] {
            print "Отменено."
            return
        }

        if $dry_run {
            print $"Dry-run: перестановка тега ($tag_name) и git push -f пропущены."
            return
        }

        let commit_msg = if ($message | is-empty) {
            $"chore: re-release ($tag_name)"
        } else {
            $message
        }
        let tag_msg = $"chore: bump version to ($tag_name)"

        git add .
        if not ((git diff --cached --quiet | complete).exit_code == 0) {
            git commit -m $commit_msg
        }

        git tag -f -a $tag_name -m $tag_msg
        git push origin $branch
        git push -f origin $tag_name

        print $"Тег ($tag_name) успешно переставлен и отправлен в ($branch)!"
        return
    }

    if $commit_only and $old_version != $ver {
        error make { msg: $"Флаг --commit-only требует, чтобы в манифестах уже стояла версия ($ver) (сейчас ($old_version))." }
    }

    if $old_version != $ver and not $commit_only {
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
    } else {
        print $"Файлы уже обновлены до ($ver), переходим к подготовке релиза ($tag_name)..."
    }

    if $dry_run {
        print $"Dry-run завершён. Файлы обновлены до ($ver), git commit/tag/push пропущены."
        return
    }

    let commit_msg = if ($message | is-empty) {
        $"chore: bump version to ($tag_name)"
    } else {
        $message
    }

    git add .
    if not ((git diff --cached --quiet | complete).exit_code == 0) {
        git commit -m $commit_msg
    }

    if not $tag_exists {
        git tag -a $tag_name -m $commit_msg
    }

    git push origin $branch $tag_name

    print $"Релиз ($tag_name) успешно отправлен в ветку ($branch)!"
}
