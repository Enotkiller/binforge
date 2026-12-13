#!/usr/bin/env nu

def main [
    new_version: string, # Новая версия (например: 0.1.0-alpha.6 или v0.1.0-alpha.6)
    --message (-m): string = "", # Опциональное сообщение коммита
    --dry-run # Проверить без коммита и git push
] {
    # Убираем префикс 'v', если передали 'v0.1.0-alpha.6'
    let ver = ($new_version | str trim --left --char 'v')

    let files = [
        "Cargo.toml"
        "core/Cargo.toml"
        "derive/Cargo.toml"
        "python/Cargo.toml"
        "python/pyproject.toml"
    ] | where { $in | path exists }

    if ($files | is-empty) {
        error make { msg: "Манифесты не найдены. Запускай скрипт из корня репозитория." }
    }

    let source_file = if ("core/Cargo.toml" | path exists) { "core/Cargo.toml" } else { $files | first }
    let old_version = (open $source_file | get package.version)

    if $old_version == $ver {
        print $"Версия уже установлена в ($ver)."
        return
    }

    print $"Обновление версии: ($old_version) -> ($ver)"

    for f in $files {
        open --raw $f | str replace --all $old_version $ver | save -f $f
        print $"  [OK] ($f)"
    }

    print "Обновление Cargo.lock..."
    cargo update --workspace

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

    git add .
    git commit -m $commit_msg
    git push origin master
    git tag $tag_name
    git push origin $tag_name

    print $"Релиз ($tag_name) успешно отправлен!"
}
