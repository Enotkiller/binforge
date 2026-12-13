use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use binforge::{BinForge, EntryOptions, HeadFlags, Value};

fn main() -> binforge::BFResult<()> {
    let base = std::env::temp_dir().join("binforge_files_dirs_demo");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("src_tree/nested"))?;

    let single_file = base.join("readme.txt");
    fs::write(&single_file, b"Hello BinForge file storage!\n")?;

    fs::write(base.join("src_tree/app.cfg"), b"mode=release\nretries=3\n")?;
    fs::write(base.join("src_tree/nested/payload.bin"), vec![0xABu8; 4096])?;

    let archive_path: PathBuf = base.join("bundle.bfrg");
    let restore_dir: PathBuf = base.join("restored");
    let key = [0x33u8; 32];

    {
        let mut db = BinForge::create_file(&archive_path, HeadFlags::default(), Some(key))?;

        // 1. Запись отдельного файла с сжатием, шифрованием и SHA-256
        db.set_file(
            "docs/readme",
            &single_file,
            EntryOptions::new().compress().encrypt().hash(),
        )?;

        // 2. Запись целой директории с общими опциями и точечным переопределением для конкретного файла
        let mut overrides = HashMap::new();
        overrides.insert(
            "nested/payload.bin".to_string(),
            EntryOptions::new().compress().encrypt().hash(),
        );

        db.set_dir_with(
            "project",
            base.join("src_tree"),
            EntryOptions::new().compress(),
            &overrides,
        )?;
    }

    // 3. Проверка целостности, чтение файла и распаковка директории
    let mut ro = BinForge::open_mmap(&archive_path, Some(key))?;
    assert!(ro.verify("docs/readme")?);
    assert!(ro.verify("project/nested/payload.bin")?);

    let readme_bytes: Vec<u8> = ro.get("docs/readme")?;
    println!(
        "Read file 'docs/readme': {}",
        String::from_utf8_lossy(&readme_bytes).trim()
    );

    if let Ok(Value::Dir(children)) = ro.get_value("project") {
        println!("Directory 'project' entries: {:?}", children);
    }

    ro.extract_dir("project", &restore_dir)?;
    let restored_cfg = fs::read_to_string(restore_dir.join("app.cfg"))?;
    println!("Restored app.cfg:\n{}", restored_cfg.trim());

    drop(ro);

    // 4. Удаление директории вместе с дочерними записями и уплотнение архива
    {
        let mut rw = BinForge::open_file(&archive_path, Some(key))?;
        let removed_count = rw.remove_dir("project")?;
        rw.compact()?;
        println!("Removed 'project' records: {removed_count}");
    }

    let _ = fs::remove_dir_all(&base);
    Ok(())
}
