use binforge::{BinForge, Entry, EntryOptions, HeadFlags};

fn main() -> binforge::BFResult<()> {
    let path = std::env::temp_dir().join("binforge_example_basic.bfrg");
    let key = [0x11u8; 32];

    {
        let flags = HeadFlags {
            global_compress: true,
            global_encrypt: true,
            has_global_hash: true,
            has_custom_magic: true,
            ..HeadFlags::default()
        };
        let mut db = BinForge::create_file_with_magic(&path, flags, Some(key), Some(*b"GAME"))?;

        db.set("player_name", "Arthur")?;
        db.set_with("hp", 100i32, EntryOptions::new().with_capacity(64).hash())?;

        // Обновление наследует capacity(64) и hash()
        db.set("hp", 85i32)?;

        // Пакетная параллельная запись через rayon
        db.set_many(
            [
                ("config", Entry::from("default_cfg")),
                (
                    "api_token",
                    Entry::new("sk-live-secret-999").compress().encrypt().hash(),
                ),
            ],
            EntryOptions::new().compress(),
        )?;

        // Вычисляем глобальный SHA-256 оглавления и запечатываем архив
        db.seal()?;
    }

    let mut ro = BinForge::open_mmap(&path, Some(key))?;
    assert_eq!(ro.custom_magic(), Some(b"GAME"));
    assert!(ro.verify_global_hash()?);

    let name: String = ro.get("player_name")?;
    let hp: i32 = ro.get("hp")?;
    let token: String = ro.get("api_token")?;

    println!("Player: {name}, HP: {hp} (verified: {})", ro.verify("hp")?);
    println!("Token: {token} (verified: {})", ro.verify("api_token")?);

    drop(ro);
    let _ = std::fs::remove_file(&path);
    Ok(())
}
