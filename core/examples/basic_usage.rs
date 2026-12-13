use binforge::{BinForge, Entry, EntryOptions, HeadFlags};

fn main() -> binforge::BFResult<()> {
    let path = std::env::temp_dir().join("binforge_example_basic.bfrg");
    let key = [0x11u8; 32];

    {
        let mut db = BinForge::create_file(&path, HeadFlags::default(), Some(key))?;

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
    }

    let mut ro = BinForge::open_mmap(&path, Some(key))?;
    let name: String = ro.get("player_name")?;
    let hp: i32 = ro.get("hp")?;
    let token: String = ro.get("api_token")?;

    println!("Player: {name}, HP: {hp} (verified: {})", ro.verify("hp")?);
    println!("Token: {token} (verified: {})", ro.verify("api_token")?);

    drop(ro);
    let _ = std::fs::remove_file(&path);
    Ok(())
}
