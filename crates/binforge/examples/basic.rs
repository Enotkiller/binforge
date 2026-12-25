use binforge::{BResult, Decode, Encode, EntryOptions, Reader, Writer};
use binforge_format::Bytes;

#[derive(Debug, PartialEq, Encode, Decode)]
struct Profile {
    username: String,
    level: u32,
    hp: f32,
    active: bool,
}

fn main() -> BResult<()> {
    let tmp = std::env::temp_dir();
    let db_path = tmp.join("binforge_basic_demo.bfrg");
    let sealed_path = tmp.join("binforge_sealed_demo.bfrg");
    let asset_dir = tmp.join("binforge_basic_assets");

    let _ = std::fs::remove_dir_all(&asset_dir);
    std::fs::create_dir_all(&asset_dir)?;
    std::fs::write(asset_dir.join("readme.txt"), b"Hello from BinForge v2!")?;
    std::fs::write(asset_dir.join("config.toml"), b"max_players = 64\n")?;

    let global_key = [1u8; 32];
    let personal_key = [42u8; 32];
    let tag = *b"DEMO";

    // --- 1. Create archive & write records ---
    {
        let mut w = Writer::create(&db_path, Some(tag), Some(global_key))?;

        let profile = Profile {
            username: "Enot".to_string(),
            level: 12,
            hp: 98.5,
            active: true,
        };
        w.set("profile", &profile)?;

        let log = "event: player joined; ".repeat(200);
        w.set_with(
            "log",
            &log,
            EntryOptions::new().compress(3).encrypt().hash(),
        )?;

        w.set_with(
            "token",
            &"secret_v1".to_string(),
            EntryOptions::new().encrypt_with(personal_key).capacity(64),
        )?;

        let saved_files = w.set_dir("assets", &asset_dir, EntryOptions::new().compress(3), None)?;
        println!("Saved {saved_files} files from directory");

        w.commit()?;

        let size_before = std::fs::metadata(&db_path)?.len();
        w.set("token", &"secret_v2".to_string())?;
        w.commit()?;
        let size_after = std::fs::metadata(&db_path)?.len();
        println!("In-place update size: {size_before} -> {size_after} bytes");

        w.remove("log");
        w.compact_with(true)?;
        w.close()?;
    }

    // --- 2. Open via mmap & read back ---
    let r = Reader::open(&db_path, Some(global_key), Some(tag))?;

    let profile: Option<Profile> = r.get("profile")?;
    let token: Option<String> = r.get_with_key("token", &personal_key)?;
    let readme: Option<Bytes> = r.get("assets/readme.txt")?;

    println!("Profile : {profile:?}");
    println!("Token   : {token:?}");
    println!(
        "Asset   : {:?}",
        readme.map(|b| String::from_utf8_lossy(&b.0).into_owned())
    );
    println!("Hashed? : {}", r.verify("profile", None)?);

    // --- 3. Globally compressed & encrypted archive ---
    {
        let mut w = Writer::create(&sealed_path, Some(*b"SEAL"), Some(global_key))?;
        for i in 0..100u32 {
            w.set(format!("log_{i}"), &"repeating log line; ".repeat(20))?;
        }
        w.seal(Some(3), true)?;
    }

    let sr = Reader::open(&sealed_path, Some(global_key), Some(*b"SEAL"))?;
    println!(
        "Sealed archive size: {} bytes, sample key exists: {}",
        std::fs::metadata(&sealed_path)?.len(),
        sr.get::<String>("log_0")?.is_some()
    );

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&sealed_path);
    let _ = std::fs::remove_dir_all(&asset_dir);
    Ok(())
}
