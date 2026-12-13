use binforge::{BinForge, Entry, EntryOptions, HeadFlags, Value, ValueType};
use std::collections::HashMap;

fn main() -> binforge::BFResult<()> {
    let path = std::env::temp_dir().join("binforge_struct_and_fields.bfrg");
    let key = [0x55u8; 32];

    {
        let mut db = BinForge::create_file(&path, HeadFlags::default(), Some(key))?;

        // 1. Дефолтные опции на поля схемы Account
        db.register_struct_with_options(
            "Account",
            [
                ("id", EntryOptions::new()),
                ("username", EntryOptions::new().with_capacity(64)),
                ("password_hash", EntryOptions::new().encrypt().hash()),
                ("inventory", EntryOptions::new().compress()),
            ],
        )?;

        // 2. Опции И на поля (через Entry), И на всю структуру целиком (struct_opts)
        db.set_struct(
            "acc_1",
            "Account",
            [
                ("id", Entry::from(1u64)),
                ("username", Entry::new("Alice").hash()),
                ("password_hash", Entry::from("argon2id$secret_hash_1")),
                (
                    "inventory",
                    Entry::from(Value::Array(
                        ValueType::I32,
                        vec![10.into(), 20.into(), 30.into()],
                    )),
                ),
            ],
            EntryOptions::new().hash().with_capacity(512),
        )?;
    }

    let mut ro = BinForge::open_mmap(&path, Some(key))?;
    assert!(ro.verify_struct("acc_1")?);
    assert!(ro.verify_field("acc_1", "password_hash")?);
    assert!(ro.verify_field("acc_1", "username")?);

    let acc: HashMap<String, Value> = ro.get("acc_1")?;
    println!("Account: {acc:?}");

    drop(ro);
    let _ = std::fs::remove_file(&path);
    Ok(())
}
