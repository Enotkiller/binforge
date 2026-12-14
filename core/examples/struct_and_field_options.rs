use binforge::{
    BinForge, Entry, EntryOptions, FieldIndexWidth, HeadFlags, RegisterStructExt, Struct, Value,
    ValueType,
};

#[derive(Struct, Debug, PartialEq)]
#[binforge(field_capacity = 255)]
struct Account {
    id: u64,
    #[binforge(capacity = 64)]
    username: String,
    #[binforge(encrypt, hash)]
    password_hash: String,
    #[binforge(compress)]
    inventory: Vec<i32>,
}

fn main() -> binforge::BFResult<()> {
    let path = std::env::temp_dir().join("binforge_struct_and_fields.bfrg");
    let key = [0x55u8; 32];

    {
        let mut db = BinForge::create_file(&path, HeadFlags::default(), Some(key))?;

        // 1. #[binforge(field_capacity = 255)] automatically reserves 1-byte u8 indices
        db.register_type::<Account>()?;

        // 2. Write typed Rust structs directly using #[derive(Struct)]
        let alice = Account {
            id: 1,
            username: "Alice".to_string(),
            password_hash: "argon2id$secret_hash_1".to_string(),
            inventory: vec![10, 20, 30, 40],
        };
        db.set_typed(
            "acc_1",
            alice,
            EntryOptions::new().hash().with_capacity(512),
        )?;

        // 3. Or write with per-field overrides via set_struct
        db.set_struct(
            "acc_2",
            "Account",
            [
                ("id", Entry::from(2u64)),
                ("username", Entry::new("Bob").hash()),
                ("password_hash", Entry::from("argon2id$secret_hash_2")),
                (
                    "inventory",
                    Entry::from(Value::Array(ValueType::I32, vec![99.into(), 100.into()])),
                ),
            ],
            EntryOptions::new().hash(),
        )?;

        // 4. Schema evolution: registering a struct with >255 fields uses u16 indices
        let wide_fields: Vec<String> = (0..300).map(|i| format!("stat_{i}")).collect();
        db.register_struct("WideStats", wide_fields)?;
        assert_eq!(
            db.schema_by_name("WideStats").unwrap().index_width(),
            FieldIndexWidth::U16
        );
    }

    // 5. Open read-only via zero-copy mmap, verify hashes, and decode typed structs
    let mut ro = BinForge::open_mmap(&path, Some(key))?;
    assert!(ro.verify_struct("acc_1")?);
    assert!(ro.verify_field("acc_1", "password_hash")?);
    assert!(ro.verify_field("acc_2", "username")?);

    let loaded_alice: Account = ro.get("acc_1")?;
    println!("Typed Account acc_1: {loaded_alice:?}");

    // 6. Parallel full-archive read via rayon
    let all_entries = ro.get_all()?;
    println!("Parallel get_all loaded {} records", all_entries.len());

    drop(ro);
    let _ = std::fs::remove_file(&path);
    Ok(())
}
