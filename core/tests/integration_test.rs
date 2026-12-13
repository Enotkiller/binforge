use std::collections::HashMap;
use std::io::Cursor;
use std::path::PathBuf;

use binforge::{BinForge, BinForgeError, Entry, EntryOptions, HeadFlags, Value};

fn mem_archive(key: Option<[u8; 32]>) -> BinForge<Cursor<Vec<u8>>> {
    BinForge::create(Cursor::new(Vec::new()), HeadFlags::default(), key).unwrap()
}

#[test]
fn test_primitives_and_collections() {
    let mut bf = mem_archive(None);

    bf.set("hp", 100i32).unwrap();
    bf.set("speed", 4.5f64).unwrap();
    bf.set("alive", true).unwrap();
    bf.set("name", "Hero").unwrap();
    bf.set("raw", vec![1u8, 2, 3, 4]).unwrap();

    let mut stats = HashMap::new();
    stats.insert("str", 15i32);
    stats.insert("agi", 20i32);
    bf.set("stats", stats).unwrap();

    bf.flush().unwrap();

    assert_eq!(bf.get::<i32>("hp").unwrap(), 100);
    assert_eq!(bf.get::<f64>("speed").unwrap(), 4.5);
    assert!(bf.get::<bool>("alive").unwrap());
    assert_eq!(bf.get::<String>("name").unwrap(), "Hero");
    assert_eq!(bf.get::<Vec<u8>>("raw").unwrap(), vec![1, 2, 3, 4]);

    let loaded_stats: HashMap<String, Value> = bf.get("stats").unwrap();
    assert_eq!(loaded_stats.get("str"), Some(&Value::I32(15)));
    assert_eq!(loaded_stats.get("agi"), Some(&Value::I32(20)));
}

#[test]
fn test_reopen_from_stream() {
    let mut buf = Vec::new();
    {
        let mut bf = BinForge::create(Cursor::new(&mut buf), HeadFlags::default(), None).unwrap();
        bf.set("version", 42u32).unwrap();
        bf.set("title", "BinForge Save").unwrap();
    }

    let mut reopened = BinForge::open(Cursor::new(&mut buf), None).unwrap();
    assert_eq!(reopened.get::<u32>("version").unwrap(), 42);
    assert_eq!(reopened.get::<String>("title").unwrap(), "BinForge Save");
}

#[test]
fn test_shift_tail_grow_and_shrink() {
    let mut bf = mem_archive(None);

    bf.set("first", "aaa").unwrap();
    bf.set("middle", "bbb").unwrap();
    bf.set("last", "ccc").unwrap();

    bf.set(
        "first",
        "a_very_long_string_that_forces_right_shift_of_tail",
    )
    .unwrap();

    assert_eq!(
        bf.get::<String>("first").unwrap(),
        "a_very_long_string_that_forces_right_shift_of_tail"
    );
    assert_eq!(bf.get::<String>("middle").unwrap(), "bbb");
    assert_eq!(bf.get::<String>("last").unwrap(), "ccc");

    bf.set("first", "x").unwrap();

    assert_eq!(bf.get::<String>("first").unwrap(), "x");
    assert_eq!(bf.get::<String>("middle").unwrap(), "bbb");
    assert_eq!(bf.get::<String>("last").unwrap(), "ccc");
}

#[test]
fn test_capacity_in_place_update() {
    let mut bf = mem_archive(None);

    bf.set_with("nick", "Al", EntryOptions::new().with_capacity(128))
        .unwrap();
    bf.set("anchor", 999i64).unwrap();

    bf.set("nick", "Alexander_The_Great").unwrap();
    assert_eq!(bf.get::<String>("nick").unwrap(), "Alexander_The_Great");
    assert_eq!(bf.get::<i64>("anchor").unwrap(), 999);

    bf.set("nick", "Bob").unwrap();
    assert_eq!(bf.get::<String>("nick").unwrap(), "Bob");
    assert_eq!(bf.get::<i64>("anchor").unwrap(), 999);
}

#[test]
fn test_append_only_and_compact() {
    let mut bf = mem_archive(None);

    bf.set("k1", "short").unwrap();
    bf.set("k2", "keep_me").unwrap();
    bf.set("k3", "delete_me").unwrap();

    bf.set_with(
        "k1",
        "much_longer_value_in_append_only_mode",
        EntryOptions::new().append_only(),
    )
    .unwrap();

    assert!(bf.remove("k3").unwrap());
    assert!(!bf.remove("k3").unwrap());

    bf.compact().unwrap();

    assert_eq!(
        bf.get::<String>("k1").unwrap(),
        "much_longer_value_in_append_only_mode"
    );
    assert_eq!(bf.get::<String>("k2").unwrap(), "keep_me");
    assert!(matches!(
        bf.get::<String>("k3"),
        Err(BinForgeError::KeyNotFound(_))
    ));
}

#[test]
fn test_compress_encrypt_and_verify_hash() {
    let key = [0x42u8; 32];
    let mut bf = mem_archive(Some(key));

    let payload = "repeat_me_12345_".repeat(100);
    bf.set_with(
        "secret",
        payload.as_str(),
        EntryOptions::new().compress().encrypt().hash(),
    )
    .unwrap();
    bf.set("plain", 123i32).unwrap();

    assert_eq!(bf.get::<String>("secret").unwrap(), payload);
    assert!(bf.verify("secret").unwrap());
    assert!(bf.verify_all().unwrap().is_empty());
    assert!(bf.verify("plain").is_err());

    let wrong_key = [0x99u8; 32];
    let mut disk = Vec::new();
    {
        let mut bf2 =
            BinForge::create(Cursor::new(&mut disk), HeadFlags::default(), Some(key)).unwrap();
        bf2.set_with("secret", "top_secret", EntryOptions::new().encrypt())
            .unwrap();
    }
    let mut bad_bf = BinForge::open(Cursor::new(&mut disk), Some(wrong_key)).unwrap();
    assert!(matches!(
        bad_bf.get::<String>("secret"),
        Err(BinForgeError::Crypto)
    ));
}

#[test]
fn test_set_many_mixed_entries() {
    let mut bf = mem_archive(None);

    bf.set_many(
        [
            ("key1_def", Entry::from(1i32)),
            ("key2", Entry::new(2i32).capacity(64).hash()),
        ],
        EntryOptions::new().compress(),
    )
    .unwrap();

    assert_eq!(bf.get::<i32>("key1_def").unwrap(), 1);
    assert_eq!(bf.get::<i32>("key2").unwrap(), 2);
    assert!(bf.verify("key2").unwrap());
}

#[test]
fn test_file_and_dir_roundtrip() {
    let base: PathBuf = std::env::temp_dir().join(format!("binforge_test_{}", std::process::id()));
    let src_dir = base.join("src_assets");
    let out_dir = base.join("out_assets");
    let archive_path = base.join("test.bfrg");

    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(src_dir.join("sub")).unwrap();
    std::fs::write(src_dir.join("readme.txt"), b"hello binforge").unwrap();
    std::fs::write(src_dir.join("sub/data.bin"), [10u8, 20, 30, 40]).unwrap();

    {
        let mut bf = BinForge::create_file(&archive_path, HeadFlags::default(), None).unwrap();

        let mut overrides = HashMap::new();
        overrides.insert("readme.txt".to_string(), EntryOptions::new().hash());

        bf.set_dir_with(
            "assets",
            &src_dir,
            EntryOptions::new().compress(),
            &overrides,
        )
        .unwrap();

        assert!(bf.verify("assets/readme.txt").unwrap());
        bf.extract_dir("assets", &out_dir).unwrap();
    }

    assert_eq!(
        std::fs::read(out_dir.join("readme.txt")).unwrap(),
        b"hello binforge"
    );
    assert_eq!(
        std::fs::read(out_dir.join("sub/data.bin")).unwrap(),
        vec![10u8, 20, 30, 40]
    );

    {
        let mut bf = BinForge::open_file(&archive_path, None).unwrap();
        let removed_count = bf.remove_dir("assets").unwrap();
        assert_eq!(removed_count, 3);
        bf.compact().unwrap();
        bf.truncate_to_table().unwrap();
    }

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn test_open_mmap_readonly() {
    let path = std::env::temp_dir().join(format!("binforge_mmap_{}.bfrg", std::process::id()));
    let _ = std::fs::remove_file(&path);

    {
        let mut bf = BinForge::create_file(&path, HeadFlags::default(), None).unwrap();
        bf.set("score", 9001u64).unwrap();
        bf.set_with("msg", "mapped!", EntryOptions::new().hash())
            .unwrap();
    }

    let mut mmap_bf = BinForge::open_mmap(&path, None).unwrap();
    assert_eq!(mmap_bf.get::<u64>("score").unwrap(), 9001);
    assert_eq!(mmap_bf.get::<String>("msg").unwrap(), "mapped!");
    assert!(mmap_bf.verify("msg").unwrap());

    drop(mmap_bf);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_struct_mode_and_schemas() {
    let mut disk = Vec::new();
    let struct_id = {
        let mut bf = BinForge::create(Cursor::new(&mut disk), HeadFlags::default(), None).unwrap();
        let id = bf
            .register_struct("Player", ["id", "name", "hp", "pos"])
            .unwrap();

        // Обычный HashMap автоматически сжимается в Value::Struct по зарегистрированной схеме
        let mut p1 = HashMap::new();
        p1.insert("id", Value::U32(1));
        p1.insert("name", Value::Str("Arthur".into()));
        p1.insert("hp", Value::I32(100));
        p1.insert(
            "pos",
            Value::Array(binforge::ValueType::F64, vec![10.5.into(), 20.0.into()]),
        );
        bf.set("player_1", p1).unwrap();

        // Явное создание через make_struct
        let p2 = bf
            .make_struct(
                "Player",
                [
                    ("id", Value::U32(2)),
                    ("name", Value::Str("Lancelot".into())),
                    ("hp", Value::I32(120)),
                    (
                        "pos",
                        Value::Array(binforge::ValueType::F64, vec![5.0.into(), 15.0.into()]),
                    ),
                ],
            )
            .unwrap();
        bf.set("player_2", p2).unwrap();

        // Проверяем, что на диске лежит именно компактный Value::Struct без строковых ключей
        assert!(matches!(
            bf.get_raw_value("player_1").unwrap(),
            Value::Struct(sid, _, _) if sid == id
        ));

        id
    };

    let mut reopened = BinForge::open(Cursor::new(&mut disk), None).unwrap();
    assert_eq!(reopened.schemas().len(), 1);
    assert_eq!(reopened.schemas()[&struct_id].name, "Player");

    let loaded: HashMap<String, Value> = reopened.get("player_1").unwrap();
    assert_eq!(loaded["name"], Value::Str("Arthur".into()));
    assert_eq!(loaded["hp"], Value::I32(100));
}

#[test]
fn test_derive_struct_dynamic_index_and_parallel_get_all() {
    use binforge::{FieldIndexWidth, RegisterStructExt, Struct};

    #[derive(Struct, Debug, PartialEq)]
    struct Item {
        id: u32,
        #[binforge(capacity = 32)]
        label: String,
        tags: Vec<i32>,
    }

    let path = std::env::temp_dir().join(format!("binforge_derive_{}.bfrg", std::process::id()));
    let _ = std::fs::remove_file(&path);

    {
        let mut bf = BinForge::create_file(&path, HeadFlags::default(), None).unwrap();
        // <= 255 fields => 1-byte u8 field indices
        bf.register_type_with_capacity::<Item>(255).unwrap();

        bf.set_typed(
            "item_1",
            Item {
                id: 10,
                label: "Sword".into(),
                tags: vec![1, 2, 3],
            },
            EntryOptions::default(),
        )
        .unwrap();

        assert!(matches!(
            bf.get_raw_value("item_1").unwrap(),
            Value::Struct(_, FieldIndexWidth::U8, _)
        ));

        // Expand schema beyond 255 fields => automatically upgrades existing records to u16
        let many_fields: Vec<String> = (0..300).map(|i| format!("f_{i}")).collect();
        bf.register_struct("WideStruct", many_fields).unwrap();
        assert_eq!(
            bf.schema_by_name("WideStruct").unwrap().index_width(),
            FieldIndexWidth::U16
        );
    }

    let mut ro = BinForge::open_mmap(&path, None).unwrap();
    let loaded: Item = ro.get("item_1").unwrap();
    assert_eq!(
        loaded,
        Item {
            id: 10,
            label: "Sword".into(),
            tags: vec![1, 2, 3],
        }
    );

    let all = ro.get_all().unwrap();
    assert_eq!(all.len(), 1);

    drop(ro);
    let _ = std::fs::remove_file(&path);
}
