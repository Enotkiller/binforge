use binforge::{Decode, Encode, EntryOptions, Reader, Writer};
use binforge_format::Bytes;

#[test]
fn test_full_pipeline_roundtrip() {
    let path = std::env::temp_dir().join("binforge_v2_pipeline_test.bfrg");
    let global_key = [1u8; 32];
    let custom_key = [2u8; 32];
    let tag = *b"TEST";

    let big_text = "BinForge v2! ".repeat(500);

    {
        let mut w = Writer::create(&path, Some(tag), Some(global_key)).unwrap();
        w.set("plain", &42u32).unwrap();
        w.set_with(
            "secret_zip",
            &big_text,
            EntryOptions::new().compress(3).encrypt().hash(),
        )
        .unwrap();
        w.set_with(
            "custom_enc",
            &Bytes(vec![7, 8, 9, 10]),
            EntryOptions::new().encrypt_with(custom_key).hash(),
        )
        .unwrap();
        w.close().unwrap();
    }

    let r = Reader::open(&path, Some(global_key), Some(tag)).unwrap();

    assert_eq!(r.get::<u32>("plain").unwrap(), Some(42));
    assert_eq!(r.get::<String>("secret_zip").unwrap(), Some(big_text));
    assert_eq!(
        r.get_with_key::<Bytes>("custom_enc", &custom_key)
            .unwrap()
            .unwrap()
            .0,
        vec![7, 8, 9, 10]
    );
    assert_eq!(r.get::<u32>("missing").unwrap(), None);

    assert!(!r.verify("plain", None).unwrap());
    assert!(r.verify("secret_zip", None).unwrap());
    assert!(r.verify("custom_enc", Some(&custom_key)).unwrap());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_stream_chunk_roundtrip() {
    let key = [9u8; 32];
    let raw: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();

    let (stored, extra, flags) =
        binforge::stream::seal_stream(&raw, 250, Some(3), Some(&key)).unwrap();

    let chunk2 = binforge::stream::open_chunk(&stored, flags, &extra, 2, Some(&key)).unwrap();
    assert_eq!(chunk2, &raw[500..750]);

    let chunk3 = binforge::stream::open_chunk(&stored, flags, &extra, 3, Some(&key)).unwrap();
    assert_eq!(chunk3, &raw[750..1000]);
}

#[test]
fn test_incremental_commit_and_compact() {
    let path = std::env::temp_dir().join("binforge_v2_inc_test.bfrg");

    {
        let mut w = Writer::create(&path, None, None).unwrap();
        w.set_with("name", &"Bob".to_string(), EntryOptions::new().capacity(64))
            .unwrap();
        w.set("big", &vec![1u8; 1000]).unwrap();
        w.commit().unwrap();

        let size_after_create = std::fs::metadata(&path).unwrap().len();

        w.set("name", &"Alice".to_string()).unwrap();
        w.commit().unwrap();
        let size_after_inplace = std::fs::metadata(&path).unwrap().len();
        assert_eq!(size_after_inplace, size_after_create);

        assert!(w.remove("big"));
        w.compact().unwrap();
        let size_after_compact = std::fs::metadata(&path).unwrap().len();
        assert!(size_after_compact < size_after_create);

        w.compact_with(true).unwrap();
        w.close().unwrap();
    }

    let r = Reader::open(&path, None, None).unwrap();
    assert_eq!(r.get::<String>("name").unwrap(), Some("Alice".to_string()));
    assert_eq!(r.get::<Vec<u8>>("big").unwrap(), None);

    let _ = std::fs::remove_file(&path);
}

#[derive(Debug, PartialEq, Encode, Decode)]
struct Player {
    name: String,
    hp: u32,
    is_alive: bool,
}

#[test]
fn test_derive_struct_roundtrip() {
    let path = std::env::temp_dir().join("binforge_v2_derive_test.bfrg");
    let player = Player {
        name: "Enot".to_string(),
        hp: 100,
        is_alive: true,
    };

    {
        let mut w = Writer::create(&path, None, None).unwrap();
        w.set("player", &player).unwrap();
        w.close().unwrap();
    }

    let r = Reader::open(&path, None, None).unwrap();
    assert_eq!(r.get::<Player>("player").unwrap(), Some(player));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_file_and_dir_roundtrip() {
    let tmp = std::env::temp_dir();
    let db_path = tmp.join("binforge_v2_files_test.bfrg");
    let src_dir = tmp.join("binforge_v2_src_dir");
    let sub_dir = src_dir.join("nested");

    let _ = std::fs::remove_dir_all(&src_dir);
    std::fs::create_dir_all(&sub_dir).unwrap();

    let f1 = src_dir.join("hello.txt");
    let f2 = sub_dir.join("data.bin");
    std::fs::write(&f1, b"hello from file").unwrap();
    std::fs::write(&f2, vec![42u8; 2048]).unwrap();

    let single_file = tmp.join("binforge_v2_single.bin");
    let single_data: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    std::fs::write(&single_file, &single_data).unwrap();

    {
        let mut w = Writer::create(&db_path, None, None).unwrap();
        let count = w
            .set_dir("assets", &src_dir, EntryOptions::new().compress(3), None)
            .unwrap();
        assert_eq!(count, 2);

        w.set_file("single", &single_file, EntryOptions::new(), None)
            .unwrap();
        w.set_file(
            "single_stream",
            &single_file,
            EntryOptions::new().compress(3),
            Some(256),
        )
        .unwrap();
        w.close().unwrap();
    }

    let r = Reader::open(&db_path, None, None).unwrap();
    assert_eq!(
        r.get::<Bytes>("assets/hello.txt").unwrap().unwrap().0,
        b"hello from file"
    );
    assert_eq!(
        r.get::<Bytes>("assets/nested/data.bin").unwrap().unwrap().0,
        vec![42u8; 2048]
    );
    assert_eq!(r.get::<Bytes>("single").unwrap().unwrap().0, single_data);

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&single_file);
    let _ = std::fs::remove_dir_all(&src_dir);
}

#[test]
fn test_global_seal_roundtrip() {
    let path = std::env::temp_dir().join("binforge_v2_global_seal_test.bfrg");
    let key = [77u8; 32];
    let tag = *b"SEAL";

    {
        let mut w = Writer::create(&path, Some(tag), Some(key)).unwrap();
        for i in 0..500u32 {
            w.set(
                format!("player_{i}"),
                &Player {
                    name: format!("hero_{i:03}"),
                    hp: 100 + i,
                    is_alive: i % 2 == 0,
                },
            )
            .unwrap();
        }
        w.seal(Some(3), true).unwrap();
    }

    assert!(Reader::open(&path, None, Some(tag)).is_err());

    let r = Reader::open(&path, Some(key), Some(tag)).unwrap();
    let p: Player = r.get("player_42").unwrap().unwrap();
    assert_eq!(p.name, "hero_042");
    assert_eq!(p.hp, 142);
    assert!(p.is_alive);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_stream_iter_get_file_and_extract_dir() {
    let tmp = std::env::temp_dir();
    let db_path = tmp.join("binforge_v2_extract_test.bfrg");
    let src_dir = tmp.join("binforge_v2_ext_src");
    let out_dir = tmp.join("binforge_v2_ext_out");
    let out_stream = tmp.join("binforge_v2_stream_out.bin");

    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&out_dir);
    std::fs::create_dir_all(src_dir.join("sub")).unwrap();

    let hello = b"hello extract_dir".to_vec();
    let nested: Vec<u8> = (0..1500).map(|i| (i % 253) as u8).collect();
    std::fs::write(src_dir.join("hello.txt"), &hello).unwrap();
    std::fs::write(src_dir.join("sub/data.bin"), &nested).unwrap();

    let stream_raw: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
    let key = [55u8; 32];

    {
        let mut w = Writer::create(&db_path, None, Some(key)).unwrap();
        w.set_dir("assets", &src_dir, EntryOptions::new().compress(3), None)
            .unwrap();
        w.set_stream_bytes(
            "blob",
            &stream_raw,
            256,
            EntryOptions::new().compress(3).encrypt(),
        )
        .unwrap();
        w.close().unwrap();
    }

    let r = Reader::open(&db_path, Some(key), None).unwrap();

    let mut reassembled = Vec::new();
    for chunk in r.stream_chunks("blob", None).unwrap() {
        reassembled.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(reassembled, stream_raw);

    assert!(r.get_file("blob", &out_stream, None).unwrap());
    assert_eq!(std::fs::read(&out_stream).unwrap(), stream_raw);

    let extracted = r.extract_dir("assets", &out_dir, None).unwrap();
    assert_eq!(extracted, 2);
    assert_eq!(std::fs::read(out_dir.join("hello.txt")).unwrap(), hello);
    assert_eq!(std::fs::read(out_dir.join("sub/data.bin")).unwrap(), nested);

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(&out_stream);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&out_dir);
}

#[test]
fn test_set_many_and_dir_with_options() {
    use std::collections::HashMap;

    let tmp = std::env::temp_dir();
    let db_path = tmp.join("binforge_v2_batch_test.bfrg");
    let src_dir = tmp.join("binforge_v2_batch_src");
    let _ = std::fs::remove_dir_all(&src_dir);
    std::fs::create_dir_all(src_dir.join("nested")).unwrap();

    let a_data = b"alpha plain".to_vec();
    let b_data = b"beta compressed ".repeat(50);
    std::fs::write(src_dir.join("a.txt"), &a_data).unwrap();
    std::fs::write(src_dir.join("nested/b.bin"), &b_data).unwrap();

    {
        let mut w = Writer::create(&db_path, None, None).unwrap();

        let items = HashMap::from([
            ("k1".to_string(), "value_1".to_string()),
            ("k2".to_string(), "value_2".to_string()),
        ]);
        let opts = HashMap::from([("k1".to_string(), EntryOptions::new().capacity(64).hash())]);
        w.set_many(items, &opts, &EntryOptions::new()).unwrap();

        let file_opts = HashMap::from([(
            "nested/b.bin".to_string(),
            EntryOptions::new().compress(3).hash(),
        )]);
        let count = w
            .set_dir_with_options("assets", &src_dir, &file_opts, &EntryOptions::new(), None)
            .unwrap();
        assert_eq!(count, 2);

        w.commit().unwrap();
        w.set("k1", &"updated_1".to_string()).unwrap();
        w.close().unwrap();
    }

    let r = Reader::open(&db_path, None, None).unwrap();
    assert_eq!(
        r.get::<String>("k1").unwrap(),
        Some("updated_1".to_string())
    );
    assert_eq!(r.get::<String>("k2").unwrap(), Some("value_2".to_string()));
    assert_eq!(r.get::<Bytes>("assets/a.txt").unwrap().unwrap().0, a_data);
    assert_eq!(
        r.get::<Bytes>("assets/nested/b.bin").unwrap().unwrap().0,
        b_data
    );
    assert!(!r.verify("assets/a.txt", None).unwrap());
    assert!(r.verify("assets/nested/b.bin", None).unwrap());

    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_dir_all(&src_dir);
}
