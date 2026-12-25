use binforge::{EntryOptions, Reader, Writer};
use binforge_format::Bytes;

#[test]
fn test_full_pipeline_roundtrip() {
    let path = std::env::temp_dir().join("binforge_v2_pipeline_test.bfrg");
    let global_key = [1u8; 32];
    let custom_key = [2u8; 32];
    let tag = *b"TEST";

    let big_text = "BinForge v2! ".repeat(500); // хорошо сжимается zstd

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

    // Обычное чтение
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

    // Явная проверка хэшей
    assert!(!r.verify("plain", None).unwrap()); // хэш не включали
    assert!(r.verify("secret_zip", None).unwrap());
    assert!(r.verify("custom_enc", Some(&custom_key)).unwrap());

    let _ = std::fs::remove_file(&path);
}

#[test]
fn test_stream_chunk_roundtrip() {
    let key = [9u8; 32];
    let raw: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();

    // Режем на чанки по 250 байт -> получится 4 чанка.
    let (stored, extra, flags) =
        binforge::stream::seal_stream(&raw, 250, Some(3), Some(&key)).unwrap();

    // Читаем только 2-й чанк (байты 500..750), не распаковывая остальные!
    let chunk2 = binforge::stream::open_chunk(&stored, flags, &extra, 2, Some(&key)).unwrap();
    assert_eq!(chunk2, &raw[500..750]);

    // Читаем последний (3-й) чанк.
    let chunk3 = binforge::stream::open_chunk(&stored, flags, &extra, 3, Some(&key)).unwrap();
    assert_eq!(chunk3, &raw[750..1000]);
}

#[test]
fn test_incremental_commit_and_compact() {
    let path = std::env::temp_dir().join("binforge_v2_inc_test.bfrg");

    {
        let mut w = Writer::create(&path, None, None).unwrap();
        // Резервируем слот на 64 байта.
        w.set_with("name", &"Bob".to_string(), EntryOptions::new().capacity(64))
            .unwrap();
        w.set("big", &vec![1u8; 1000]).unwrap();
        w.commit().unwrap();

        let size_after_create = std::fs::metadata(&path).unwrap().len();

        // Обновляем "name" в пределах 64 байт -> файл НЕ должен вырасти.
        w.set("name", &"Alice".to_string()).unwrap();
        w.commit().unwrap();
        let size_after_inplace = std::fs::metadata(&path).unwrap().len();
        assert_eq!(size_after_inplace, size_after_create);

        // Удаляем "big" -> пока остаётся дыра, потом compact() сжимает файл.
        assert!(w.remove("big"));
        w.compact().unwrap();
        let size_after_compact = std::fs::metadata(&path).unwrap().len();
        assert!(size_after_compact < size_after_create);

        w.close().unwrap();
    }

    let r = Reader::open(&path, None, None).unwrap();
    assert_eq!(r.get::<String>("name").unwrap(), Some("Alice".to_string()));
    assert_eq!(r.get::<Vec<u8>>("big").unwrap(), None);

    let _ = std::fs::remove_file(&path);
}

use binforge_derive::{Decode, Encode};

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
