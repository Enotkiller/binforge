use binforge_format::{
    Bytes, Decode, Encode, FormatError, Head, RecordEntry, TableView, Widths, head_flags,
    min_width, read_uint_w, take, write_uint_w,
};
use std::collections::HashMap;

#[test]
fn test_min_width() {
    assert_eq!(min_width(0), 1);
    assert_eq!(min_width(255), 1);
    assert_eq!(min_width(256), 2);
    assert_eq!(min_width(65_535), 2);
    assert_eq!(min_width(65_536), 3);
    assert_eq!(min_width(16_777_215), 3);
    assert_eq!(min_width(16_777_216), 4);
    assert_eq!(min_width(u32::MAX as u64), 4);
    assert_eq!(min_width(u32::MAX as u64 + 1), 8);
}

#[test]
fn test_take_and_eof() {
    let data = [10u8, 20, 30, 40];
    let mut slice = &data[..];

    assert_eq!(take(&mut slice, 2).unwrap(), &[10, 20]);
    assert_eq!(slice, &[30, 40]);

    // Просим больше, чем осталось -> должна быть ошибка Eof
    let err = take(&mut slice, 5).unwrap_err();
    assert!(matches!(err, FormatError::Eof { need: 5, have: 2 }));
}

#[test]
fn test_uint_w_roundtrip() {
    let mut buf = Vec::new();
    let values = [
        (42u64, 1),
        (300, 2),
        (70_000, 3),
        (5_000_000, 4),
        (10_000_000_000, 8),
    ];

    for (val, w) in values {
        write_uint_w(&mut buf, val, w);
    }

    let mut slice = &buf[..];
    for (expected, w) in values {
        assert_eq!(read_uint_w(&mut slice, w).unwrap(), expected);
    }
    assert!(slice.is_empty());

    let mut bad = &buf[..];
    assert!(matches!(
        read_uint_w(&mut bad, 0),
        Err(FormatError::InvalidWidth(0))
    ));
    assert!(matches!(
        read_uint_w(&mut bad, 9),
        Err(FormatError::InvalidWidth(9))
    ));
}

#[test]
fn test_head_roundtrip_and_errors() {
    let head = Head {
        flags: head_flags::HAS_CUSTOM_MAGIC | head_flags::GLOBAL_ENCRYPT,
        table_offset: 1234,
        table_size: 567,
        widths: Widths {
            key_off_w: 1,
            key_len_w: 1,
            offset_w: 2,
            size_w: 2,
            extra_off_w: 1,
        },
        custom_magic: Some(*b"GAME"),
        global_nonce: Some([9u8; 12]),
    };

    let mut buf = Vec::new();
    head.encode(&mut buf);
    assert_eq!(buf.len(), head.disk_size());

    let mut slice = &buf[..];
    let decoded = Head::decode(&mut slice).unwrap();
    assert_eq!(decoded, head);
    assert!(slice.is_empty());

    let bad_magic = b"NOPE\x02\x00";
    let mut s = &bad_magic[..];
    assert!(matches!(Head::decode(&mut s), Err(FormatError::BadMagic)));

    let bad_ver = b"BFRG\x01\x00";
    let mut s = &bad_ver[..];
    assert!(matches!(
        Head::decode(&mut s),
        Err(FormatError::UnsupportedVersion(1))
    ));
}

#[test]
fn test_table_binary_search() {
    let widths = Widths {
        key_off_w: 1,
        key_len_w: 1,
        offset_w: 1,
        size_w: 1,
        extra_off_w: 1,
    };

    let keys = b"agenametags";
    let entries = [
        RecordEntry {
            key_off: 0,
            key_len: 3,
            val_type: 7,
            flags: 0,
            offset: 29,
            stored_size: 1,
            extra_off: 0,
        },
        RecordEntry {
            key_off: 3,
            key_len: 4,
            val_type: 14,
            flags: 0,
            offset: 30,
            stored_size: 5,
            extra_off: 0,
        },
        RecordEntry {
            key_off: 7,
            key_len: 4,
            val_type: 16,
            flags: 0,
            offset: 35,
            stored_size: 6,
            extra_off: 0,
        },
    ];

    let mut table_bytes = Vec::new();
    table_bytes.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    table_bytes.extend_from_slice(&(keys.len() as u64).to_le_bytes());
    table_bytes.extend_from_slice(&0u64.to_le_bytes()); // extra_block_size = 0
    for e in &entries {
        e.encode(&mut table_bytes, widths);
    }
    table_bytes.extend_from_slice(keys);

    let view = TableView::parse(&table_bytes, widths).unwrap();
    assert_eq!(view.count, 3);
    assert_eq!(view.find(b"age").unwrap().unwrap().offset, 29);
    assert_eq!(view.find(b"name").unwrap().unwrap().offset, 30);
    assert_eq!(view.find(b"tags").unwrap().unwrap().offset, 35);
    assert_eq!(view.find(b"missing").unwrap(), None);
}

#[test]
fn test_codec_roundtrip() {
    let s = "Привет, BinForge!".to_string();
    let mut buf = Vec::new();
    s.encode(&mut buf);
    assert_eq!(String::decode(&mut &buf[..]).unwrap(), s);

    let b = Bytes(vec![1, 2, 3, 255]);
    buf.clear();
    b.encode(&mut buf);
    assert_eq!(Bytes::decode(&mut &buf[..]).unwrap().0, b.0);

    let v = vec![10u32, 20, 300];
    buf.clear();
    v.encode(&mut buf);
    assert_eq!(Vec::<u32>::decode(&mut &buf[..]).unwrap(), v);

    assert!(matches!(
        Vec::<u8>::decode(&mut &buf[..]),
        Err(FormatError::UnknownType(9))
    ));

    let mut map1 = HashMap::new();
    map1.insert("b".to_string(), 2i32);
    map1.insert("a".to_string(), 1i32);

    let mut map2 = HashMap::new();
    map2.insert("a".to_string(), 1i32);
    map2.insert("b".to_string(), 2i32);

    let mut b1 = Vec::new();
    let mut b2 = Vec::new();
    map1.encode(&mut b1);
    map2.encode(&mut b2);
    assert_eq!(b1, b2);

    assert_eq!(HashMap::<String, i32>::decode(&mut &b1[..]).unwrap(), map1);
}
