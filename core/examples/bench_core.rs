use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter};
use std::path::Path;
use std::time::{Duration, Instant};

use binforge::{BinForge, Entry, EntryOptions, HeadFlags, Value, ValueType};
use serde::{Deserialize, Serialize};
use tempfile::TempDir;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Player {
    id: u16,
    name: String,
    hp: u16,
    pos: Vec<f64>,
    inventory: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct WorldState {
    tick: u8,
    weather: String,
    players_online: u16,
}

struct Lcg(u64);

impl Lcg {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
        self.0
    }

    fn range_u64(&mut self, max_excl: u64) -> u64 {
        self.next_u64() % max_excl
    }

    fn range_f64(&mut self, min: f64, max: f64) -> f64 {
        let unit = (self.next_u64() >> 11) as f64 / ((1u64 << 53) as f64);
        min + unit * (max - min)
    }

    fn rand_name(&mut self, len: usize) -> String {
        const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
        (0..len)
            .map(|_| ALPHABET[self.range_u64(ALPHABET.len() as u64) as usize] as char)
            .collect()
    }
}

fn generate_dataset(n: usize) -> (Vec<(String, Player)>, WorldState) {
    let mut rng = Lcg(42);
    let mut players = Vec::with_capacity(n);

    for i in 0..n {
        let id = (i % (u16::MAX as usize)) as u16;
        let name = rng.rand_name(16);
        let hp = (10 + rng.range_u64(991)) as u16;
        let pos = vec![rng.range_f64(-500.0, 500.0), rng.range_f64(-500.0, 500.0)];
        let inventory = (0..8).map(|_| (1 + rng.range_u64(500)) as u16).collect();

        players.push((
            format!("player_{i}"),
            Player {
                id,
                name,
                hp,
                pos,
                inventory,
            },
        ));
    }

    let world = WorldState {
        tick: 0,
        weather: "clear".to_string(),
        players_online: (n.min(u16::MAX as usize)) as u16,
    };

    (players, world)
}

fn player_to_value(p: &Player, compact: bool) -> Value {
    let mut map = HashMap::with_capacity(5);
    map.insert(
        "id".to_string(),
        if compact {
            Value::U16(p.id)
        } else {
            Value::I64(p.id as i64)
        },
    );
    map.insert("name".to_string(), Value::Str(p.name.clone()));
    map.insert(
        "hp".to_string(),
        if compact {
            Value::U16(p.hp)
        } else {
            Value::I64(p.hp as i64)
        },
    );
    map.insert(
        "pos".to_string(),
        Value::Array(
            ValueType::F64,
            p.pos.iter().copied().map(Value::F64).collect(),
        ),
    );
    map.insert(
        "inventory".to_string(),
        Value::Array(
            if compact {
                ValueType::U16
            } else {
                ValueType::I64
            },
            p.inventory
                .iter()
                .map(|&v| {
                    if compact {
                        Value::U16(v)
                    } else {
                        Value::I64(v as i64)
                    }
                })
                .collect(),
        ),
    );
    Value::Map(map)
}

fn world_to_value(w: &WorldState, compact: bool) -> Value {
    let mut map = HashMap::with_capacity(3);
    map.insert(
        "tick".to_string(),
        if compact {
            Value::U8(w.tick)
        } else {
            Value::I64(w.tick as i64)
        },
    );
    map.insert("weather".to_string(), Value::Str(w.weather.clone()));
    map.insert(
        "players_online".to_string(),
        if compact {
            Value::U16(w.players_online)
        } else {
            Value::I64(w.players_online as i64)
        },
    );
    Value::Map(map)
}

fn measure_median<F>(repeats: usize, warmup: usize, mut f: F) -> Duration
where
    F: FnMut(),
{
    for _ in 0..warmup {
        f();
    }
    let mut samples = Vec::with_capacity(repeats);
    for _ in 0..repeats {
        let t0 = Instant::now();
        f();
        samples.push(t0.elapsed());
    }
    samples.sort();
    samples[samples.len() / 2]
}

fn fmt_ms(d: Duration) -> String {
    format!("{:8.2} ms", d.as_secs_f64() * 1000.0)
}

fn kb(path: &Path) -> f64 {
    fs::metadata(path)
        .map(|m| m.len() as f64 / 1024.0)
        .unwrap_or(0.0)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let mut num_records: usize = 5000;
    let mut num_edits: usize = 100;
    let mut repeats: usize = 3;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--records" => {
                num_records = args.next().unwrap_or_else(|| "5000".into()).parse()?;
            }
            "--edits" => {
                num_edits = args.next().unwrap_or_else(|| "100".into()).parse()?;
            }
            "--repeats" => {
                repeats = args.next().unwrap_or_else(|| "3".into()).parse()?;
            }
            _ => {}
        }
    }

    println!(
        "Rust core benchmark: {num_records} Player structs + WorldState (median of {repeats}, warmup=1)..."
    );

    let (players, world) = generate_dataset(num_records);
    let sample_key = format!("player_{}", num_records / 2);

    let mut json_map: HashMap<String, serde_json::Value> = HashMap::with_capacity(num_records + 1);
    for (k, p) in &players {
        json_map.insert(k.clone(), serde_json::to_value(p)?);
    }
    json_map.insert("world_state".to_string(), serde_json::to_value(&world)?);

    let tmp = TempDir::new()?;
    let json_path = tmp.path().join("data.json");
    let map_path = tmp.path().join("map.bfrg");
    let map_cmp_path = tmp.path().join("map_cmp.bfrg");
    let map_global_path = tmp.path().join("map_global.bfrg");
    let struct_path = tmp.path().join("struct.bfrg");
    let struct_typ_path = tmp.path().join("struct_typ.bfrg");
    let struct_global_path = tmp.path().join("struct_global.bfrg");

    // 1. Full write
    let t_json_write = measure_median(repeats, 1, || {
        let f = File::create(&json_path).unwrap();
        serde_json::to_writer(BufWriter::new(f), &json_map).unwrap();
    });

    let t_map_write = measure_median(repeats, 1, || {
        let mut db = BinForge::create_file(&map_path, HeadFlags::default(), None).unwrap();
        let entries: Vec<(String, Entry)> = players
            .iter()
            .map(|(k, p)| (k.clone(), Entry::from(player_to_value(p, false))))
            .chain(std::iter::once((
                "world_state".to_string(),
                Entry::from(world_to_value(&world, false)),
            )))
            .collect();
        db.set_many(entries, EntryOptions::default()).unwrap();
        db.flush().unwrap();
    });

    let t_map_cmp_write = measure_median(repeats, 1, || {
        let mut db = BinForge::create_file(&map_cmp_path, HeadFlags::default(), None).unwrap();
        let entries: Vec<(String, Entry)> = players
            .iter()
            .map(|(k, p)| (k.clone(), Entry::from(player_to_value(p, true))))
            .chain(std::iter::once((
                "world_state".to_string(),
                Entry::from(world_to_value(&world, true)),
            )))
            .collect();
        db.set_many(entries, EntryOptions::default()).unwrap();
        db.flush().unwrap();
    });

    // Global table compression + explicit seal() at the end of batch
    let t_map_global_write = measure_median(repeats, 1, || {
        let flags = HeadFlags {
            global_compress: true,
            ..HeadFlags::default()
        };
        let mut db = BinForge::create_file(&map_global_path, flags, None).unwrap();
        let entries: Vec<(String, Entry)> = players
            .iter()
            .map(|(k, p)| (k.clone(), Entry::from(player_to_value(p, true))))
            .chain(std::iter::once((
                "world_state".to_string(),
                Entry::from(world_to_value(&world, true)),
            )))
            .collect();
        db.set_many(entries, EntryOptions::default()).unwrap();
        db.seal().unwrap();
    });

    let t_struct_write = measure_median(repeats, 1, || {
        let flags = HeadFlags {
            struct_mode: true,
            ..HeadFlags::default()
        };
        let mut db = BinForge::create_file(&struct_path, flags, None).unwrap();
        db.register_struct_full(
            "Player",
            ["id", "name", "hp", "pos", "inventory"]
                .into_iter()
                .map(|f| (f, EntryOptions::default())),
            Some(255),
        )
        .unwrap();
        db.register_struct_full(
            "WorldState",
            ["tick", "weather", "players_online"]
                .into_iter()
                .map(|f| (f, EntryOptions::default())),
            Some(255),
        )
        .unwrap();

        let entries: Vec<(String, Entry)> = players
            .iter()
            .map(|(k, p)| {
                let val = db
                    .make_struct(
                        "Player",
                        [
                            ("id", Value::I64(p.id as i64)),
                            ("name", Value::Str(p.name.clone())),
                            ("hp", Value::I64(p.hp as i64)),
                            (
                                "pos",
                                Value::Array(
                                    ValueType::F64,
                                    p.pos.iter().copied().map(Value::F64).collect(),
                                ),
                            ),
                            (
                                "inventory",
                                Value::Array(
                                    ValueType::I64,
                                    p.inventory.iter().map(|&v| Value::I64(v as i64)).collect(),
                                ),
                            ),
                        ],
                    )
                    .unwrap();
                (k.clone(), Entry::from(val))
            })
            .chain(std::iter::once((
                "world_state".to_string(),
                Entry {
                    value: db
                        .make_struct(
                            "WorldState",
                            [
                                ("tick", Value::I64(world.tick as i64)),
                                ("weather", Value::Str(world.weather.clone())),
                                ("players_online", Value::I64(world.players_online as i64)),
                            ],
                        )
                        .unwrap(),
                    options: Some(EntryOptions {
                        capacity: Some(256),
                        ..EntryOptions::default()
                    }),
                },
            )))
            .collect();

        db.set_many(entries, EntryOptions::default()).unwrap();
        db.flush().unwrap();
    });

    let t_struct_typ_write = measure_median(repeats, 1, || {
        let flags = HeadFlags {
            struct_mode: true,
            ..HeadFlags::default()
        };
        let mut db =
            BinForge::create_file_with_magic(&struct_typ_path, flags, None, Some(*b"BNCH"))
                .unwrap();
        db.register_struct_full(
            "Player",
            ["id", "name", "hp", "pos", "inventory"]
                .into_iter()
                .map(|f| (f, EntryOptions::default())),
            Some(255),
        )
        .unwrap();
        db.register_struct_full(
            "WorldState",
            ["tick", "weather", "players_online"]
                .into_iter()
                .map(|f| (f, EntryOptions::default())),
            Some(255),
        )
        .unwrap();

        let entries: Vec<(String, Entry)> = players
            .iter()
            .map(|(k, p)| {
                let val = db
                    .make_struct(
                        "Player",
                        [
                            ("id", Value::U16(p.id)),
                            ("name", Value::Str(p.name.clone())),
                            ("hp", Value::U16(p.hp)),
                            (
                                "pos",
                                Value::Array(
                                    ValueType::F64,
                                    p.pos.iter().copied().map(Value::F64).collect(),
                                ),
                            ),
                            (
                                "inventory",
                                Value::Array(
                                    ValueType::U16,
                                    p.inventory.iter().copied().map(Value::U16).collect(),
                                ),
                            ),
                        ],
                    )
                    .unwrap();
                (k.clone(), Entry::from(val))
            })
            .chain(std::iter::once((
                "world_state".to_string(),
                Entry {
                    value: db
                        .make_struct(
                            "WorldState",
                            [
                                ("tick", Value::U8(world.tick)),
                                ("weather", Value::Str(world.weather.clone())),
                                ("players_online", Value::U16(world.players_online)),
                            ],
                        )
                        .unwrap(),
                    options: Some(EntryOptions {
                        capacity: Some(256),
                        ..EntryOptions::default()
                    }),
                },
            )))
            .collect();

        db.set_many(entries, EntryOptions::default()).unwrap();
        db.flush().unwrap();
    });

    // Typed struct + global compression + explicit seal() at the end
    let t_struct_global_write = measure_median(repeats, 1, || {
        let flags = HeadFlags {
            struct_mode: true,
            global_compress: true,
            ..HeadFlags::default()
        };
        let mut db = BinForge::create_file(&struct_global_path, flags, None).unwrap();
        let inv_opts = EntryOptions {
            compress: true,
            ..EntryOptions::default()
        };
        db.register_struct_full(
            "Player",
            [
                ("id", EntryOptions::default()),
                ("name", EntryOptions::default()),
                ("hp", EntryOptions::default()),
                ("pos", EntryOptions::default()),
                ("inventory", inv_opts),
            ],
            Some(255),
        )
        .unwrap();
        db.register_struct_full(
            "WorldState",
            ["tick", "weather", "players_online"]
                .into_iter()
                .map(|f| (f, EntryOptions::default())),
            Some(255),
        )
        .unwrap();

        let entries: Vec<(String, Entry)> = players
            .iter()
            .map(|(k, p)| {
                let val = db
                    .make_struct(
                        "Player",
                        [
                            ("id", Value::U16(p.id)),
                            ("name", Value::Str(p.name.clone())),
                            ("hp", Value::U16(p.hp)),
                            (
                                "pos",
                                Value::Array(
                                    ValueType::F64,
                                    p.pos.iter().copied().map(Value::F64).collect(),
                                ),
                            ),
                            (
                                "inventory",
                                Value::Array(
                                    ValueType::U16,
                                    p.inventory.iter().copied().map(Value::U16).collect(),
                                ),
                            ),
                        ],
                    )
                    .unwrap();
                (k.clone(), Entry::from(val))
            })
            .chain(std::iter::once((
                "world_state".to_string(),
                Entry {
                    value: db
                        .make_struct(
                            "WorldState",
                            [
                                ("tick", Value::U8(world.tick)),
                                ("weather", Value::Str(world.weather.clone())),
                                ("players_online", Value::U16(world.players_online)),
                            ],
                        )
                        .unwrap(),
                    options: Some(EntryOptions {
                        capacity: Some(256),
                        ..EntryOptions::default()
                    }),
                },
            )))
            .collect();

        db.set_many(entries, EntryOptions::default()).unwrap();
        db.seal().unwrap();
    });

    // Verify global hash on opened archives
    {
        let opened = BinForge::open_file(&struct_global_path, None)?;
        assert!(opened.verify_global_hash()?);
    }

    // 2. Point updates + flush
    let t_json_edit = measure_median(repeats, 1, || {
        for tick in 1..=num_edits {
            let f = File::open(&json_path).unwrap();
            let mut v: serde_json::Value = serde_json::from_reader(BufReader::new(f)).unwrap();
            v["world_state"]["tick"] = serde_json::json!(tick as u8);
            let out = File::create(&json_path).unwrap();
            serde_json::to_writer(BufWriter::new(out), &v).unwrap();
        }
    });

    let t_map_edit = measure_median(repeats, 1, || {
        let mut db = BinForge::open_file(&map_path, None).unwrap();
        for tick in 1..=num_edits {
            let w = WorldState {
                tick: (tick % 255) as u8,
                weather: "rain".to_string(),
                players_online: world.players_online,
            };
            db.set_with(
                "world_state",
                world_to_value(&w, false),
                EntryOptions {
                    capacity: Some(256),
                    ..EntryOptions::default()
                },
            )
            .unwrap();
            db.flush().unwrap();
        }
    });

    let t_struct_edit = measure_median(repeats, 1, || {
        let mut db = BinForge::open_file(&struct_typ_path, None).unwrap();
        for tick in 1..=num_edits {
            let w_val = db
                .make_struct(
                    "WorldState",
                    [
                        ("tick", Value::U8((tick % 255) as u8)),
                        ("weather", Value::Str("rain".to_string())),
                        ("players_online", Value::U16(world.players_online)),
                    ],
                )
                .unwrap();
            db.set_with(
                "world_state",
                w_val,
                EntryOptions {
                    capacity: Some(256),
                    ..EntryOptions::default()
                },
            )
            .unwrap();
            db.flush().unwrap();
        }
    });

    // 3. 100 point reads (mmap for BinForge, full parse for JSON)
    let t_json_point_read = measure_median(repeats, 1, || {
        let mut sink = None;
        for _ in 0..100 {
            let f = File::open(&json_path).unwrap();
            let v: serde_json::Value = serde_json::from_reader(BufReader::new(f)).unwrap();
            sink = v.get(&sample_key).cloned();
        }
        std::hint::black_box(sink);
    });

    let t_map_point_read = measure_median(repeats, 1, || {
        let mut db = BinForge::open_mmap(&map_cmp_path, None).unwrap();
        let mut sink = None;
        for _ in 0..100 {
            sink = Some(db.get_value(&sample_key).unwrap());
        }
        std::hint::black_box(sink);
    });

    let t_struct_point_read = measure_median(repeats, 1, || {
        let mut db = BinForge::open_mmap(&struct_typ_path, None).unwrap();
        assert_eq!(db.custom_magic(), Some(b"BNCH"));
        let mut sink = None;
        for _ in 0..100 {
            sink = Some(db.get_value(&sample_key).unwrap());
        }
        std::hint::black_box(sink);
    });

    // 4. Full DB read (parallel mmap for BinForge)
    let t_json_full_read = measure_median(repeats, 1, || {
        let f = File::open(&json_path).unwrap();
        let v: serde_json::Value = serde_json::from_reader(BufReader::new(f)).unwrap();
        std::hint::black_box(v);
    });

    let t_map_full_read = measure_median(repeats, 1, || {
        let db = BinForge::open_mmap(&map_cmp_path, None).unwrap();
        let all = db.get_all().unwrap();
        std::hint::black_box(all);
    });

    let t_struct_full_read = measure_median(repeats, 1, || {
        let db = BinForge::open_mmap(&struct_typ_path, None).unwrap();
        let all = db.get_all().unwrap();
        std::hint::black_box(all);
    });

    let ratio = |a: Duration, b: Duration| a.as_secs_f64() / b.as_secs_f64();

    println!("\n{}", "=".repeat(102));
    println!(
        "{:<38} | {:>11} | {:>11} | {:>11} | {:>11}",
        "Scenario", "JSON", "Map(cmp)", "Struct(typ)", "Struct/JSON"
    );
    println!("{}", "-".repeat(102));
    println!(
        "{:<38} | {} | {} | {} | {:10.1}x",
        "1. Full write (default i64)",
        fmt_ms(t_json_write),
        fmt_ms(t_map_write),
        fmt_ms(t_struct_write),
        ratio(t_json_write, t_struct_write)
    );
    println!(
        "{:<38} | {} | {} | {} | {:10.1}x",
        "   Full write (compact / typed ints)",
        fmt_ms(t_json_write),
        fmt_ms(t_map_cmp_write),
        fmt_ms(t_struct_typ_write),
        ratio(t_json_write, t_struct_typ_write)
    );
    println!(
        "{:<38} | {} | {} | {} | {:10.1}x",
        "   Full write (global Zstd + seal)",
        fmt_ms(t_json_write),
        fmt_ms(t_map_global_write),
        fmt_ms(t_struct_global_write),
        ratio(t_json_write, t_struct_global_write)
    );
    println!(
        "{:<38} | {} | {} | {} | {:10.1}x",
        format!("2. {num_edits} point updates + flush"),
        fmt_ms(t_json_edit),
        fmt_ms(t_map_edit),
        fmt_ms(t_struct_edit),
        ratio(t_json_edit, t_struct_edit)
    );
    println!(
        "{:<38} | {} | {} | {} | {:10.1}x",
        "3. 100 point reads (mmap)",
        fmt_ms(t_json_point_read),
        fmt_ms(t_map_point_read),
        fmt_ms(t_struct_point_read),
        ratio(t_json_point_read, t_struct_point_read)
    );
    println!(
        "{:<38} | {} | {} | {} | {:10.1}x",
        "4. Full DB read (parallel mmap)",
        fmt_ms(t_json_full_read),
        fmt_ms(t_map_full_read),
        fmt_ms(t_struct_full_read),
        ratio(t_json_full_read, t_struct_full_read)
    );
    println!("{}", "=".repeat(102));

    let json_kb = kb(&json_path);
    let map_kb = kb(&map_path);
    let map_cmp_kb = kb(&map_cmp_path);
    let map_global_kb = kb(&map_global_path);
    let struct_kb = kb(&struct_path);
    let struct_typ_kb = kb(&struct_typ_path);
    let struct_global_kb = kb(&struct_global_path);
    let saved_vs_map = (1.0 - struct_typ_kb / map_cmp_kb) * 100.0;
    let saved_vs_json = (1.0 - struct_typ_kb / json_kb) * 100.0;

    println!(
        "Disk size:\n  JSON                       = {json_kb:6.1} KB\n  BinForge (Map, i64)        = {map_kb:6.1} KB\n  BinForge (Map, compact)    = {map_cmp_kb:6.1} KB\n  BinForge (Map + glob Zstd) = {map_global_kb:6.1} KB\n  BinForge (Struct, i64)     = {struct_kb:6.1} KB\n  BinForge (Struct, typed)   = {struct_typ_kb:6.1} KB  (-{saved_vs_map:.1}% vs Map(cmp), -{saved_vs_json:.1}% vs JSON)\n  BinForge (Struct + glob Zstd)= {struct_global_kb:6.1} KB"
    );

    Ok(())
}
