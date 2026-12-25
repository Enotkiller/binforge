use std::collections::HashMap;
use std::hint::black_box;

use binforge::{Decode, Encode, EntryOptions, Reader, Writer};
use criterion::{criterion_group, criterion_main, Criterion};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Encode, Decode, Serialize, Deserialize)]
struct Player {
    id: u16,
    name: String,
    hp: u16,
    pos: Vec<f32>,
    inventory: Vec<u16>,
}

#[derive(Debug, Clone, PartialEq, Encode, Decode, Serialize, Deserialize)]
struct WorldState {
    tick: u8,
    weather: String,
    players_online: u16,
}

#[derive(Serialize, Deserialize)]
struct FullSnapshot {
    players: HashMap<String, Player>,
    world_state: WorldState,
}

fn generate_dataset(n: usize) -> (Vec<(String, Player)>, WorldState) {
    let mut players = Vec::with_capacity(n);
    for i in 0..n {
        players.push((
            format!("player_{i}"),
            Player {
                id: (i % 65535) as u16,
                name: format!("player_name_{i:04}"),
                hp: ((i * 37) % 990 + 10) as u16,
                pos: vec![(i as f32) * 0.5 - 500.0, (i as f32) * 0.25 - 250.0],
                inventory: (0..8).map(|j| ((i + j) % 500 + 1) as u16).collect(),
            },
        ));
    }

    let world = WorldState {
        tick: 0,
        weather: "clear".to_string(),
        players_online: n.min(65535) as u16,
    };

    (players, world)
}

fn bench_formats(c: &mut Criterion) {
    let n = 5_000;
    let num_edits = 100;
    let (players, world) = generate_dataset(n);
    let sample_key = format!("player_{}", n / 2);

    let snapshot = FullSnapshot {
        players: players.iter().cloned().collect(),
        world_state: world.clone(),
    };

    let tmp = std::env::temp_dir();
    let bf_path = tmp.join("bench_plain.bfrg");
    let bf_zstd_path = tmp.join("bench_zstd.bfrg");
    let bf_global_path = tmp.join("bench_global_zstd.bfrg");
    let json_path = tmp.join("bench_data.json");
    let postcard_path = tmp.join("bench_data.pc");

    let mut write_group = c.benchmark_group("1_full_write_5k");

    write_group.bench_function("binforge_plain", |b| {
        b.iter(|| {
            let mut w = Writer::create(&bf_path, None, None).unwrap();
            for (k, p) in &players {
                w.set(k.as_str(), black_box(p)).unwrap();
            }
            w.set_with(
                "world_state",
                black_box(&world),
                EntryOptions::new().capacity(256),
            )
            .unwrap();
            w.close().unwrap();
        });
    });

    write_group.bench_function("binforge_zstd3", |b| {
        b.iter(|| {
            let mut w = Writer::create(&bf_zstd_path, None, None).unwrap();
            for (k, p) in &players {
                w.set_with(k.as_str(), black_box(p), EntryOptions::new().compress(3))
                    .unwrap();
            }
            w.set_with(
                "world_state",
                black_box(&world),
                EntryOptions::new().compress(3).capacity(256),
            )
            .unwrap();
            w.close().unwrap();
        });
    });

    write_group.bench_function("binforge_global_zstd3", |b| {
        b.iter(|| {
            let mut w = Writer::create(&bf_global_path, None, None).unwrap();
            for (k, p) in &players {
                w.set(k.as_str(), black_box(p)).unwrap();
            }
            w.set("world_state", black_box(&world)).unwrap();
            w.seal(Some(3), false).unwrap();
        });
    });

    write_group.bench_function("serde_json", |b| {
        b.iter(|| {
            let bytes = serde_json::to_vec(black_box(&snapshot)).unwrap();
            std::fs::write(&json_path, bytes).unwrap();
        });
    });

    write_group.bench_function("postcard", |b| {
        b.iter(|| {
            let bytes = postcard::to_allocvec(black_box(&snapshot)).unwrap();
            std::fs::write(&postcard_path, bytes).unwrap();
        });
    });

    write_group.finish();

    println!("\n--- File sizes ({n} players + world_state) ---");
    for (label, p) in [
        ("binforge_plain", &bf_path),
        ("binforge_zstd3", &bf_zstd_path),
        ("binforge_global", &bf_global_path),
        ("serde_json", &json_path),
        ("postcard", &postcard_path),
    ] {
        let kb = std::fs::metadata(p)
            .map(|m| m.len() as f64 / 1024.0)
            .unwrap_or(0.0);
        println!("{label:16}: {kb:8.1} KB");
    }
    println!("----------------------------------------------\n");

    let mut edit_group = c.benchmark_group("2_point_updates_100");

    edit_group.bench_function("binforge_plain_inplace", |b| {
        let mut w = Writer::create(&bf_path, None, None).unwrap();
        for (k, p) in &players {
            w.set(k.as_str(), p).unwrap();
        }
        w.set_with("world_state", &world, EntryOptions::new().capacity(256))
            .unwrap();
        w.commit().unwrap();

        b.iter(|| {
            for tick in 1..=num_edits {
                let updated = WorldState {
                    tick: (tick % 255) as u8,
                    weather: "rain".to_string(),
                    players_online: world.players_online,
                };
                w.set("world_state", black_box(&updated)).unwrap();
                w.commit().unwrap();
            }
        });
    });

    edit_group.bench_function("binforge_zstd3_inplace", |b| {
        let mut w = Writer::create(&bf_zstd_path, None, None).unwrap();
        for (k, p) in &players {
            w.set_with(k.as_str(), p, EntryOptions::new().compress(3))
                .unwrap();
        }
        w.set_with(
            "world_state",
            &world,
            EntryOptions::new().compress(3).capacity(256),
        )
        .unwrap();
        w.commit().unwrap();

        b.iter(|| {
            for tick in 1..=num_edits {
                let updated = WorldState {
                    tick: (tick % 255) as u8,
                    weather: "rain".to_string(),
                    players_online: world.players_online,
                };
                w.set_with(
                    "world_state",
                    black_box(&updated),
                    EntryOptions::new().compress(3).capacity(256),
                )
                .unwrap();
                w.commit().unwrap();
            }
        });
    });

    edit_group.bench_function("binforge_global_zstd3_rewrite", |b| {
        b.iter(|| {
            for tick in 1..=num_edits {
                let r = Reader::open(&bf_global_path, None, None).unwrap();
                let mut w = Writer::create(&bf_global_path, None, None).unwrap();
                for (k, _) in &players {
                    if let Some(p) = r.get::<Player>(k).unwrap() {
                        w.set(k.as_str(), &p).unwrap();
                    }
                }
                let updated = WorldState {
                    tick: (tick % 255) as u8,
                    weather: "rain".to_string(),
                    players_online: world.players_online,
                };
                w.set("world_state", black_box(&updated)).unwrap();
                w.seal(Some(3), false).unwrap();
            }
        });
    });

    edit_group.bench_function("serde_json", |b| {
        b.iter(|| {
            for tick in 1..=num_edits {
                let raw = std::fs::read(&json_path).unwrap();
                let mut data: FullSnapshot = serde_json::from_slice(&raw).unwrap();
                data.world_state.tick = (tick % 255) as u8;
                let out = serde_json::to_vec(&data).unwrap();
                std::fs::write(&json_path, out).unwrap();
            }
        });
    });

    edit_group.bench_function("postcard", |b| {
        b.iter(|| {
            for tick in 1..=num_edits {
                let raw = std::fs::read(&postcard_path).unwrap();
                let mut data: FullSnapshot = postcard::from_bytes(&raw).unwrap();
                data.world_state.tick = (tick % 255) as u8;
                let out = postcard::to_allocvec(&data).unwrap();
                std::fs::write(&postcard_path, out).unwrap();
            }
        });
    });

    edit_group.finish();

    let mut point_group = c.benchmark_group("3_point_reads_100");

    point_group.bench_function("binforge_plain_mmap", |b| {
        let r = Reader::open(&bf_path, None, None).unwrap();
        b.iter(|| {
            for _ in 0..100 {
                black_box(r.get::<Player>(&sample_key).unwrap());
            }
        });
    });

    point_group.bench_function("binforge_zstd3_mmap", |b| {
        let r = Reader::open(&bf_zstd_path, None, None).unwrap();
        b.iter(|| {
            for _ in 0..100 {
                black_box(r.get::<Player>(&sample_key).unwrap());
            }
        });
    });

    point_group.bench_function("binforge_global_zstd3", |b| {
        let r = Reader::open(&bf_global_path, None, None).unwrap();
        b.iter(|| {
            for _ in 0..100 {
                black_box(r.get::<Player>(&sample_key).unwrap());
            }
        });
    });

    point_group.bench_function("serde_json", |b| {
        b.iter(|| {
            for _ in 0..100 {
                let raw = std::fs::read(&json_path).unwrap();
                let data: FullSnapshot = serde_json::from_slice(&raw).unwrap();
                black_box(data.players.get(&sample_key));
            }
        });
    });

    point_group.bench_function("postcard", |b| {
        b.iter(|| {
            for _ in 0..100 {
                let raw = std::fs::read(&postcard_path).unwrap();
                let data: FullSnapshot = postcard::from_bytes(&raw).unwrap();
                black_box(data.players.get(&sample_key));
            }
        });
    });

    point_group.finish();

    for p in [
        bf_path,
        bf_zstd_path,
        bf_global_path,
        json_path,
        postcard_path,
    ] {
        let _ = std::fs::remove_file(p);
    }
}

criterion_group!(benches, bench_formats);
criterion_main!(benches);
