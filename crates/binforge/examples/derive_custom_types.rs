use std::collections::HashMap;

use binforge::{BResult, Decode, Encode, EntryOptions, Reader, Writer};
use binforge_format::{BFResult, FormatError, take};

// --- 1. Derived structs (nested + Vec + HashMap) ---

#[derive(Debug, Clone, PartialEq, Encode, Decode)]
struct Vec3 {
    x: f32,
    y: f32,
    z: f32,
}

#[derive(Debug, Clone, PartialEq, Encode, Decode)]
struct Item {
    id: u32,
    name: String,
    quantity: u16,
}

#[derive(Debug, Clone, PartialEq, Encode, Decode)]
struct Character {
    name: String,
    level: u16,
    alive: bool,
    position: Vec3,
    inventory: Vec<Item>,
    stats: HashMap<String, i32>,
}

// --- 2. Manual Encode/Decode for an enum ---

#[derive(Debug, Clone, PartialEq)]
enum GameMode {
    Survival,
    Creative,
    Hardcore { lives: u8 },
}

impl Encode for GameMode {
    const TYPE_ID: u8 = 0xD0;

    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            GameMode::Survival => out.push(0),
            GameMode::Creative => out.push(1),
            GameMode::Hardcore { lives } => {
                out.push(2);
                lives.encode(out);
            }
        }
    }
}

impl Decode for GameMode {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        match take(input, 1)?[0] {
            0 => Ok(GameMode::Survival),
            1 => Ok(GameMode::Creative),
            2 => Ok(GameMode::Hardcore {
                lives: u8::decode(input)?,
            }),
            other => Err(FormatError::UnknownType(other)),
        }
    }
}

// --- 3. Manual Encode/Decode for a tuple struct ---

#[derive(Debug, Clone, PartialEq)]
struct Color(u8, u8, u8);

impl Encode for Color {
    const TYPE_ID: u8 = 0xD1;

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&[self.0, self.1, self.2]);
    }
}

impl Decode for Color {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let b = take(input, 3)?;
        Ok(Color(b[0], b[1], b[2]))
    }
}

fn main() -> BResult<()> {
    let path = std::env::temp_dir().join("binforge_derive_demo.bfrg");

    let stats = HashMap::from([("strength".to_string(), 18), ("agility".to_string(), 14)]);

    let hero = Character {
        name: "Enot".to_string(),
        level: 42,
        alive: true,
        position: Vec3 {
            x: 12.5,
            y: 64.0,
            z: -3.25,
        },
        inventory: vec![
            Item {
                id: 1,
                name: "Iron Sword".to_string(),
                quantity: 1,
            },
            Item {
                id: 2,
                name: "Health Potion".to_string(),
                quantity: 5,
            },
        ],
        stats,
    };

    let mode = GameMode::Hardcore { lives: 3 };
    let banner_color = Color(255, 140, 0);

    {
        let mut w = Writer::create(&path, None, None)?;
        w.set_with("hero", &hero, EntryOptions::new().compress(3).hash())?;
        w.set("mode", &mode)?;
        w.set("banner_color", &banner_color)?;
        w.close()?;
    }

    let r = Reader::open(&path, None, None)?;
    let loaded_hero: Option<Character> = r.get("hero")?;
    let loaded_mode: Option<GameMode> = r.get("mode")?;
    let loaded_color: Option<Color> = r.get("banner_color")?;

    assert_eq!(loaded_hero.as_ref(), Some(&hero));
    assert_eq!(loaded_mode.as_ref(), Some(&mode));
    assert_eq!(loaded_color.as_ref(), Some(&banner_color));
    assert!(r.verify("hero", None)?);

    println!("Hero  : {loaded_hero:?}");
    println!("Mode  : {loaded_mode:?}");
    println!("Color : {loaded_color:?}");

    let _ = std::fs::remove_file(&path);
    Ok(())
}
