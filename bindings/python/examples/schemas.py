import os
import tempfile
from dataclasses import dataclass

from binforge import (
    Archive,
    Reader,
    decode_dataclass,
    decode_versioned,
    encode_dataclass,
    encode_versioned,
    f32,
    schema_id,
    u8,
    u16,
)


@dataclass
class Vec2:
    x: f32
    y: f32


@dataclass
class PlayerV1:
    id: u16
    name: str
    hp: u8
    pos: Vec2
    inventory: list[u16]


@dataclass
class PlayerV2:
    id: u16
    name: str
    hp: u8
    pos: Vec2
    inventory: list[u16]
    mana: u8 = 50


def main() -> None:
    player = PlayerV1(
        id=42,
        name="Enot",
        hp=95,
        pos=Vec2(x=12.5, y=-3.25),
        inventory=[101, 205, 309],
    )

    with tempfile.TemporaryDirectory() as tmp:
        db_path = os.path.join(tmp, "schemas.bfrg")

        flat_bytes = encode_dataclass(player)
        versioned_bytes = encode_versioned(player)

        print(f"Flat size      : {len(flat_bytes)} bytes")
        print(f"Versioned size : {len(versioned_bytes)} bytes")
        print(f"PlayerV1 ID    : {schema_id(PlayerV1):#010x}")
        print(f"PlayerV2 ID    : {schema_id(PlayerV2):#010x}")

        with Archive(db_path) as a:
            a.set_bytes("player_flat", flat_bytes)
            a.set_bytes("player_ver", versioned_bytes)

        r = Reader(db_path)

        raw_flat = r.get_bytes("player_flat")
        assert raw_flat is not None
        print("\nFlat restored  :", decode_dataclass(PlayerV1, raw_flat))

        raw_ver = r.get_bytes("player_ver")
        assert raw_ver is not None
        print("Ver  restored  :", decode_versioned(PlayerV1, raw_ver))

        try:
            decode_versioned(PlayerV2, raw_ver, strict=True)
        except ValueError as err:
            print(f"\nStrict mismatch caught: {err}")

        migrated = decode_versioned(PlayerV2, raw_ver, strict=False)
        print("Migrated V1->V2:", migrated)


if __name__ == "__main__":
    main()
