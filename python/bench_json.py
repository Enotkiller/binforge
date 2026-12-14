import argparse
import json
import random
import statistics
import string
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from binforge import BinForge, Record


@dataclass
class Player:
    id: int
    name: str
    hp: int
    pos: list[float]
    inventory: list[int]


@dataclass
class WorldState:
    tick: int
    weather: str
    players_online: int


def generate_dataset(n: int) -> tuple[dict[str, Player], WorldState]:
    rng = random.Random(42)
    alphabet = string.ascii_letters
    players: dict[str, Player] = {}

    for i in range(n):
        players[f"player_{i}"] = Player(
            id=i % 65535,
            name="".join(rng.choices(alphabet, k=16)),
            hp=rng.randint(10, 1000),
            pos=[rng.uniform(-500.0, 500.0), rng.uniform(-500.0, 500.0)],
            inventory=[rng.randint(1, 500) for _ in range(8)],
        )

    world = WorldState(
        tick=0,
        weather="clear",
        players_online=min(n, 65535),
    )
    return players, world


def player_to_dict(p: Player, compact: bool) -> dict:
    if compact:
        return {
            "id": Record.u16(p.id),
            "name": p.name,
            "hp": Record.u16(p.hp),
            "pos": p.pos,
            "inventory": [Record.u16(x) for x in p.inventory],
        }
    return {
        "id": p.id,
        "name": p.name,
        "hp": p.hp,
        "pos": p.pos,
        "inventory": p.inventory,
    }


def world_to_dict(w: WorldState, compact: bool) -> dict:
    if compact:
        return {
            "tick": Record.u8(w.tick),
            "weather": w.weather,
            "players_online": Record.u16(w.players_online),
        }
    return {
        "tick": w.tick,
        "weather": w.weather,
        "players_online": w.players_online,
    }


def player_to_json_obj(p: Player) -> dict:
    return {
        "id": p.id,
        "name": p.name,
        "hp": p.hp,
        "pos": p.pos,
        "inventory": p.inventory,
    }


def world_to_json_obj(w: WorldState) -> dict:
    return {
        "tick": w.tick,
        "weather": w.weather,
        "players_online": w.players_online,
    }


def measure_median_ms(fn, repeats: int = 3, warmup: int = 1) -> float:
    for _ in range(warmup):
        fn()
    samples = []
    for _ in range(repeats):
        t0 = time.perf_counter()
        fn()
        samples.append((time.perf_counter() - t0) * 1000.0)
    return statistics.median(samples)


def kb(path: Path) -> float:
    return path.stat().st_size / 1024.0 if path.exists() else 0.0


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--records", type=int, default=5000)
    parser.add_argument("--edits", type=int, default=100)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()

    n = args.records
    num_edits = args.edits
    repeats = args.repeats

    print(
        f"Preparing dataset: {n} Player structs + WorldState (median of {repeats} runs, warmup=1)..."
    )

    players, world = generate_dataset(n)
    sample_key = f"player_{n // 2}"

    json_payload = {k: player_to_json_obj(v) for k, v in players.items()}
    json_payload["world_state"] = world_to_json_obj(world)

    map_raw_entries = {k: player_to_dict(v, False) for k, v in players.items()}
    map_raw_entries["world_state"] = world_to_dict(world, False)

    map_cmp_entries = {k: player_to_dict(v, True) for k, v in players.items()}
    map_cmp_entries["world_state"] = world_to_dict(world, True)

    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        json_path = base / "data.json"
        map_path = base / "map.bfrg"
        map_cmp_path = base / "map_cmp.bfrg"
        map_glob_path = base / "map_glob.bfrg"
        struct_path = base / "struct.bfrg"
        struct_typ_path = base / "struct_typ.bfrg"
        struct_glob_path = base / "struct_glob.bfrg"

        # 1. Full write
        t_json_write = measure_median_ms(
            lambda: json_path.write_text(json.dumps(json_payload), encoding="utf-8"),
            repeats=repeats,
        )

        def write_map_default():
            with BinForge.create(str(map_path)) as db:
                db.set_many(map_raw_entries)

        def write_map_compact():
            with BinForge.create(str(map_cmp_path)) as db:
                db.set_many(map_cmp_entries)

        def write_map_global_seal():
            with BinForge.create(str(map_glob_path), global_compress=True) as db:
                db.set_many(map_cmp_entries)
                db.seal()

        def write_struct_default():
            with BinForge.create(str(struct_path), struct_mode=True) as db:
                db.register_struct("Player", ["id", "name", "hp", "pos", "inventory"])
                db.register_struct("WorldState", ["tick", "weather", "players_online"])
                batch: dict[str, Any] = {
                    k: {
                        "id": p.id,
                        "name": p.name,
                        "hp": p.hp,
                        "pos": p.pos,
                        "inventory": p.inventory,
                    }
                    for k, p in players.items()
                }
                batch["world_state"] = Record(
                    {
                        "tick": world.tick,
                        "weather": world.weather,
                        "players_online": world.players_online,
                    }
                ).capacity(256)
                db.set_many(batch)

        def write_struct_typed():
            with BinForge.create(
                str(struct_typ_path),
                struct_mode=True,
                custom_magic=b"BNCH",
            ) as db:
                db.register_struct(
                    "Player",
                    ["id", "name", "hp", "pos", "inventory"],
                    field_opts={
                        "id": Record.u16(),
                        "hp": Record.u16(),
                        "inventory": Record.u16(),
                    },
                )
                db.register_struct(
                    "WorldState",
                    ["tick", "weather", "players_online"],
                    field_opts={
                        "tick": Record.u8(),
                        "players_online": Record.u16(),
                    },
                )
                batch: dict[str, Any] = {
                    k: {
                        "id": Record.u16(p.id),
                        "name": p.name,
                        "hp": Record.u16(p.hp),
                        "pos": p.pos,
                        "inventory": [Record.u16(x) for x in p.inventory],
                    }
                    for k, p in players.items()
                }
                batch["world_state"] = Record(
                    {
                        "tick": Record.u8(world.tick),
                        "weather": world.weather,
                        "players_online": Record.u16(world.players_online),
                    }
                ).capacity(256)
                db.set_many(batch)

        def write_struct_global_seal():
            with BinForge.create(
                str(struct_glob_path),
                struct_mode=True,
                global_compress=True,
            ) as db:
                db.register_struct(
                    "Player",
                    ["id", "name", "hp", "pos", "inventory"],
                    field_opts={
                        "id": Record.u16(),
                        "hp": Record.u16(),
                        "inventory": Record.u16(),
                    },
                )
                db.register_struct(
                    "WorldState",
                    ["tick", "weather", "players_online"],
                    field_opts={
                        "tick": Record.u8(),
                        "players_online": Record.u16(),
                    },
                )
                batch: dict[str, Any] = {
                    k: {
                        "id": Record.u16(p.id),
                        "name": p.name,
                        "hp": Record.u16(p.hp),
                        "pos": p.pos,
                        "inventory": [Record.u16(x) for x in p.inventory],
                    }
                    for k, p in players.items()
                }
                batch["world_state"] = Record(
                    {
                        "tick": Record.u8(world.tick),
                        "weather": world.weather,
                        "players_online": Record.u16(world.players_online),
                    }
                ).capacity(256)
                db.set_many(batch)
                db.seal()

        t_map_write = measure_median_ms(write_map_default, repeats=repeats)
        t_map_cmp_write = measure_median_ms(write_map_compact, repeats=repeats)
        t_map_glob_write = measure_median_ms(write_map_global_seal, repeats=repeats)

        t_struct_write = measure_median_ms(write_struct_default, repeats=repeats)
        t_struct_typ_write = measure_median_ms(write_struct_typed, repeats=repeats)
        t_struct_glob_write = measure_median_ms(
            write_struct_global_seal, repeats=repeats
        )

        with BinForge.open(str(struct_glob_path)) as opened_glob:
            assert opened_glob.global_compress is True
            assert opened_glob.has_global_hash is True
            assert opened_glob.verify_global_hash() is True

        # 2. Point updates + flush
        def edit_json():
            for tick in range(1, num_edits + 1):
                data = json.loads(json_path.read_text(encoding="utf-8"))
                data["world_state"]["tick"] = tick % 255
                json_path.write_text(json.dumps(data), encoding="utf-8")

        def edit_map():
            with BinForge.open(str(map_path)) as db:
                for tick in range(1, num_edits + 1):
                    db.set(
                        "world_state",
                        Record(
                            {
                                "tick": tick % 255,
                                "weather": "rain",
                                "players_online": world.players_online,
                            }
                        ).capacity(256),
                    )
                    db.flush()

        def edit_struct():
            with BinForge.open(str(struct_typ_path)) as db:
                for tick in range(1, num_edits + 1):
                    db.set(
                        "world_state",
                        Record(
                            {
                                "tick": Record.u8(tick % 255),
                                "weather": "rain",
                                "players_online": Record.u16(world.players_online),
                            }
                        ).capacity(256),
                    )
                    db.flush()

        t_json_edit = measure_median_ms(edit_json, repeats=repeats)
        t_map_edit = measure_median_ms(edit_map, repeats=repeats)
        t_struct_edit = measure_median_ms(edit_struct, repeats=repeats)

        # 3. 100 point reads (mmap)
        def point_read_json():
            sink = None
            for _ in range(100):
                data = json.loads(json_path.read_text(encoding="utf-8"))
                sink = data.get(sample_key)
            return sink

        def point_read_map():
            db = BinForge.open_mmap(str(map_cmp_path))
            sink = None
            for _ in range(100):
                sink = db.get(sample_key)
            return sink

        def point_read_struct():
            db = BinForge.open_mmap(str(struct_typ_path))
            assert db.custom_magic == b"BNCH"
            sink = None
            for _ in range(100):
                sink = db.get(sample_key)
            return sink

        t_json_point = measure_median_ms(point_read_json, repeats=repeats)
        t_map_point = measure_median_ms(point_read_map, repeats=repeats)
        t_struct_point = measure_median_ms(point_read_struct, repeats=repeats)

        # 4. Full DB read (parallel mmap)
        def full_read_json():
            return json.loads(json_path.read_text(encoding="utf-8"))

        def full_read_map():
            db = BinForge.open_mmap(str(map_cmp_path))
            return db.get_all()

        def full_read_struct():
            db = BinForge.open_mmap(str(struct_typ_path))
            return db.get_all()

        t_json_full = measure_median_ms(full_read_json, repeats=repeats)
        t_map_full = measure_median_ms(full_read_map, repeats=repeats)
        t_struct_full = measure_median_ms(full_read_struct, repeats=repeats)

        print("\n" + "=" * 102)
        print(
            f"{'Scenario':<38} | {'JSON':>11} | {'Map(cmp)':>11} | {'Struct(typ)':>11} | {'Struct/JSON':>11}"
        )
        print("-" * 102)
        print(
            f"{'1. Full write (default i64)':<38} | {t_json_write:8.2f} ms | {t_map_write:8.2f} ms | {t_struct_write:8.2f} ms | {t_json_write / t_struct_write:10.1f}x"
        )
        print(
            f"{'   Full write (compact / typed ints)':<38} | {t_json_write:8.2f} ms | {t_map_cmp_write:8.2f} ms | {t_struct_typ_write:8.2f} ms | {t_json_write / t_struct_typ_write:10.1f}x"
        )
        print(
            f"{'   Full write (global Zstd + seal)':<38} | {t_json_write:8.2f} ms | {t_map_glob_write:8.2f} ms | {t_struct_glob_write:8.2f} ms | {t_json_write / t_struct_glob_write:10.1f}x"
        )
        print(
            f"{f'2. {num_edits} point updates + flush':<38} | {t_json_edit:8.2f} ms | {t_map_edit:8.2f} ms | {t_struct_edit:8.2f} ms | {t_json_edit / t_struct_edit:10.1f}x"
        )
        print(
            f"{'3. 100 point reads (mmap)':<38} | {t_json_point:8.2f} ms | {t_map_point:8.2f} ms | {t_struct_point:8.2f} ms | {t_json_point / t_struct_point:10.1f}x"
        )
        print(
            f"{'4. Full DB read (parallel mmap)':<38} | {t_json_full:8.2f} ms | {t_map_full:8.2f} ms | {t_struct_full:8.2f} ms | {t_json_full / t_struct_full:10.1f}x"
        )
        print("=" * 102)

        json_kb = kb(json_path)
        map_kb = kb(map_path)
        map_cmp_kb = kb(map_cmp_path)
        map_glob_kb = kb(map_glob_path)
        struct_kb = kb(struct_path)
        struct_typ_kb = kb(struct_typ_path)
        struct_glob_kb = kb(struct_glob_path)

        pct_vs_map = ((struct_typ_kb / map_cmp_kb) - 1.0) * 100.0 if map_cmp_kb else 0.0
        pct_vs_json = ((struct_typ_kb / json_kb) - 1.0) * 100.0 if json_kb else 0.0

        print(
            f"Disk size:\n"
            f"  JSON                       = {json_kb:6.1f} KB\n"
            f"  BinForge (Map, i64)        = {map_kb:6.1f} KB\n"
            f"  BinForge (Map, compact)    = {map_cmp_kb:6.1f} KB\n"
            f"  BinForge (Map + glob Zstd) = {map_glob_kb:6.1f} KB\n"
            f"  BinForge (Struct, i64)     = {struct_kb:6.1f} KB\n"
            f"  BinForge (Struct, typed)   = {struct_typ_kb:6.1f} KB  ({pct_vs_map:+.1f}% vs Map(cmp), {pct_vs_json:+.1f}% vs JSON)\n"
            f"  BinForge (Struct + glob Zstd)= {struct_glob_kb:6.1f} KB"
        )


if __name__ == "__main__":
    main()
