import json
import os
import random
import string
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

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


def generate_dataset(n: int = 5000) -> tuple[dict[str, object], dict[str, object]]:
    rng = random.Random(42)
    struct_data: dict[str, object] = {}
    json_data: dict[str, object] = {}

    for i in range(n):
        p = Player(
            id=i,
            name="".join(rng.choices(string.ascii_letters, k=16)),
            hp=rng.randint(10, 1000),
            pos=[rng.uniform(-500.0, 500.0), rng.uniform(-500.0, 500.0)],
            inventory=[rng.randint(1, 500) for _ in range(8)],
        )
        struct_data[f"player_{i}"] = p
        json_data[f"player_{i}"] = asdict(p)

    ws = WorldState(tick=0, weather="clear", players_online=n)
    struct_data["world_state"] = Record(ws).capacity(256)
    json_data["world_state"] = asdict(ws)

    return struct_data, json_data


def fmt_ms(sec: float) -> str:
    return f"{sec * 1000:8.2f} ms"


def run_benchmark(num_records: int = 5000, num_edits: int = 100) -> None:
    print(f"Preparing dataset: {num_records} Player structs + WorldState...")
    struct_dataset, json_dataset = generate_dataset(num_records)

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        json_file = tmp_path / "data.json"
        bf_map_file = tmp_path / "data_map.bfrg"
        bf_map_zstd_file = tmp_path / "data_map_zstd.bfrg"
        bf_struct_file = tmp_path / "data_struct.bfrg"
        bf_struct_zstd_file = tmp_path / "data_struct_zstd.bfrg"

        # ------------------------------------------------------------------
        # 1. Full write from scratch
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump(json_dataset, f)
        t_json_write = time.perf_counter() - t0

        # Map Mode (schemaless)
        t0 = time.perf_counter()
        with BinForge.create(str(bf_map_file)) as db:
            db.set_many(struct_dataset)
        t_bf_map_write = time.perf_counter() - t0

        # Map Mode + Zstd
        t0 = time.perf_counter()
        with BinForge.create(str(bf_map_zstd_file)) as db:
            db.set_many(struct_dataset, default_opts=Record().compress())
        t_bf_map_zstd_write = time.perf_counter() - t0

        # Struct Mode (schema-based numeric indices)
        t0 = time.perf_counter()
        with BinForge.create(str(bf_struct_file), struct_mode=True) as db:
            db.register_struct(Player, field_capacity=255)
            db.register_struct(WorldState, field_capacity=255)
            db.set_many(struct_dataset)
        t_bf_struct_write = time.perf_counter() - t0

        # Struct Mode + Zstd
        t0 = time.perf_counter()
        with BinForge.create(str(bf_struct_zstd_file), struct_mode=True) as db:
            db.register_struct(Player, field_capacity=255)
            db.register_struct(WorldState, field_capacity=255)
            db.set_many(struct_dataset, default_opts=Record().compress())
        t_bf_struct_zstd_write = time.perf_counter() - t0

        # ------------------------------------------------------------------
        # 2. In-place updates (100 updates + flush)
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        for tick in range(1, num_edits + 1):
            with open(json_file, "r", encoding="utf-8") as f:
                loaded = json.load(f)
            loaded["world_state"]["tick"] = tick
            with open(json_file, "w", encoding="utf-8") as f:
                json.dump(loaded, f)
        t_json_edit = time.perf_counter() - t0

        # Map Mode
        t0 = time.perf_counter()
        with BinForge.open(str(bf_map_file)) as db:
            for tick in range(1, num_edits + 1):
                db["world_state"] = WorldState(
                    tick=tick, weather="rain", players_online=num_records
                )
                db.flush()
        t_bf_map_edit = time.perf_counter() - t0

        # Struct Mode
        t0 = time.perf_counter()
        with BinForge.open(str(bf_struct_file)) as db:
            for tick in range(1, num_edits + 1):
                db["world_state"] = WorldState(
                    tick=tick, weather="rain", players_online=num_records
                )
                db.flush()
        t_bf_struct_edit = time.perf_counter() - t0

        # ------------------------------------------------------------------
        # 3. Point reads (100 reads of 1 key via mmap)
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        for _ in range(100):
            with open(json_file, "r", encoding="utf-8") as f:
                val_json = json.load(f)["player_2500"]
        t_json_point_read = time.perf_counter() - t0

        # Map Mode
        t0 = time.perf_counter()
        with BinForge.open_mmap(str(bf_map_file)) as db:
            for _ in range(100):
                val_map = db["player_2500"]
        t_bf_map_point_read = time.perf_counter() - t0

        # Struct Mode
        t0 = time.perf_counter()
        with BinForge.open_mmap(str(bf_struct_file)) as db:
            for _ in range(100):
                val_struct = db["player_2500"]
        t_bf_struct_point_read = time.perf_counter() - t0

        assert val_json == val_map == val_struct

        # ------------------------------------------------------------------
        # 4. Full database read (parallel rayon mmap via get_all)
        # ------------------------------------------------------------------
        t0 = time.perf_counter()
        with open(json_file, "r", encoding="utf-8") as f:
            all_json = json.load(f)
        t_json_full_read = time.perf_counter() - t0

        # Map Mode
        t0 = time.perf_counter()
        with BinForge.open_mmap(str(bf_map_file)) as db:
            all_map = db.get_all()
        t_bf_map_full_read = time.perf_counter() - t0

        # Struct Mode
        t0 = time.perf_counter()
        with BinForge.open_mmap(str(bf_struct_file)) as db:
            all_struct = db.get_all()
        t_bf_struct_full_read = time.perf_counter() - t0

        assert len(all_json) == len(all_map) == len(all_struct)

        # ------------------------------------------------------------------
        # Summary table
        # ------------------------------------------------------------------
        json_kb = os.path.getsize(json_file) / 1024
        bf_map_kb = os.path.getsize(bf_map_file) / 1024
        bf_map_zstd_kb = os.path.getsize(bf_map_zstd_file) / 1024
        bf_struct_kb = os.path.getsize(bf_struct_file) / 1024
        bf_struct_zstd_kb = os.path.getsize(bf_struct_zstd_file) / 1024
        saved_pct = (1.0 - bf_struct_kb / bf_map_kb) * 100.0

        print("\n" + "=" * 95)
        print(
            f"{'Scenario':<34} | {'JSON':>11} | {'Map Mode':>11} | {'StructMode':>11} | {'Struct/JSON':>11}"
        )
        print("-" * 95)
        print(
            f"{'1. Full write (uncompressed)':<34} | {fmt_ms(t_json_write)} | {fmt_ms(t_bf_map_write)} | {fmt_ms(t_bf_struct_write)} | {t_json_write / t_bf_struct_write:10.1f}x"
        )
        print(
            f"{'   Full write (+ Zstd)':<34} | {fmt_ms(t_json_write)} | {fmt_ms(t_bf_map_zstd_write)} | {fmt_ms(t_bf_struct_zstd_write)} | {t_json_write / t_bf_struct_zstd_write:10.1f}x"
        )
        print(
            f"{'2. 100 point updates + flush':<34} | {fmt_ms(t_json_edit)} | {fmt_ms(t_bf_map_edit)} | {fmt_ms(t_bf_struct_edit)} | {t_json_edit / t_bf_struct_edit:10.1f}x"
        )
        print(
            f"{'3. 100 point reads (mmap)':<34} | {fmt_ms(t_json_point_read)} | {fmt_ms(t_bf_map_point_read)} | {fmt_ms(t_bf_struct_point_read)} | {t_json_point_read / t_bf_struct_point_read:10.1f}x"
        )
        print(
            f"{'4. Full DB read (parallel mmap)':<34} | {fmt_ms(t_json_full_read)} | {fmt_ms(t_bf_map_full_read)} | {fmt_ms(t_bf_struct_full_read)} | {t_json_full_read / t_bf_struct_full_read:10.1f}x"
        )
        print("=" * 95)
        print(
            f"Disk size:\n"
            f"  JSON                = {json_kb:6.1f} KB\n"
            f"  BinForge (Map)      = {bf_map_kb:6.1f} KB\n"
            f"  BinForge (Map+Zstd) = {bf_map_zstd_kb:6.1f} KB\n"
            f"  BinForge (Struct)   = {bf_struct_kb:6.1f} KB  (saved {saved_pct:.1f}% vs Map)\n"
            f"  BinForge (St+Zstd)  = {bf_struct_zstd_kb:6.1f} KB"
        )


if __name__ == "__main__":
    run_benchmark()
