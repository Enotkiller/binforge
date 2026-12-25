import json
import os
import pickle
import tempfile
import time
from dataclasses import asdict, dataclass

from binforge import (
    Archive,
    Reader,
    decode_dataclass,
    decode_versioned,
    encode_dataclass,
    encode_versioned,
    f32,
    u8,
    u16,
    u32,
)


@dataclass
class Player:
    id: u16
    name: str
    hp: u8
    pos: list[f32]
    inventory: list[u16]


@dataclass
class WorldState:
    tick: u32
    weather: str
    players_online: u16


def generate_dataset(n: int) -> tuple[list[tuple[str, Player]], WorldState]:
    players: list[tuple[str, Player]] = []
    for i in range(n):
        players.append(
            (
                f"player_{i}",
                Player(
                    id=i % 65535,
                    name=f"player_name_{i:04d}",
                    hp=(i * 37) % 240 + 10,
                    pos=[i * 0.5 - 500.0, i * 0.25 - 250.0],
                    inventory=[(i + j) % 500 + 1 for j in range(8)],
                ),
            )
        )

    world = WorldState(
        tick=0,
        weather="clear",
        players_online=min(n, 65535),
    )
    return players, world


def bench(name: str, fn, iterations: int = 5) -> float:
    fn()
    times = []
    for _ in range(iterations):
        t0 = time.perf_counter()
        fn()
        times.append((time.perf_counter() - t0) * 1000.0)
    avg_ms = sum(times) / len(times)
    print(f"  {name:<30} {avg_ms:8.3f} ms")
    return avg_ms


def main() -> None:
    n = 5_000
    num_edits = 100
    sample_key = f"player_{n // 2}"
    players, world = generate_dataset(n)

    players_dicts = [(k, asdict(p)) for k, p in players]
    world_dict = asdict(world)
    snapshot = {"players": dict(players_dicts), "world_state": world_dict}

    players_flat = [(k, encode_dataclass(p)) for k, p in players]
    world_flat = encode_dataclass(world)
    players_ver = [(k, encode_versioned(p)) for k, p in players]
    world_ver = encode_versioned(world)

    with tempfile.TemporaryDirectory() as tmp:
        bf_flat = os.path.join(tmp, "flat.bfrg")
        bf_flat_zstd = os.path.join(tmp, "flat_zstd.bfrg")
        bf_ver = os.path.join(tmp, "ver.bfrg")
        json_path = os.path.join(tmp, "data.json")
        pickle_path = os.path.join(tmp, "data.pkl")

        print(f"=== 1. Full write ({n} players + world_state) ===")

        def write_bf_flat():
            with Archive(bf_flat) as a:
                for k, raw in players_flat:
                    a.set_bytes(k, raw)
                a.set_bytes("world_state", world_flat, capacity=128)

        def write_bf_flat_zstd():
            with Archive(bf_flat_zstd) as a:
                for k, raw in players_flat:
                    a.set_bytes(k, raw)
                a.set_bytes("world_state", world_flat)
                a.seal(compress=3)

        def write_bf_ver():
            with Archive(bf_ver) as a:
                for k, raw in players_ver:
                    a.set_bytes(k, raw)
                a.set_bytes("world_state", world_ver, capacity=128)

        def write_json():
            with open(json_path, "wb") as f:
                f.write(json.dumps(snapshot).encode())

        def write_pickle():
            with open(pickle_path, "wb") as f:
                pickle.dump(snapshot, f, protocol=pickle.HIGHEST_PROTOCOL)

        bench("binforge_flat", write_bf_flat)
        bench("binforge_flat_zstd3", write_bf_flat_zstd)
        bench("binforge_versioned", write_bf_ver)
        bench("json", write_json)
        bench("pickle", write_pickle)

        print(f"\n=== File sizes ({n} players + world_state) ===")
        for label, path in [
            ("binforge_flat", bf_flat),
            ("binforge_flat_zstd3", bf_flat_zstd),
            ("binforge_versioned", bf_ver),
            ("json", json_path),
            ("pickle", pickle_path),
        ]:
            kb = os.path.getsize(path) / 1024.0
            print(f"  {label:<30} {kb:8.1f} KB")

        print(f"\n=== 2. Point updates ({num_edits} edits) ===")

        def edits_bf_flat():
            with Archive(bf_flat) as a:
                for k, raw in players_flat:
                    a.set_bytes(k, raw)
                a.set_bytes("world_state", world_flat, capacity=128)
                a.commit()
                for tick in range(1, num_edits + 1):
                    updated = WorldState(
                        tick=tick,
                        weather="rain",
                        players_online=world.players_online,
                    )
                    a.set_bytes("world_state", encode_dataclass(updated))
                    a.commit()

        def edits_bf_flat_zstd():
            for tick in range(1, num_edits + 1):
                r = Reader(bf_flat_zstd)
                items = {k: r.get_bytes(k) for k, _ in players_flat}
                updated = WorldState(
                    tick=tick,
                    weather="rain",
                    players_online=world.players_online,
                )
                items["world_state"] = encode_dataclass(updated)
                with Archive(bf_flat_zstd) as a:
                    for k, raw in items.items():
                        assert raw is not None
                        a.set_bytes(k, raw)
                    a.seal(compress=3)

        def edits_bf_ver():
            with Archive(bf_ver) as a:
                for k, raw in players_ver:
                    a.set_bytes(k, raw)
                a.set_bytes("world_state", world_ver, capacity=128)
                a.commit()
                for tick in range(1, num_edits + 1):
                    updated = WorldState(
                        tick=tick,
                        weather="rain",
                        players_online=world.players_online,
                    )
                    a.set_bytes("world_state", encode_versioned(updated))
                    a.commit()

        def edits_json():
            for tick in range(1, num_edits + 1):
                with open(json_path, "rb") as f:
                    data = json.loads(f.read())
                data["world_state"]["tick"] = tick
                with open(json_path, "wb") as f:
                    f.write(json.dumps(data).encode())

        def edits_pickle():
            for tick in range(1, num_edits + 1):
                with open(pickle_path, "rb") as f:
                    data = pickle.load(f)
                data["world_state"]["tick"] = tick
                with open(pickle_path, "wb") as f:
                    pickle.dump(data, f, protocol=pickle.HIGHEST_PROTOCOL)

        bench("binforge_flat_inplace", edits_bf_flat, iterations=3)
        bench("binforge_flat_zstd3_rewrite", edits_bf_flat_zstd, iterations=1)
        bench("binforge_ver_inplace", edits_bf_ver, iterations=3)
        bench("json", edits_json, iterations=1)
        bench("pickle", edits_pickle, iterations=1)

        print(f"\n=== 3. Point reads + decode ({num_edits} reads) ===")
        r_flat = Reader(bf_flat)
        r_flat_zstd = Reader(bf_flat_zstd)
        r_ver = Reader(bf_ver)

        def reads_bf_flat():
            for _ in range(num_edits):
                raw = r_flat.get_bytes(sample_key)
                assert raw is not None
                _ = decode_dataclass(Player, raw)

        def reads_bf_flat_zstd():
            for _ in range(num_edits):
                raw = r_flat_zstd.get_bytes(sample_key)
                assert raw is not None
                _ = decode_dataclass(Player, raw)

        def reads_bf_ver():
            for _ in range(num_edits):
                raw = r_ver.get_bytes(sample_key)
                assert raw is not None
                _ = decode_versioned(Player, raw)

        def reads_json():
            for _ in range(num_edits):
                with open(json_path, "rb") as f:
                    data = json.loads(f.read())
                _ = data["players"].get(sample_key)

        def reads_pickle():
            for _ in range(num_edits):
                with open(pickle_path, "rb") as f:
                    data = pickle.load(f)
                _ = data["players"].get(sample_key)

        bench("binforge_flat_decode", reads_bf_flat)
        bench("binforge_flat_zstd3_decode", reads_bf_flat_zstd)
        bench("binforge_ver_decode", reads_bf_ver)
        bench("json", reads_json, iterations=1)
        bench("pickle", reads_pickle, iterations=1)


if __name__ == "__main__":
    main()
