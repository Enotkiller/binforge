import json
import tempfile
from dataclasses import dataclass
from pathlib import Path

from binforge import BinForge, Record

CONFIG_DATA = {
    "chats_id": ["123456879"],
    "chat_log_id": "123456789",
    "number_of_weeks_types": 2,
    "data_week_type": {
        "type": 1,
        "year": 2025,
        "month": 9,
        "day": 1,
    },
    "token": "7182930456:AAH_f8K9mP2xLq7vN4wR1zT6yB0cE3jD5sA",
    "redis_config": {
        "host": "redis_service",
        "port": 6379,
    },
    "time_zone": "Europe/Kiev",
}


@dataclass
class DataWeekType:
    type: int
    year: int
    month: int
    day: int


@dataclass
class RedisConfig:
    host: str
    port: int


@dataclass
class Config:
    chats_id: list[str]
    chat_log_id: str
    number_of_weeks_types: int
    data_week_type: DataWeekType
    token: str
    redis_config: RedisConfig
    time_zone: str


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        out_dir = Path(tmp)
        json_path = out_dir / "config.json"
        struct_bfrg_path = out_dir / "Config1.bfrg"
        dict_bfrg_path = out_dir / "Config2.bfrg"

        # 1. Обычный JSON
        json_path.write_text(json.dumps(CONFIG_DATA, indent=4), encoding="utf-8")

        # 2. Config1.bfrg: Struct Mode + явные Record.u8() / Record.u16()
        cfg = Config(
            chats_id=CONFIG_DATA["chats_id"],
            chat_log_id=CONFIG_DATA["chat_log_id"],
            number_of_weeks_types=CONFIG_DATA["number_of_weeks_types"],
            data_week_type=DataWeekType(**CONFIG_DATA["data_week_type"]),
            token=CONFIG_DATA["token"],
            redis_config=RedisConfig(**CONFIG_DATA["redis_config"]),
            time_zone=CONFIG_DATA["time_zone"],
        )

        with BinForge.create(
            str(struct_bfrg_path), struct_mode=True, custom_magic=b"CFG1"
        ) as db1:
            db1.register_struct(
                DataWeekType,
                field_opts={
                    "type": Record.u8(),
                    "year": Record.u16(),
                    "month": Record.u8(),
                    "day": Record.u8(),
                },
            )
            db1.register_struct(
                RedisConfig,
                field_opts={
                    "host": Record().capacity(64),
                    "port": Record.u16(),
                },
            )
            db1.register_struct(
                Config,
                field_opts={
                    "chats_id": Record().capacity(256),
                    "chat_log_id": Record().capacity(32),
                    "number_of_weeks_types": Record.u8(),
                    "token": Record().hash().capacity(64),
                    "time_zone": Record().capacity(32),
                },
            )
            db1["config"] = Record(cfg).hash()

        # 3. Config2.bfrg: обычный dict + автоматическое сжатие интов (compact_ints=True)
        with BinForge.create(
            str(dict_bfrg_path), compact_ints=True, custom_magic=b"CFG2"
        ) as db2:
            db2["config"] = Record(CONFIG_DATA).hash()

        # Проверка чтения из обоих архивов
        with BinForge.open_mmap(str(struct_bfrg_path)) as ro1:
            assert ro1.custom_magic == b"CFG1"
            assert ro1.verify_struct("config")
            assert ro1["config"] == CONFIG_DATA

        with BinForge.open_mmap(str(dict_bfrg_path)) as ro2:
            assert ro2.custom_magic == b"CFG2"
            assert ro2.verify("config")
            assert ro2["config"] == CONFIG_DATA

        print("Size comparison:")
        print(f"  config.json  : {json_path.stat().st_size} bytes")
        print(
            f"  Config1.bfrg : {struct_bfrg_path.stat().st_size} bytes (Struct + Record.u8/u16 + capacity)"
        )
        print(
            f"  Config2.bfrg : {dict_bfrg_path.stat().st_size} bytes (Dict + compact_ints=True)"
        )


if __name__ == "__main__":
    main()
