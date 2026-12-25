from __future__ import annotations

import struct
import zlib
from dataclasses import MISSING, fields, is_dataclass
from typing import Annotated, Any, get_args, get_origin, get_type_hints


class _TypeMarker:
    def __init__(self, fmt: str, name: str) -> None:
        self.fmt = fmt
        self.name = name


u8 = Annotated[int, _TypeMarker("<B", "u8")]
u16 = Annotated[int, _TypeMarker("<H", "u16")]
u32 = Annotated[int, _TypeMarker("<I", "u32")]
u64 = Annotated[int, _TypeMarker("<Q", "u64")]
i8 = Annotated[int, _TypeMarker("<b", "i8")]
i16 = Annotated[int, _TypeMarker("<h", "i16")]
i32 = Annotated[int, _TypeMarker("<i", "i32")]
i64 = Annotated[int, _TypeMarker("<q", "i64")]
f32 = Annotated[float, _TypeMarker("<f", "f32")]
f64 = Annotated[float, _TypeMarker("<d", "f64")]

_COMPILED_CACHE: dict[type, list[tuple[str, Any]]] = {}
_SCHEMA_ID_CACHE: dict[type, int] = {}


def _extract_marker(hint: Any) -> _TypeMarker | None:
    if get_origin(hint) is Annotated:
        for meta in get_args(hint)[1:]:
            if isinstance(meta, _TypeMarker):
                return meta
    return None


def _type_signature(hint: Any) -> str:
    marker = _extract_marker(hint)
    if marker is not None:
        return marker.name
    origin = get_origin(hint)
    if origin is not None:
        args = ",".join(_type_signature(a) for a in get_args(hint))
        return f"{getattr(origin, '__name__', str(origin))}[{args}]"
    return getattr(hint, "__name__", repr(hint))


def schema_id(cls: type) -> int:
    cached = _SCHEMA_ID_CACHE.get(cls)
    if cached is not None:
        return cached
    parts = [cls.__name__]
    for name, hint in _get_schema(cls):
        parts.append(f"{name}:{_type_signature(hint)}")
    sig = "|".join(parts).encode("utf-8")
    sid = zlib.crc32(sig) & 0xFFFFFFFF
    _SCHEMA_ID_CACHE[cls] = sid
    return sid


def _encode_value(hint: Any, val: Any, out: bytearray) -> None:
    marker = _extract_marker(hint)
    if marker is not None:
        out.extend(struct.pack(marker.fmt, val))
        return

    if hint is bool:
        out.append(1 if val else 0)
        return
    if hint is int:
        out.extend(struct.pack("<q", val))
        return
    if hint is float:
        out.extend(struct.pack("<d", val))
        return
    if hint is str:
        raw = val.encode("utf-8")
        out.extend(struct.pack("<I", len(raw)))
        out.extend(raw)
        return
    if hint is bytes:
        out.extend(struct.pack("<I", len(val)))
        out.extend(val)
        return

    origin = get_origin(hint)
    if origin is list:
        elem_hint = get_args(hint)[0]
        out.extend(struct.pack("<I", len(val)))
        elem_marker = _extract_marker(elem_hint)
        if elem_marker is not None and val:
            fmt = f"<{len(val)}{elem_marker.fmt[1]}"
            out.extend(struct.pack(fmt, *val))
        else:
            for item in val:
                _encode_value(elem_hint, item, out)
        return

    if origin is dict:
        k_hint, v_hint = get_args(hint)
        out.extend(struct.pack("<I", len(val)))
        for k, v in val.items():
            _encode_value(k_hint, k, out)
            _encode_value(v_hint, v, out)
        return

    if isinstance(hint, type) and is_dataclass(hint):
        encode_dataclass(val, out)
        return

    raise TypeError(f"Unsupported type annotation: {hint!r}")


def _decode_value(hint: Any, buf: memoryview, pos: int) -> tuple[Any, int]:
    marker = _extract_marker(hint)
    if marker is not None:
        size = struct.calcsize(marker.fmt)
        return struct.unpack_from(marker.fmt, buf, pos)[0], pos + size

    if hint is bool:
        return bool(buf[pos]), pos + 1
    if hint is int:
        return struct.unpack_from("<q", buf, pos)[0], pos + 8
    if hint is float:
        return struct.unpack_from("<d", buf, pos)[0], pos + 8
    if hint is str:
        length = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        return buf[pos : pos + length].tobytes().decode("utf-8"), pos + length
    if hint is bytes:
        length = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        return buf[pos : pos + length].tobytes(), pos + length

    origin = get_origin(hint)
    if origin is list:
        elem_hint = get_args(hint)[0]
        length = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        elem_marker = _extract_marker(elem_hint)
        if elem_marker is not None and length > 0:
            fmt = f"<{length}{elem_marker.fmt[1]}"
            size = struct.calcsize(fmt)
            return list(struct.unpack_from(fmt, buf, pos)), pos + size
        items = []
        for _ in range(length):
            item, pos = _decode_value(elem_hint, buf, pos)
            items.append(item)
        return items, pos

    if origin is dict:
        k_hint, v_hint = get_args(hint)
        length = struct.unpack_from("<I", buf, pos)[0]
        pos += 4
        result = {}
        for _ in range(length):
            k, pos = _decode_value(k_hint, buf, pos)
            v, pos = _decode_value(v_hint, buf, pos)
            result[k] = v
        return result, pos

    if isinstance(hint, type) and is_dataclass(hint):
        return _decode_dataclass(hint, buf, pos)

    raise TypeError(f"Unsupported type annotation: {hint!r}")


def _get_schema(cls: type) -> list[tuple[str, Any]]:
    cached = _COMPILED_CACHE.get(cls)
    if cached is not None:
        return cached
    if not is_dataclass(cls):
        raise TypeError(f"{cls!r} must be a dataclass")
    hints = get_type_hints(cls, include_extras=True)
    schema = [(f.name, hints[f.name]) for f in fields(cls)]
    _COMPILED_CACHE[cls] = schema
    return schema


def encode_dataclass(obj: Any, out: bytearray | None = None) -> bytes:
    buf = out if out is not None else bytearray()
    for name, hint in _get_schema(type(obj)):
        _encode_value(hint, getattr(obj, name), buf)
    return bytes(buf) if out is None else b""


def _decode_dataclass(cls: type, buf: memoryview, pos: int) -> tuple[Any, int]:
    kwargs = {}
    for name, hint in _get_schema(cls):
        val, pos = _decode_value(hint, buf, pos)
        kwargs[name] = val
    return cls(**kwargs), pos


def decode_dataclass(cls: type, data: bytes) -> Any:
    obj, _ = _decode_dataclass(cls, memoryview(data), 0)
    return obj


def encode_versioned(obj: Any) -> bytes:
    cls = type(obj)
    schema = _get_schema(cls)
    out = bytearray()
    out.extend(struct.pack("<IH", schema_id(cls), len(schema)))
    for tag, (name, hint) in enumerate(schema):
        field_buf = bytearray()
        _encode_value(hint, getattr(obj, name), field_buf)
        out.extend(struct.pack("<HI", tag, len(field_buf)))
        out.extend(field_buf)
    return bytes(out)


def decode_versioned(cls: type, data: bytes, *, strict: bool = True) -> Any:
    if not is_dataclass(cls):
        raise TypeError(f"{cls!r} must be a dataclass")

    view = memoryview(data)
    if len(view) < 6:
        raise ValueError("Truncated versioned payload")
    stored_id, field_count = struct.unpack_from("<IH", view, 0)
    expected_id = schema_id(cls)
    if strict and stored_id != expected_id:
        raise ValueError(
            f"Schema mismatch for {cls.__name__}: expected {expected_id:#010x}, got {stored_id:#010x}"
        )

    pos = 6
    raw_fields: dict[int, memoryview] = {}
    for _ in range(field_count):
        tag, length = struct.unpack_from("<HI", view, pos)
        pos += 6
        raw_fields[tag] = view[pos : pos + length]
        pos += length

    schema = _get_schema(cls)
    dc_fields = {f.name: f for f in fields(cls)}
    kwargs: dict[str, Any] = {}
    for tag, (name, hint) in enumerate(schema):
        if tag in raw_fields:
            val, _ = _decode_value(hint, raw_fields[tag], 0)
            kwargs[name] = val
        else:
            f = dc_fields[name]
            if f.default is not MISSING:
                kwargs[name] = f.default
            elif f.default_factory is not MISSING:
                kwargs[name] = f.default_factory()
            else:
                raise ValueError(
                    f"Missing field '{name}' (tag {tag}) in {cls.__name__}"
                )

    return cls(**kwargs)
