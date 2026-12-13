from typing import TYPE_CHECKING, TypeAlias, TypeVar

from ._binforge import BinForge, Record

T = TypeVar("T")

if TYPE_CHECKING:
    Field: TypeAlias = T | Record[T]
else:
    try:
        Field: TypeAlias = T | Record[T]
    except TypeError:
        Field: TypeAlias = T | Record

__all__ = ["BinForge", "Record", "Field"]
