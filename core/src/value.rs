use std::collections::HashMap;
use std::fmt;

use crate::error::{BFResult, BinForgeError};
use crate::types::OptionsMask;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueType {
    Null = 0,
    Bool = 1,
    I8 = 2,
    I16 = 3,
    I32 = 4,
    I64 = 5,
    I128 = 6,
    U8 = 7,
    U16 = 8,
    U32 = 9,
    U64 = 10,
    U128 = 11,
    F32 = 12,
    F64 = 13,
    Str = 14,
    Bytes = 15,
    Array = 16,
    DynamicArray = 17,
    Map = 18,
    File = 19,
    Dir = 20,
    Struct = 21,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PackedField {
    pub val_type: ValueType,
    pub mask: OptionsMask,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    I128(i128),
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    U128(u128),
    F32(f32),
    F64(f64),
    Str(String),
    Bytes(Vec<u8>),
    Array(ValueType, Vec<Value>),
    DynamicArray(Vec<Value>),
    Map(HashMap<String, Value>),
    File(Vec<u8>),
    Dir(Vec<String>),
    Struct(u16, Vec<PackedField>),
}

impl fmt::Display for ValueType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Value::Null => write!(f, "null"),
            Value::Bool(v) => write!(f, "{v}"),
            Value::Str(s) => write!(f, "\"{s}\""),
            Value::Bytes(b) => write!(f, "<Bytes: {} bytes>", b.len()),
            Value::Array(t, items) => write!(f, "<Array<{t}>: {} items>", items.len()),
            Value::DynamicArray(items) => write!(f, "<DynamicArray: {} items>", items.len()),
            Value::Map(m) => write!(f, "<Map: {} pairs>", m.len()),
            Value::File(b) => write!(f, "<File: {} bytes>", b.len()),
            Value::Dir(files) => write!(f, "<Dir: {} files>", files.len()),
            Value::Struct(id, fields) => write!(f, "<Struct#{id}: {} fields>", fields.len()),
            other => write!(f, "{other:?}"),
        }
    }
}

macro_rules! impl_primitive_value {
    ($($t:ty => $variant:ident),* $(,)?) => {
        $(
            impl From<$t> for Value {
                fn from(v: $t) -> Self {
                    Value::$variant(v)
                }
            }

            impl TryFrom<Value> for $t {
                type Error = BinForgeError;

                fn try_from(val: Value) -> BFResult<Self> {
                    match val {
                        Value::$variant(v) => Ok(v),
                        other => Err(BinForgeError::TypeMismatch {
                            expected: stringify!($variant).to_string(),
                            actual: other.val_type().to_string(),
                        }),
                    }
                }
            }
        )*
    };
}

impl_primitive_value!(
    bool => Bool,
    i8 => I8, i16 => I16, i32 => I32, i64 => I64, i128 => I128,
    u8 => U8, u16 => U16, u32 => U32, u64 => U64, u128 => U128,
    f32 => F32, f64 => F64,
);

impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::Str(v)
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::Str(v.to_string())
    }
}

impl TryFrom<Value> for String {
    type Error = BinForgeError;

    fn try_from(val: Value) -> BFResult<Self> {
        match val {
            Value::Str(s) => Ok(s),
            other => Err(BinForgeError::TypeMismatch {
                expected: "Str".to_string(),
                actual: other.val_type().to_string(),
            }),
        }
    }
}

impl From<Vec<u8>> for Value {
    fn from(v: Vec<u8>) -> Self {
        Value::Bytes(v)
    }
}

impl From<&[u8]> for Value {
    fn from(v: &[u8]) -> Self {
        Value::Bytes(v.to_vec())
    }
}

impl TryFrom<Value> for Vec<u8> {
    type Error = BinForgeError;

    fn try_from(val: Value) -> BFResult<Self> {
        match val {
            Value::Bytes(b) | Value::File(b) => Ok(b),
            other => Err(BinForgeError::TypeMismatch {
                expected: "Bytes or File".to_string(),
                actual: other.val_type().to_string(),
            }),
        }
    }
}

impl<K: Into<String>, V: Into<Value>> From<HashMap<K, V>> for Value {
    fn from(map: HashMap<K, V>) -> Self {
        Value::Map(map.into_iter().map(|(k, v)| (k.into(), v.into())).collect())
    }
}

impl TryFrom<Value> for HashMap<String, Value> {
    type Error = BinForgeError;

    fn try_from(val: Value) -> BFResult<Self> {
        match val {
            Value::Map(m) => Ok(m),
            other => Err(BinForgeError::TypeMismatch {
                expected: "Map".to_string(),
                actual: other.val_type().to_string(),
            }),
        }
    }
}
