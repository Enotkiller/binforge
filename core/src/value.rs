use std::collections::HashMap;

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
}

use std::fmt;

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
            Value::Map(m) => {
                write!(f, "<Map: {} pair>", m.len())
            }
            other => write!(f, "{other:?}"),
        }
    }
}
