use crate::{BFResult, FormatError, take};
use std::collections::HashMap;

pub trait Encode {
    const TYPE_ID: u8;
    fn encode(&self, out: &mut Vec<u8>);
}

pub trait Decode: Sized {
    fn decode(input: &mut &[u8]) -> BFResult<Self>;
}

macro_rules! impl_num {
    ($ty:ty, $id:expr) => {
        impl Encode for $ty {
            const TYPE_ID: u8 = $id;
            fn encode(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_le_bytes());
            }
        }

        impl Decode for $ty {
            fn decode(input: &mut &[u8]) -> BFResult<Self> {
                let b = take(input, std::mem::size_of::<$ty>())?;
                Ok(<$ty>::from_le_bytes(b.try_into().unwrap()))
            }
        }
    };
}

impl_num!(i8, 2);
impl_num!(i16, 3);
impl_num!(i32, 4);
impl_num!(i64, 5);
impl_num!(i128, 6);
impl_num!(u8, 7);
impl_num!(u16, 8);
impl_num!(u32, 9);
impl_num!(u64, 10);
impl_num!(u128, 11);
impl_num!(f32, 12);
impl_num!(f64, 13);

impl Encode for String {
    const TYPE_ID: u8 = 14;
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        out.extend_from_slice(self.as_bytes());
    }
}

impl Decode for String {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        let s = str::from_utf8(take(input, len)?)?;
        Ok(s.to_owned())
    }
}

impl Encode for bool {
    const TYPE_ID: u8 = 15;

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(if *self { 1 } else { 0 });
    }
}

impl Decode for bool {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let b = take(input, 1)?[0];
        Ok(b != 0)
    }
}

pub struct Bytes(pub Vec<u8>);

impl Encode for Bytes {
    const TYPE_ID: u8 = 16;

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.0.len() as u64).to_le_bytes());
        out.extend_from_slice(&self.0);
    }
}

impl Decode for Bytes {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        Ok(Bytes(take(input, len)?.to_vec()))
    }
}

impl<T: Encode> Encode for Vec<T> {
    const TYPE_ID: u8 = 17;

    fn encode(&self, out: &mut Vec<u8>) {
        out.push(T::TYPE_ID);
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        for item in self {
            item.encode(out);
        }
    }
}

impl<T: Decode + Encode> Decode for Vec<T> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let elem_type = take(input, 1)?[0];
        if elem_type != T::TYPE_ID {
            return Err(FormatError::UnknownType(elem_type));
        }
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        let mut items = Vec::with_capacity(len);
        for _ in 0..len {
            items.push(T::decode(input)?);
        }
        Ok(items)
    }
}

impl<V: Encode> Encode for HashMap<String, V> {
    const TYPE_ID: u8 = 18;

    fn encode(&self, out: &mut Vec<u8>) {
        let mut keys: Vec<&String> = self.keys().collect();
        keys.sort();
        out.extend_from_slice(&(keys.len() as u64).to_le_bytes());
        for k in keys {
            k.encode(out);
            out.push(V::TYPE_ID);
            self[k].encode(out);
        }
    }
}

impl<V: Decode + Encode> Decode for HashMap<String, V> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        let mut map = HashMap::with_capacity(len);
        for _ in 0..len {
            let key = String::decode(input)?;
            let val_type = take(input, 1)?[0];
            if val_type != V::TYPE_ID {
                return Err(FormatError::UnknownType(val_type));
            }
            let val = V::decode(input)?;
            map.insert(key, val);
        }
        Ok(map)
    }
}
