use crate::{BFResult, FormatError, take};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::hash::Hash;
use std::time::Duration;

pub trait Encode {
    const TYPE_ID: u8;
    fn encode(&self, out: &mut Vec<u8>);
}

pub trait Decode: Sized {
    fn decode(input: &mut &[u8]) -> BFResult<Self>;
}

// --- () ---

impl Encode for () {
    const TYPE_ID: u8 = 1;
    fn encode(&self, _out: &mut Vec<u8>) {}
}

impl Decode for () {
    fn decode(_input: &mut &[u8]) -> BFResult<Self> {
        Ok(())
    }
}

// --- Numbers ---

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

// --- Strings ---

impl Encode for String {
    const TYPE_ID: u8 = 14;
    fn encode(&self, out: &mut Vec<u8>) {
        self.as_str().encode(out);
    }
}

impl Decode for String {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        let s = std::str::from_utf8(take(input, len)?)?;
        Ok(s.to_owned())
    }
}

impl Encode for &str {
    const TYPE_ID: u8 = 14; // совместим с String
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        out.extend_from_slice(self.as_bytes());
    }
}

// --- bool ---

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

// --- Bytes & &[u8] ---

pub struct Bytes(pub Vec<u8>);

impl Encode for Bytes {
    const TYPE_ID: u8 = 16;
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.as_slice().encode(out);
    }
}

impl Decode for Bytes {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        Ok(Bytes(take(input, len)?.to_vec()))
    }
}

impl Encode for &[u8] {
    const TYPE_ID: u8 = 16; // совместим с Bytes
    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        out.extend_from_slice(self);
    }
}

// --- Vec<T> ---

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

// --- HashMap<String, V> ---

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

// --- char ---

impl Encode for char {
    const TYPE_ID: u8 = 19;
    fn encode(&self, out: &mut Vec<u8>) {
        (*self as u32).encode(out);
    }
}

impl Decode for char {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let code = u32::decode(input)?;
        char::from_u32(code).ok_or(FormatError::InvalidData("invalid char code point".into()))
    }
}

// --- Option<T> ---

impl<T: Encode> Encode for Option<T> {
    const TYPE_ID: u8 = 20;
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            None => out.push(0),
            Some(v) => {
                out.push(1);
                out.push(T::TYPE_ID);
                v.encode(out);
            }
        }
    }
}

impl<T: Decode + Encode> Decode for Option<T> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let tag = take(input, 1)?[0];
        match tag {
            0 => Ok(None),
            1 => {
                let t = take(input, 1)?[0];
                if t != T::TYPE_ID {
                    return Err(FormatError::UnknownType(t));
                }
                Ok(Some(T::decode(input)?))
            }
            _ => Err(FormatError::InvalidData("invalid Option tag".into())),
        }
    }
}

// --- Result<T, E> ---

impl<T: Encode, E: Encode> Encode for Result<T, E> {
    const TYPE_ID: u8 = 21;
    fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Ok(v) => {
                out.push(0);
                out.push(T::TYPE_ID);
                v.encode(out);
            }
            Err(e) => {
                out.push(1);
                out.push(E::TYPE_ID);
                e.encode(out);
            }
        }
    }
}

impl<T: Decode + Encode, E: Decode + Encode> Decode for Result<T, E> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let tag = take(input, 1)?[0];
        match tag {
            0 => {
                let t = take(input, 1)?[0];
                if t != T::TYPE_ID {
                    return Err(FormatError::UnknownType(t));
                }
                Ok(Ok(T::decode(input)?))
            }
            1 => {
                let e = take(input, 1)?[0];
                if e != E::TYPE_ID {
                    return Err(FormatError::UnknownType(e));
                }
                Ok(Err(E::decode(input)?))
            }
            _ => Err(FormatError::InvalidData("invalid Result tag".into())),
        }
    }
}

// --- BTreeMap<K, V> ---

impl<K: Encode + Ord, V: Encode> Encode for BTreeMap<K, V> {
    const TYPE_ID: u8 = 22;
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(K::TYPE_ID);
        out.push(V::TYPE_ID);
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        for (k, v) in self {
            k.encode(out);
            v.encode(out);
        }
    }
}

impl<K: Decode + Encode + Ord, V: Decode + Encode> Decode for BTreeMap<K, V> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let kt = take(input, 1)?[0];
        let vt = take(input, 1)?[0];
        if kt != K::TYPE_ID {
            return Err(FormatError::UnknownType(kt));
        }
        if vt != V::TYPE_ID {
            return Err(FormatError::UnknownType(vt));
        }
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        let mut map = BTreeMap::new();
        for _ in 0..len {
            let k = K::decode(input)?;
            let v = V::decode(input)?;
            map.insert(k, v);
        }
        Ok(map)
    }
}

// --- HashSet<T> ---

impl<T: Encode + Eq + Hash> Encode for HashSet<T> {
    const TYPE_ID: u8 = 23;
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(T::TYPE_ID);
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        for item in self {
            item.encode(out);
        }
    }
}

impl<T: Decode + Encode + Eq + Hash> Decode for HashSet<T> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let t = take(input, 1)?[0];
        if t != T::TYPE_ID {
            return Err(FormatError::UnknownType(t));
        }
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        let mut set = HashSet::with_capacity(len);
        for _ in 0..len {
            set.insert(T::decode(input)?);
        }
        Ok(set)
    }
}

// --- BTreeSet<T> ---

impl<T: Encode + Ord> Encode for BTreeSet<T> {
    const TYPE_ID: u8 = 24;
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(T::TYPE_ID);
        out.extend_from_slice(&(self.len() as u64).to_le_bytes());
        for item in self {
            item.encode(out);
        }
    }
}

impl<T: Decode + Encode + Ord> Decode for BTreeSet<T> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let t = take(input, 1)?[0];
        if t != T::TYPE_ID {
            return Err(FormatError::UnknownType(t));
        }
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        let mut set = BTreeSet::new();
        for _ in 0..len {
            set.insert(T::decode(input)?);
        }
        Ok(set)
    }
}

// --- [T; N] ---

impl<T: Encode, const N: usize> Encode for [T; N] {
    const TYPE_ID: u8 = 25;
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(T::TYPE_ID);
        out.extend_from_slice(&(N as u64).to_le_bytes());
        for item in self {
            item.encode(out);
        }
    }
}

impl<T: Decode + Encode, const N: usize> Decode for [T; N] {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let t = take(input, 1)?[0];
        if t != T::TYPE_ID {
            return Err(FormatError::UnknownType(t));
        }
        let len = u64::from_le_bytes(take(input, 8)?.try_into().unwrap()) as usize;
        if len != N {
            return Err(FormatError::InvalidData("array length mismatch".into()));
        }
        let mut items = Vec::with_capacity(N);
        for _ in 0..N {
            items.push(T::decode(input)?);
        }
        Ok(items.try_into().ok().unwrap())
    }
}

// --- Tuples ---

macro_rules! impl_tuple {
    ($id:expr, $( $idx:tt : $T:ident ),+) => {
        impl<$($T: Encode),+> Encode for ($($T,)+) {
            const TYPE_ID: u8 = $id;
            fn encode(&self, out: &mut Vec<u8>) {
                $( out.push($T::TYPE_ID); )+
                $( self.$idx.encode(out); )+
            }
        }

        impl<$($T: Decode + Encode),+> Decode for ($($T,)+) {
            fn decode(input: &mut &[u8]) -> BFResult<Self> {
                $(
                    let t = take(input, 1)?[0];
                    if t != $T::TYPE_ID {
                        return Err(FormatError::UnknownType(t));
                    }
                )+
                Ok(( $( $T::decode(input)?, )+ ))
            }
        }
    };
}

impl_tuple!(26, 0: A, 1: B);
impl_tuple!(27, 0: A, 1: B, 2: C);

// --- Duration ---

impl Encode for Duration {
    const TYPE_ID: u8 = 28;
    fn encode(&self, out: &mut Vec<u8>) {
        self.as_secs().encode(out);
        self.subsec_nanos().encode(out);
    }
}

impl Decode for Duration {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        let secs = u64::decode(input)?;
        let nanos = u32::decode(input)?;
        Ok(Duration::new(secs, nanos))
    }
}

// --- Box<T> ---

impl<T: Encode> Encode for Box<T> {
    const TYPE_ID: u8 = T::TYPE_ID;
    fn encode(&self, out: &mut Vec<u8>) {
        (**self).encode(out);
    }
}

impl<T: Decode + Encode> Decode for Box<T> {
    fn decode(input: &mut &[u8]) -> BFResult<Self> {
        Ok(Box::new(T::decode(input)?))
    }
}
