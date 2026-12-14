use std::collections::HashMap;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};

use binforge::pipeline::unpack_entry;
use binforge::{FieldIndexWidth, OptionsMask, StructSchema, Value, ValueType};

use crate::error::to_py_err;
use crate::record::PyRecord;

#[inline]
fn coerce_scalar_int(n: i128, target: ValueType) -> PyResult<Option<Value>> {
    match target {
        ValueType::U8 => u8::try_from(n)
            .map(|v| Some(Value::U8(v)))
            .map_err(|_| PyValueError::new_err("Value out of u8 range")),
        ValueType::U16 => u16::try_from(n)
            .map(|v| Some(Value::U16(v)))
            .map_err(|_| PyValueError::new_err("Value out of u16 range")),
        ValueType::U32 => u32::try_from(n)
            .map(|v| Some(Value::U32(v)))
            .map_err(|_| PyValueError::new_err("Value out of u32 range")),
        ValueType::U64 => u64::try_from(n)
            .map(|v| Some(Value::U64(v)))
            .map_err(|_| PyValueError::new_err("Value out of u64 range")),
        ValueType::U128 => u128::try_from(n)
            .map(|v| Some(Value::U128(v)))
            .map_err(|_| PyValueError::new_err("Value out of u128 range")),
        ValueType::I8 => i8::try_from(n)
            .map(|v| Some(Value::I8(v)))
            .map_err(|_| PyValueError::new_err("Value out of i8 range")),
        ValueType::I16 => i16::try_from(n)
            .map(|v| Some(Value::I16(v)))
            .map_err(|_| PyValueError::new_err("Value out of i16 range")),
        ValueType::I32 => i32::try_from(n)
            .map(|v| Some(Value::I32(v)))
            .map_err(|_| PyValueError::new_err("Value out of i32 range")),
        ValueType::I64 => i64::try_from(n)
            .map(|v| Some(Value::I64(v)))
            .map_err(|_| PyValueError::new_err("Value out of i64 range")),
        ValueType::I128 => Ok(Some(Value::I128(n))),
        _ => Ok(None),
    }
}

#[inline]
pub fn coerce_value_type(val: Value, target: ValueType) -> PyResult<Value> {
    if val.val_type() == target {
        return Ok(val);
    }

    let as_i128: Option<i128> = match &val {
        Value::I8(v) => Some(*v as i128),
        Value::I16(v) => Some(*v as i128),
        Value::I32(v) => Some(*v as i128),
        Value::I64(v) => Some(*v as i128),
        Value::I128(v) => Some(*v),
        Value::U8(v) => Some(*v as i128),
        Value::U16(v) => Some(*v as i128),
        Value::U32(v) => Some(*v as i128),
        Value::U64(v) => Some(*v as i128),
        Value::U128(v) => i128::try_from(*v).ok(),
        _ => None,
    };

    if let Some(n) = as_i128
        && let Some(coerced) = coerce_scalar_int(n, target)?
    {
        return Ok(coerced);
    }

    if let (Value::F64(f), ValueType::F32) = (&val, target) {
        return Ok(Value::F32(*f as f32));
    }

    match val {
        Value::Array(_, items) => {
            let mut coerced_items = Vec::with_capacity(items.len());
            for item in items {
                coerced_items.push(coerce_value_type(item, target)?);
            }
            let actual_elem_type = coerced_items.first().map(Value::val_type).unwrap_or(target);
            Ok(Value::Array(actual_elem_type, coerced_items))
        }
        Value::DynamicArray(items) => {
            let mut coerced_items = Vec::with_capacity(items.len());
            for item in items {
                coerced_items.push(coerce_value_type(item, target)?);
            }
            if let Some(first) = coerced_items.first() {
                let first_type = first.val_type();
                if coerced_items.iter().all(|v| v.val_type() == first_type) {
                    return Ok(Value::Array(first_type, coerced_items));
                }
            }
            Ok(Value::DynamicArray(coerced_items))
        }
        other => Ok(other),
    }
}

/// Zero-allocation byte slice reader for direct single-pass decoding into Python objects.
pub struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    fn read_bytes(&mut self, n: usize) -> PyResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| PyValueError::new_err("Buffer offset overflow"))?;
        if end > self.buf.len() {
            return Err(PyValueError::new_err(
                "Unexpected EOF while decoding record",
            ));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    #[inline]
    fn read_u8(&mut self) -> PyResult<u8> {
        Ok(self.read_bytes(1)?[0])
    }

    #[inline]
    fn read_u16(&mut self) -> PyResult<u16> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    #[inline]
    fn read_u32(&mut self) -> PyResult<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    #[inline]
    fn read_u64(&mut self) -> PyResult<u64> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    #[inline]
    fn read_u128(&mut self) -> PyResult<u128> {
        let b = self.read_bytes(16)?;
        Ok(u128::from_le_bytes(b.try_into().unwrap()))
    }

    #[inline]
    fn read_len(&mut self) -> PyResult<usize> {
        match self.read_u8()? {
            8 => Ok(self.read_u8()? as usize),
            16 => Ok(self.read_u16()? as usize),
            32 => Ok(self.read_u32()? as usize),
            64 => usize::try_from(self.read_u64()?)
                .map_err(|_| PyValueError::new_err("Length exceeds usize")),
            128 => usize::try_from(self.read_u128()?)
                .map_err(|_| PyValueError::new_err("Length exceeds usize")),
            bits => Err(PyValueError::new_err(format!(
                "Invalid length bit-width: {bits}"
            ))),
        }
    }

    #[inline]
    fn read_field_index(&mut self, width: FieldIndexWidth) -> PyResult<usize> {
        match width {
            FieldIndexWidth::U8 => Ok(self.read_u8()? as usize),
            FieldIndexWidth::U16 => Ok(self.read_u16()? as usize),
            FieldIndexWidth::U32 => Ok(self.read_u32()? as usize),
            FieldIndexWidth::U64 => usize::try_from(self.read_u64()?)
                .map_err(|_| PyValueError::new_err("Field index exceeds usize")),
        }
    }

    #[inline]
    fn read_str_slice(&mut self) -> PyResult<&'a str> {
        let len = self.read_len()?;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes).map_err(|e| PyValueError::new_err(e.to_string()))
    }

    #[inline]
    fn read_str_u16_slice(&mut self) -> PyResult<&'a str> {
        let len = self.read_u16()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes).map_err(|e| PyValueError::new_err(e.to_string()))
    }
}

/// Directly decodes a binary BinForge payload into a Python object in a single pass.
pub fn decode_slice_to_py<'py>(
    py: Python<'py>,
    r: &mut SliceReader<'_>,
    val_type: ValueType,
    schemas: &HashMap<u16, StructSchema>,
    interned_fields: &HashMap<u16, Vec<Bound<'py, PyString>>>,
    cipher_key: Option<&[u8; 32]>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(match val_type {
        ValueType::Null => py.None().into_bound(py),
        ValueType::Bool => (r.read_u8()? != 0).into_pyobject(py)?.to_owned().into_any(),
        ValueType::I8 => (r.read_u8()? as i8).into_pyobject(py)?.into_any(),
        ValueType::I16 => (r.read_u16()? as i16).into_pyobject(py)?.into_any(),
        ValueType::I32 => (r.read_u32()? as i32).into_pyobject(py)?.into_any(),
        ValueType::I64 => (r.read_u64()? as i64).into_pyobject(py)?.into_any(),
        ValueType::I128 => (r.read_u128()? as i128).into_pyobject(py)?.into_any(),
        ValueType::U8 => r.read_u8()?.into_pyobject(py)?.into_any(),
        ValueType::U16 => r.read_u16()?.into_pyobject(py)?.into_any(),
        ValueType::U32 => r.read_u32()?.into_pyobject(py)?.into_any(),
        ValueType::U64 => r.read_u64()?.into_pyobject(py)?.into_any(),
        ValueType::U128 => r.read_u128()?.into_pyobject(py)?.into_any(),
        ValueType::F32 => f32::from_bits(r.read_u32()?).into_pyobject(py)?.into_any(),
        ValueType::F64 => f64::from_bits(r.read_u64()?).into_pyobject(py)?.into_any(),
        ValueType::Str => PyString::new(py, r.read_str_slice()?).into_any(),
        ValueType::Bytes | ValueType::File => {
            let len = r.read_len()?;
            let bytes = r.read_bytes(len)?;
            PyBytes::new(py, bytes).into_any()
        }
        ValueType::Array => {
            let elem_type = ValueType::try_from(r.read_u8()?).map_err(to_py_err)?;
            let len = r.read_len()?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_slice_to_py(
                    py,
                    r,
                    elem_type,
                    schemas,
                    interned_fields,
                    cipher_key,
                )?);
            }
            PyList::new(py, items)?.into_any()
        }
        ValueType::DynamicArray => {
            let len = r.read_len()?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                let elem_type = ValueType::try_from(r.read_u8()?).map_err(to_py_err)?;
                items.push(decode_slice_to_py(
                    py,
                    r,
                    elem_type,
                    schemas,
                    interned_fields,
                    cipher_key,
                )?);
            }
            PyList::new(py, items)?.into_any()
        }
        ValueType::Map => {
            let len = r.read_len()?;
            let dict = PyDict::new(py);
            for _ in 0..len {
                let key_str = r.read_str_u16_slice()?;
                let elem_type = ValueType::try_from(r.read_u8()?).map_err(to_py_err)?;
                let val_obj =
                    decode_slice_to_py(py, r, elem_type, schemas, interned_fields, cipher_key)?;
                dict.set_item(PyString::intern(py, key_str), val_obj)?;
            }
            dict.into_any()
        }
        ValueType::Dir => {
            let len = r.read_len()?;
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(PyString::new(py, r.read_str_u16_slice()?).into_any());
            }
            PyList::new(py, items)?.into_any()
        }
        ValueType::Struct => {
            let struct_id = r.read_u16()?;
            let width_byte = r.read_u8()?;
            let index_width = FieldIndexWidth::from_byte(width_byte).ok_or_else(|| {
                PyValueError::new_err(format!("Invalid struct field index width: {width_byte}"))
            })?;
            let count = r.read_field_index(index_width)?;

            let schema = schemas.get(&struct_id).ok_or_else(|| {
                PyValueError::new_err(format!("Unknown struct schema id: {struct_id}"))
            })?;
            let cached_names = interned_fields.get(&struct_id);

            let dict = PyDict::new(py);
            for _ in 0..count {
                let field_idx = r.read_field_index(index_width)?;
                let type_byte = r.read_u8()?;
                let has_mask = (type_byte & 0x80) != 0;
                let field_type = ValueType::try_from(type_byte & 0x7F).map_err(to_py_err)?;

                let val_obj = if !has_mask {
                    decode_slice_to_py(py, r, field_type, schemas, interned_fields, cipher_key)?
                } else {
                    let mut cursor = &r.buf[r.pos..];
                    let before_len = cursor.len();
                    let mask = OptionsMask::read_from(&mut cursor).map_err(to_py_err)?;
                    let header_consumed = before_len - cursor.len();
                    r.read_bytes(header_consumed)?;

                    let stored_size = mask.stored_size.ok_or_else(|| {
                        PyValueError::new_err("Missing stored_size in struct field")
                    })? as usize;
                    let slot = (stored_size as u64).max(mask.capacity.unwrap_or(0)) as usize;
                    let slot_bytes = r.read_bytes(slot)?;
                    let unpacked = unpack_entry(&slot_bytes[..stored_size], mask, cipher_key)
                        .map_err(to_py_err)?;
                    let mut inner_reader = SliceReader::new(&unpacked);
                    decode_slice_to_py(
                        py,
                        &mut inner_reader,
                        field_type,
                        schemas,
                        interned_fields,
                        cipher_key,
                    )?
                };

                if let Some(names) = cached_names
                    && let Some(py_key) = names.get(field_idx)
                {
                    dict.set_item(py_key, val_obj)?;
                } else {
                    let fname = schema.fields.get(field_idx).ok_or_else(|| {
                        PyValueError::new_err(format!(
                            "Struct '{}' field index {field_idx} out of bounds",
                            schema.name
                        ))
                    })?;
                    dict.set_item(PyString::intern(py, fname), val_obj)?;
                }
            }
            dict.into_any()
        }
    })
}

pub fn build_interned_fields<'py>(
    py: Python<'py>,
    schemas: &HashMap<u16, StructSchema>,
) -> HashMap<u16, Vec<Bound<'py, PyString>>> {
    let mut out = HashMap::with_capacity(schemas.len());
    for (id, schema) in schemas {
        let names = schema
            .fields
            .iter()
            .map(|f| PyString::intern(py, f))
            .collect();
        out.insert(*id, names);
    }
    out
}

pub fn py_to_value(obj: &Bound<'_, PyAny>, compact_ints: bool) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    if obj.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
        // Extract once as i64 (handles most Python ints) to avoid multiple extract calls
        if let Ok(v) = obj.extract::<i64>() {
            if compact_ints {
                // Check ranges and pick the smallest fitting type
                if v >= 0 {
                    if v <= u8::MAX as i64 {
                        return Ok(Value::U8(v as u8));
                    }
                    if v <= u16::MAX as i64 {
                        return Ok(Value::U16(v as u16));
                    }
                    if v <= u32::MAX as i64 {
                        return Ok(Value::U32(v as u32));
                    }
                } else {
                    if v >= i8::MIN as i64 && v <= i8::MAX as i64 {
                        return Ok(Value::I8(v as i8));
                    }
                    if v >= i16::MIN as i64 && v <= i16::MAX as i64 {
                        return Ok(Value::I16(v as i16));
                    }
                    if v >= i32::MIN as i64 && v <= i32::MAX as i64 {
                        return Ok(Value::I32(v as i32));
                    }
                }
            }
            return Ok(Value::I64(v));
        }
        // Fallback for values exceeding i64 range
        if let Ok(v) = obj.extract::<u64>() {
            return Ok(Value::U64(v));
        }
        if let Ok(v) = obj.extract::<i128>() {
            return Ok(Value::I128(v));
        }
        return Err(PyValueError::new_err("Integer out of 128-bit range"));
    }
    if obj.is_instance_of::<PyFloat>() {
        return Ok(Value::F64(obj.extract::<f64>()?));
    }
    if obj.is_instance_of::<PyString>() {
        return Ok(Value::Str(obj.extract::<String>()?));
    }
    if obj.is_instance_of::<PyBytes>() {
        return Ok(Value::Bytes(obj.extract::<Vec<u8>>()?));
    }
    if let Ok(rec) = obj.extract::<PyRecord>() {
        return Ok(rec.value);
    }
    if let Ok(list) = obj.cast::<PyList>() {
        let mut items = Vec::with_capacity(list.len());
        for item in list.iter() {
            items.push(py_to_value(&item, compact_ints)?);
        }
        if let Some(first) = items.first() {
            let first_type = first.val_type();
            if items.iter().all(|v| v.val_type() == first_type) {
                return Ok(Value::Array(first_type, items));
            }
        }
        return Ok(Value::DynamicArray(items));
    }
    if let Ok(tuple) = obj.cast::<PyTuple>() {
        let mut items = Vec::with_capacity(tuple.len());
        for item in tuple.iter() {
            items.push(py_to_value(&item, compact_ints)?);
        }
        if let Some(first) = items.first() {
            let first_type = first.val_type();
            if items.iter().all(|v| v.val_type() == first_type) {
                return Ok(Value::Array(first_type, items));
            }
        }
        return Ok(Value::DynamicArray(items));
    }
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut map = HashMap::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let key = k.extract::<String>()?;
            map.insert(key, py_to_value(&v, compact_ints)?);
        }
        return Ok(Value::Map(map));
    }
    if let Ok(dc_fields) = obj.getattr("__dataclass_fields__") {
        let fields_dict = dc_fields.cast::<PyDict>()?;
        let mut map = HashMap::with_capacity(fields_dict.len());
        for (k, _) in fields_dict.iter() {
            let key = k.extract::<String>()?;
            let field_val = obj.getattr(key.as_str())?;
            map.insert(key, py_to_value(&field_val, compact_ints)?);
        }
        return Ok(Value::Map(map));
    }

    Err(PyTypeError::new_err(format!(
        "Unsupported Python type for BinForge: {}",
        obj.get_type().name()?
    )))
}

pub fn value_to_py<'py>(
    py: Python<'py>,
    val: Value,
    schemas: &HashMap<u16, StructSchema>,
    interned_fields: &HashMap<u16, Vec<Bound<'py, PyString>>>,
    cipher_key: Option<&[u8; 32]>,
) -> PyResult<Bound<'py, PyAny>> {
    Ok(match val {
        Value::Null => py.None().into_bound(py),
        Value::Bool(v) => v.into_pyobject(py)?.to_owned().into_any(),
        Value::I8(v) => v.into_pyobject(py)?.into_any(),
        Value::I16(v) => v.into_pyobject(py)?.into_any(),
        Value::I32(v) => v.into_pyobject(py)?.into_any(),
        Value::I64(v) => v.into_pyobject(py)?.into_any(),
        Value::I128(v) => v.into_pyobject(py)?.into_any(),
        Value::U8(v) => v.into_pyobject(py)?.into_any(),
        Value::U16(v) => v.into_pyobject(py)?.into_any(),
        Value::U32(v) => v.into_pyobject(py)?.into_any(),
        Value::U64(v) => v.into_pyobject(py)?.into_any(),
        Value::U128(v) => v.into_pyobject(py)?.into_any(),
        Value::F32(v) => v.into_pyobject(py)?.into_any(),
        Value::F64(v) => v.into_pyobject(py)?.into_any(),
        Value::Str(s) => s.into_pyobject(py)?.into_any(),
        Value::Bytes(b) | Value::File(b) => PyBytes::new(py, &b).into_any(),
        Value::Array(_, items) | Value::DynamicArray(items) => {
            let py_items: Vec<Bound<'py, PyAny>> = items
                .into_iter()
                .map(|item| value_to_py(py, item, schemas, interned_fields, cipher_key))
                .collect::<PyResult<_>>()?;
            PyList::new(py, py_items)?.into_any()
        }
        Value::Map(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(
                    PyString::intern(py, &k),
                    value_to_py(py, v, schemas, interned_fields, cipher_key)?,
                )?;
            }
            dict.into_any()
        }
        Value::Dir(files) => PyList::new(py, files)?.into_any(),
        Value::Struct(struct_id, _, fields) => {
            let schema = schemas.get(&struct_id).ok_or_else(|| {
                PyValueError::new_err(format!("Unknown struct schema id: {struct_id}"))
            })?;
            let cached_names = interned_fields.get(&struct_id);
            let dict = PyDict::new(py);

            for pf in fields {
                let field_idx = pf.field_index as usize;
                let val_obj = if let Some(inline_val) = pf.inline_value {
                    value_to_py(py, inline_val, schemas, interned_fields, cipher_key)?
                } else {
                    let unpacked =
                        unpack_entry(&pf.data, pf.mask, cipher_key).map_err(to_py_err)?;
                    let mut inner_reader = SliceReader::new(&unpacked);
                    decode_slice_to_py(
                        py,
                        &mut inner_reader,
                        pf.val_type,
                        schemas,
                        interned_fields,
                        cipher_key,
                    )?
                };

                if let Some(names) = cached_names
                    && let Some(py_key) = names.get(field_idx)
                {
                    dict.set_item(py_key, val_obj)?;
                } else {
                    let fname = schema.fields.get(field_idx).ok_or_else(|| {
                        PyValueError::new_err(format!(
                            "Struct '{}' field index {field_idx} out of bounds",
                            schema.name
                        ))
                    })?;
                    dict.set_item(PyString::intern(py, fname), val_obj)?;
                }
            }
            dict.into_any()
        }
    })
}
