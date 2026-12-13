use std::collections::HashMap;
use std::fs::File;
use std::io::Cursor;

use memmap2::Mmap;
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};

use binforge::pipeline::unpack_entry;
use binforge::{
    BinForge as CoreBinForge, BinForgeError, Entry, EntryOptions, FieldIndexWidth, HeadFlags,
    OptionsMask, StructSchema, Value, ValueType,
};

fn to_py_err(err: BinForgeError) -> PyErr {
    match err {
        BinForgeError::KeyNotFound(k) => PyKeyError::new_err(k),
        BinForgeError::TypeMismatch { expected, actual } => {
            PyTypeError::new_err(format!("Type mismatch: expected {expected}, got {actual}"))
        }
        BinForgeError::MissingKey
        | BinForgeError::Crypto
        | BinForgeError::InvalidData(_)
        | BinForgeError::Utf8(_)
        | BinForgeError::Compression(_) => PyValueError::new_err(err.to_string()),
        BinForgeError::Io(e) => PyRuntimeError::new_err(e.to_string()),
    }
}

fn parse_cipher_key(key: Option<&[u8]>) -> PyResult<Option<[u8; 32]>> {
    match key {
        None => Ok(None),
        Some(bytes) => {
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                PyValueError::new_err("cipher_key must be exactly 32 bytes (256 bits)")
            })?;
            Ok(Some(arr))
        }
    }
}

fn parse_custom_magic(magic: Option<&[u8]>) -> PyResult<Option<[u8; 4]>> {
    match magic {
        None => Ok(None),
        Some(bytes) => {
            let arr: [u8; 4] = bytes
                .try_into()
                .map_err(|_| PyValueError::new_err("custom_magic must be exactly 4 bytes"))?;
            Ok(Some(arr))
        }
    }
}

fn coerce_value_type(val: Value, target: ValueType) -> PyResult<Value> {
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
        _ => None,
    };

    if let Some(n) = as_i128 {
        return match target {
            ValueType::U8 => u8::try_from(n)
                .map(Value::U8)
                .map_err(|_| PyValueError::new_err("Value out of u8 range")),
            ValueType::U16 => u16::try_from(n)
                .map(Value::U16)
                .map_err(|_| PyValueError::new_err("Value out of u16 range")),
            ValueType::U32 => u32::try_from(n)
                .map(Value::U32)
                .map_err(|_| PyValueError::new_err("Value out of u32 range")),
            ValueType::U64 => u64::try_from(n)
                .map(Value::U64)
                .map_err(|_| PyValueError::new_err("Value out of u64 range")),
            ValueType::U128 => u128::try_from(n)
                .map(Value::U128)
                .map_err(|_| PyValueError::new_err("Value out of u128 range")),
            ValueType::I8 => i8::try_from(n)
                .map(Value::I8)
                .map_err(|_| PyValueError::new_err("Value out of i8 range")),
            ValueType::I16 => i16::try_from(n)
                .map(Value::I16)
                .map_err(|_| PyValueError::new_err("Value out of i16 range")),
            ValueType::I32 => i32::try_from(n)
                .map(Value::I32)
                .map_err(|_| PyValueError::new_err("Value out of i32 range")),
            ValueType::I64 => i64::try_from(n)
                .map(Value::I64)
                .map_err(|_| PyValueError::new_err("Value out of i64 range")),
            ValueType::I128 => Ok(Value::I128(n)),
            _ => Ok(val),
        };
    }

    if let (Value::F64(f), ValueType::F32) = (&val, target) {
        return Ok(Value::F32(*f as f32));
    }

    Ok(val)
}

/// Zero-allocation byte slice reader for direct single-pass decoding into Python objects.
struct SliceReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> SliceReader<'a> {
    #[inline]
    fn new(buf: &'a [u8]) -> Self {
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
fn decode_slice_to_py<'py>(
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

fn build_interned_fields<'py>(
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

fn py_to_value(obj: &Bound<'_, PyAny>, compact_ints: bool) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    if obj.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
        if compact_ints {
            if let Ok(v) = obj.extract::<u8>() {
                return Ok(Value::U8(v));
            }
            if let Ok(v) = obj.extract::<i8>() {
                return Ok(Value::I8(v));
            }
            if let Ok(v) = obj.extract::<u16>() {
                return Ok(Value::U16(v));
            }
            if let Ok(v) = obj.extract::<i16>() {
                return Ok(Value::I16(v));
            }
            if let Ok(v) = obj.extract::<u32>() {
                return Ok(Value::U32(v));
            }
            if let Ok(v) = obj.extract::<i32>() {
                return Ok(Value::I32(v));
            }
        }
        if let Ok(v) = obj.extract::<i64>() {
            return Ok(Value::I64(v));
        }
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

fn value_to_py<'py>(py: Python<'py>, val: Value) -> PyResult<Bound<'py, PyAny>> {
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
                .map(|item| value_to_py(py, item))
                .collect::<PyResult<_>>()?;
            PyList::new(py, py_items)?.into_any()
        }
        Value::Map(map) => {
            let dict = PyDict::new(py);
            for (k, v) in map {
                dict.set_item(k, value_to_py(py, v)?)?;
            }
            dict.into_any()
        }
        Value::Dir(files) => PyList::new(py, files)?.into_any(),
        Value::Struct(_, _, fields) => PyList::new(
            py,
            fields
                .into_iter()
                .map(|pf| PyBytes::new(py, &pf.data).into_any()),
        )?
        .into_any(),
    })
}

#[pyclass(name = "Record", from_py_object)]
pub struct PyRecord {
    value: Value,
    raw_obj: Option<Py<PyAny>>,
    opts: EntryOptions,
}

impl Clone for PyRecord {
    fn clone(&self) -> Self {
        let raw_obj = self
            .raw_obj
            .as_ref()
            .map(|obj| Python::attach(|py| obj.clone_ref(py)));
        Self {
            value: self.value.clone(),
            raw_obj,
            opts: self.opts.clone(),
        }
    }
}

#[pymethods]
impl PyRecord {
    #[new]
    #[pyo3(signature = (value = None))]
    fn new(value: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let (val, raw_obj) = match value {
            Some(v) => (py_to_value(v, false)?, Some(v.clone().unbind())),
            None => (Value::Null, None),
        };
        Ok(Self {
            value: val,
            raw_obj,
            opts: EntryOptions::default(),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn u8(val: u8) -> Self {
        Self {
            value: Value::U8(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn u16(val: u16) -> Self {
        Self {
            value: Value::U16(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn u32(val: u32) -> Self {
        Self {
            value: Value::U32(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn u64(val: u64) -> Self {
        Self {
            value: Value::U64(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn u128(val: u128) -> Self {
        Self {
            value: Value::U128(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn i8(val: i8) -> Self {
        Self {
            value: Value::I8(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn i16(val: i16) -> Self {
        Self {
            value: Value::I16(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn i32(val: i32) -> Self {
        Self {
            value: Value::I32(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn i64(val: i64) -> Self {
        Self {
            value: Value::I64(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0))]
    fn i128(val: i128) -> Self {
        Self {
            value: Value::I128(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0.0))]
    fn f32(val: f32) -> Self {
        Self {
            value: Value::F32(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = 0.0))]
    fn f64(val: f64) -> Self {
        Self {
            value: Value::F64(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = false))]
    fn bool(val: bool) -> Self {
        Self {
            value: Value::Bool(val),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = ""))]
    fn str(val: &str) -> Self {
        Self {
            value: Value::Str(val.to_string()),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    #[staticmethod]
    #[pyo3(signature = (val = None))]
    fn bytes(val: Option<&[u8]>) -> Self {
        Self {
            value: Value::Bytes(val.unwrap_or(&[]).to_vec()),
            raw_obj: None,
            opts: EntryOptions::default(),
        }
    }

    fn compress(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
        slf.opts.compress = true;
        slf
    }

    fn encrypt(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
        slf.opts.encrypt = true;
        slf
    }

    fn hash(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
        slf.opts.hash = true;
        slf
    }

    fn capacity(mut slf: PyRefMut<'_, Self>, cap: u64) -> PyRefMut<'_, Self> {
        slf.opts.capacity = Some(cap);
        slf
    }

    fn append_only(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
        slf.opts.append_only = true;
        slf
    }

    fn no_inherit(mut slf: PyRefMut<'_, Self>) -> PyRefMut<'_, Self> {
        slf.opts.inherit = false;
        slf
    }
}

enum Engine {
    ReadWrite(CoreBinForge<File>),
    ReadOnlyMmap(CoreBinForge<Cursor<Mmap>>),
    Closed,
}

#[pyclass(name = "BinForge", unsendable)]
pub struct PyBinForge {
    engine: Engine,
    field_types: HashMap<(u16, String), ValueType>,
    compact_ints: bool,
}

impl PyBinForge {
    fn rw(&mut self) -> PyResult<&mut CoreBinForge<File>> {
        match &mut self.engine {
            Engine::ReadWrite(bf) => Ok(bf),
            Engine::ReadOnlyMmap(_) => Err(PyRuntimeError::new_err(
                "Archive is opened in read-only mmap mode",
            )),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    /// Recursively converts a Python dataclass / dict into a `Value::Struct` if its keys
    /// match a registered struct schema, applying field-level `Record` options and typed coercions.
    fn pack_obj_or_value(&mut self, obj: &Bound<'_, PyAny>) -> PyResult<Value> {
        if let Ok(rec) = obj.extract::<PyRecord>() {
            if let Some(raw) = &rec.raw_obj {
                let bound = raw.bind(obj.py());
                return self.pack_obj_or_value(bound);
            }
            return Ok(rec.value);
        }

        let extracted_pairs: Option<Vec<(String, Bound<'_, PyAny>)>> =
            if let Ok(dict) = obj.cast::<PyDict>() {
                let mut pairs = Vec::with_capacity(dict.len());
                for (k, v) in dict.iter() {
                    pairs.push((k.extract::<String>()?, v));
                }
                Some(pairs)
            } else if let Ok(dc_fields) = obj.getattr("__dataclass_fields__") {
                let fields_dict = dc_fields.cast::<PyDict>()?;
                let mut pairs = Vec::with_capacity(fields_dict.len());
                for (k, _) in fields_dict.iter() {
                    let fname = k.extract::<String>()?;
                    let fval = obj.getattr(fname.as_str())?;
                    pairs.push((fname, fval));
                }
                Some(pairs)
            } else {
                None
            };

        if let Some(pairs) = extracted_pairs {
            let matched_schema = {
                let bf = self.rw()?;
                bf.schemas().values().find_map(|schema| {
                    if schema.fields.len() == pairs.len()
                        && schema
                            .fields
                            .iter()
                            .all(|f| pairs.iter().any(|(k, _)| k == f))
                    {
                        Some((schema.id, schema.name.clone()))
                    } else {
                        None
                    }
                })
            };

            if let Some((schema_id, struct_name)) = matched_schema {
                let mut entries = Vec::with_capacity(pairs.len());
                for (fname, fval) in pairs {
                    let (mut val, opts) = if let Ok(rec) = fval.extract::<PyRecord>() {
                        let inner = if let Some(raw) = &rec.raw_obj {
                            self.pack_obj_or_value(raw.bind(fval.py()))?
                        } else {
                            rec.value
                        };
                        (inner, Some(rec.opts))
                    } else {
                        (self.pack_obj_or_value(&fval)?, None)
                    };

                    if let Some(&target_type) = self.field_types.get(&(schema_id, fname.clone())) {
                        val = coerce_value_type(val, target_type)?;
                    }

                    entries.push((
                        fname,
                        Entry {
                            value: val,
                            options: opts,
                        },
                    ));
                }

                let bf = self.rw()?;
                return bf
                    .make_struct_entries(&struct_name, entries)
                    .map_err(to_py_err);
            }
        }

        py_to_value(obj, self.compact_ints)
    }
}

#[pymethods]
impl PyBinForge {
    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None, struct_mode = false, custom_magic = None, compact_ints = false))]
    fn create(
        path: &str,
        cipher_key: Option<&[u8]>,
        struct_mode: bool,
        custom_magic: Option<&[u8]>,
        compact_ints: bool,
    ) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let magic = parse_custom_magic(custom_magic)?;
        let flags = HeadFlags {
            struct_mode,
            has_custom_magic: magic.is_some(),
            ..HeadFlags::default()
        };
        let bf =
            CoreBinForge::create_file_with_magic(path, flags, key, magic).map_err(to_py_err)?;
        Ok(Self {
            engine: Engine::ReadWrite(bf),
            field_types: HashMap::new(),
            compact_ints,
        })
    }

    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None, compact_ints = false))]
    fn open(path: &str, cipher_key: Option<&[u8]>, compact_ints: bool) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let bf = CoreBinForge::open_file(path, key).map_err(to_py_err)?;
        Ok(Self {
            engine: Engine::ReadWrite(bf),
            field_types: HashMap::new(),
            compact_ints,
        })
    }

    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None))]
    fn open_mmap(path: &str, cipher_key: Option<&[u8]>) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let bf = CoreBinForge::open_mmap(path, key).map_err(to_py_err)?;
        Ok(Self {
            engine: Engine::ReadOnlyMmap(bf),
            field_types: HashMap::new(),
            compact_ints: false,
        })
    }

    #[getter]
    fn custom_magic<'py>(&self, py: Python<'py>) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let magic = match &self.engine {
            Engine::ReadWrite(bf) => bf.custom_magic(),
            Engine::ReadOnlyMmap(bf) => bf.custom_magic(),
            Engine::Closed => return Err(PyRuntimeError::new_err("Archive is already closed")),
        };
        Ok(magic.map(|m| PyBytes::new(py, m)))
    }

    /// Registers a struct schema by name + field list or by `@dataclass` / annotated class.
    #[pyo3(signature = (schema_or_cls, fields = None, field_opts = None, field_capacity = None))]
    fn register_struct(
        &mut self,
        schema_or_cls: &Bound<'_, PyAny>,
        fields: Option<Vec<String>>,
        field_opts: Option<&Bound<'_, PyDict>>,
        field_capacity: Option<u64>,
    ) -> PyResult<u16> {
        let mut opts_map: HashMap<String, EntryOptions> = HashMap::new();
        let mut typed_fields: Vec<(String, ValueType)> = Vec::new();

        if let Some(dict) = field_opts {
            for (k, v) in dict.iter() {
                let fname = k.extract::<String>()?;
                let rec = v.extract::<PyRecord>()?;
                opts_map.insert(fname.clone(), rec.opts);
                if rec.value.val_type() != ValueType::Null {
                    typed_fields.push((fname, rec.value.val_type()));
                }
            }
        }

        let (name, field_names) = if let Some(field_list) = fields {
            (schema_or_cls.extract::<String>()?, field_list)
        } else {
            let cls_name = schema_or_cls.getattr("__name__")?.extract::<String>()?;
            if let Ok(dc_fields) = schema_or_cls.getattr("__dataclass_fields__") {
                let dict = dc_fields.cast::<PyDict>()?;
                let mut names = Vec::with_capacity(dict.len());
                for (k, _) in dict.iter() {
                    names.push(k.extract::<String>()?);
                }
                (cls_name, names)
            } else if let Ok(ann) = schema_or_cls.getattr("__annotations__") {
                let dict = ann.cast::<PyDict>()?;
                let mut names = Vec::with_capacity(dict.len());
                for (k, _) in dict.iter() {
                    names.push(k.extract::<String>()?);
                }
                (cls_name, names)
            } else {
                return Err(PyTypeError::new_err(
                    "Pass (name: str, fields: list[str]) or a @dataclass / annotated class",
                ));
            }
        };

        let paired: Vec<(String, EntryOptions)> = field_names
            .into_iter()
            .map(|f| {
                let opts = opts_map.remove(&f).unwrap_or_default();
                (f, opts)
            })
            .collect();

        let sid = self
            .rw()?
            .register_struct_full(&name, paired, field_capacity)
            .map_err(to_py_err)?;

        for (fname, vtype) in typed_fields {
            self.field_types.insert((sid, fname), vtype);
        }

        Ok(sid)
    }

    #[pyo3(signature = (key, struct_name, fields, opts = None))]
    fn set_struct(
        &mut self,
        key: &str,
        struct_name: &str,
        fields: &Bound<'_, PyDict>,
        opts: Option<&PyRecord>,
    ) -> PyResult<()> {
        let schema_id = self
            .rw()?
            .schemas()
            .values()
            .find(|s| s.name == struct_name)
            .map(|s| s.id);

        let mut field_entries = Vec::with_capacity(fields.len());
        for (k, v) in fields.iter() {
            let fname = k.extract::<String>()?;
            let (mut val, fopts) = if let Ok(rec) = v.extract::<PyRecord>() {
                let inner = if let Some(raw) = &rec.raw_obj {
                    self.pack_obj_or_value(raw.bind(v.py()))?
                } else {
                    rec.value
                };
                (inner, Some(rec.opts))
            } else {
                (self.pack_obj_or_value(&v)?, None)
            };

            if let Some(sid) = schema_id
                && let Some(&target_type) = self.field_types.get(&(sid, fname.clone()))
            {
                val = coerce_value_type(val, target_type)?;
            }

            field_entries.push((
                fname,
                Entry {
                    value: val,
                    options: fopts,
                },
            ));
        }

        let entry_opts = opts.map(|o| o.opts.clone()).unwrap_or_default();
        self.rw()?
            .set_struct(key, struct_name, field_entries, entry_opts)
            .map_err(to_py_err)
    }

    fn schemas(&self) -> PyResult<HashMap<String, Vec<String>>> {
        let map = match &self.engine {
            Engine::ReadWrite(bf) => bf.schemas(),
            Engine::ReadOnlyMmap(bf) => bf.schemas(),
            Engine::Closed => return Err(PyRuntimeError::new_err("Archive is already closed")),
        };
        Ok(map
            .values()
            .map(|s| (s.name.clone(), s.fields.clone()))
            .collect())
    }

    #[pyo3(signature = (key, value, opts = None))]
    fn set(
        &mut self,
        key: &str,
        value: &Bound<'_, PyAny>,
        opts: Option<&PyRecord>,
    ) -> PyResult<()> {
        if let Ok(rec) = value.extract::<PyRecord>() {
            let final_val = if let Some(raw) = &rec.raw_obj {
                self.pack_obj_or_value(raw.bind(value.py()))?
            } else {
                rec.value
            };
            return self
                .rw()?
                .set_with(key, final_val, rec.opts)
                .map_err(to_py_err);
        }

        let entry_opts = opts.map(|o| o.opts.clone()).unwrap_or_default();
        let val = self.pack_obj_or_value(value)?;
        self.rw()?.set_with(key, val, entry_opts).map_err(to_py_err)
    }

    #[pyo3(signature = (entries, default_opts = None))]
    fn set_many(
        &mut self,
        entries: &Bound<'_, PyDict>,
        default_opts: Option<&PyRecord>,
    ) -> PyResult<()> {
        let def = default_opts.map(|o| o.opts.clone()).unwrap_or_default();
        let mut batch = Vec::with_capacity(entries.len());

        for (k, v) in entries.iter() {
            let key = k.extract::<String>()?;
            if let Ok(rec) = v.extract::<PyRecord>() {
                let final_val = if let Some(raw) = &rec.raw_obj {
                    self.pack_obj_or_value(raw.bind(v.py()))?
                } else {
                    rec.value
                };
                batch.push((
                    key,
                    Entry {
                        value: final_val,
                        options: Some(rec.opts),
                    },
                ));
            } else {
                let val = self.pack_obj_or_value(&v)?;
                batch.push((key, Entry::from(val)));
            }
        }

        self.rw()?.set_many(batch, def).map_err(to_py_err)
    }

    #[pyo3(signature = (key, file_path, opts = None))]
    fn set_file(&mut self, key: &str, file_path: &str, opts: Option<&PyRecord>) -> PyResult<()> {
        let entry_opts = opts.map(|o| o.opts.clone()).unwrap_or_default();
        self.rw()?
            .set_file(key, file_path, entry_opts)
            .map_err(to_py_err)
    }

    #[pyo3(signature = (dir_key, dir_path, default_opts = None, overrides = None))]
    fn set_dir(
        &mut self,
        dir_key: &str,
        dir_path: &str,
        default_opts: Option<&PyRecord>,
        overrides: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<()> {
        let def = default_opts.map(|o| o.opts.clone()).unwrap_or_default();
        let mut map = HashMap::new();

        if let Some(ov_dict) = overrides {
            for (k, v) in ov_dict.iter() {
                let rel_path = k.extract::<String>()?;
                let rec = v.extract::<PyRecord>()?;
                map.insert(rel_path, rec.opts);
            }
        }

        self.rw()?
            .set_dir_with(dir_key, dir_path, def, &map)
            .map_err(to_py_err)
    }

    fn extract_dir(&mut self, dir_key: &str, out_dir: &str) -> PyResult<()> {
        match &mut self.engine {
            Engine::ReadWrite(bf) => bf.extract_dir(dir_key, out_dir).map_err(to_py_err),
            Engine::ReadOnlyMmap(bf) => bf.extract_dir(dir_key, out_dir).map_err(to_py_err),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn get<'py>(&mut self, py: Python<'py>, key: &str) -> PyResult<Bound<'py, PyAny>> {
        match &mut self.engine {
            Engine::ReadOnlyMmap(bf) => {
                let (val_type, raw_cow) = bf.unpack_one_raw(key).map_err(to_py_err)?;
                let schemas = bf.schemas();
                let interned = build_interned_fields(py, schemas);
                let mut reader = SliceReader::new(&raw_cow);
                decode_slice_to_py(
                    py,
                    &mut reader,
                    val_type,
                    schemas,
                    &interned,
                    bf.cipher_key(),
                )
            }
            Engine::ReadWrite(bf) => {
                let val = bf.get_value(key).map_err(to_py_err)?;
                value_to_py(py, val)
            }
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    /// Reads all records in a single zero-copy pass directly into Python objects
    /// (with parallel decompression/decryption via `rayon` in `open_mmap` mode).
    fn get_all<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        match &mut self.engine {
            Engine::ReadOnlyMmap(bf) => {
                let raw_entries = bf.unpack_all_raw().map_err(to_py_err)?;
                let schemas = bf.schemas();
                let interned = build_interned_fields(py, schemas);
                let cipher_key = bf.cipher_key();

                let dict = PyDict::new(py);
                for (key, val_type, raw_cow) in raw_entries {
                    let mut reader = SliceReader::new(&raw_cow);
                    let val_obj = decode_slice_to_py(
                        py,
                        &mut reader,
                        val_type,
                        schemas,
                        &interned,
                        cipher_key,
                    )?;
                    dict.set_item(PyString::new(py, key), val_obj)?;
                }
                Ok(dict)
            }
            Engine::ReadWrite(bf) => {
                let all_map = bf.get_all_seq().map_err(to_py_err)?;
                let dict = PyDict::new(py);
                for (k, v) in all_map {
                    dict.set_item(k, value_to_py(py, v)?)?;
                }
                Ok(dict)
            }
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    /// Reads a list of keys in a single zero-copy pass directly into Python objects.
    fn get_many<'py>(
        &mut self,
        py: Python<'py>,
        keys: Vec<String>,
    ) -> PyResult<Bound<'py, PyDict>> {
        match &mut self.engine {
            Engine::ReadOnlyMmap(bf) => {
                let raw_entries = bf.unpack_many_raw(&keys).map_err(to_py_err)?;
                let schemas = bf.schemas();
                let interned = build_interned_fields(py, schemas);
                let cipher_key = bf.cipher_key();

                let dict = PyDict::new(py);
                for (key, val_type, raw_cow) in raw_entries {
                    let mut reader = SliceReader::new(&raw_cow);
                    let val_obj = decode_slice_to_py(
                        py,
                        &mut reader,
                        val_type,
                        schemas,
                        &interned,
                        cipher_key,
                    )?;
                    dict.set_item(PyString::new(py, key), val_obj)?;
                }
                Ok(dict)
            }
            Engine::ReadWrite(bf) => {
                let dict = PyDict::new(py);
                for k in keys {
                    let v = bf.get_value(&k).map_err(to_py_err)?;
                    dict.set_item(k, value_to_py(py, v)?)?;
                }
                Ok(dict)
            }
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn verify(&mut self, key: &str) -> PyResult<bool> {
        match &mut self.engine {
            Engine::ReadWrite(bf) => bf.verify(key).map_err(to_py_err),
            Engine::ReadOnlyMmap(bf) => bf.verify(key).map_err(to_py_err),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn verify_field(&mut self, key: &str, field_name: &str) -> PyResult<bool> {
        match &mut self.engine {
            Engine::ReadWrite(bf) => bf.verify_field(key, field_name).map_err(to_py_err),
            Engine::ReadOnlyMmap(bf) => bf.verify_field(key, field_name).map_err(to_py_err),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn verify_struct(&mut self, key: &str) -> PyResult<bool> {
        match &mut self.engine {
            Engine::ReadWrite(bf) => bf.verify_struct(key).map_err(to_py_err),
            Engine::ReadOnlyMmap(bf) => bf.verify_struct(key).map_err(to_py_err),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn verify_all(&mut self) -> PyResult<Vec<String>> {
        match &mut self.engine {
            Engine::ReadWrite(bf) => bf.verify_all().map_err(to_py_err),
            Engine::ReadOnlyMmap(bf) => bf.verify_all().map_err(to_py_err),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn remove(&mut self, key: &str) -> PyResult<bool> {
        self.rw()?.remove(key).map_err(to_py_err)
    }

    fn remove_dir(&mut self, dir_key: &str) -> PyResult<usize> {
        self.rw()?.remove_dir(dir_key).map_err(to_py_err)
    }

    fn compact(&mut self) -> PyResult<()> {
        let bf = self.rw()?;
        bf.compact().map_err(to_py_err)?;
        bf.truncate_to_table().map_err(to_py_err)
    }

    fn flush(&mut self) -> PyResult<()> {
        if let Engine::ReadWrite(bf) = &mut self.engine {
            bf.flush().map_err(to_py_err)?;
        }
        Ok(())
    }

    fn close(&mut self) -> PyResult<()> {
        self.flush()?;
        self.engine = Engine::Closed;
        Ok(())
    }

    fn __getitem__<'py>(&mut self, py: Python<'py>, key: &str) -> PyResult<Bound<'py, PyAny>> {
        self.get(py, key)
    }

    fn __setitem__(&mut self, key: &str, value: &Bound<'_, PyAny>) -> PyResult<()> {
        self.set(key, value, None)
    }

    fn __delitem__(&mut self, key: &str) -> PyResult<()> {
        if !self.remove(key)? {
            return Err(PyKeyError::new_err(key.to_string()));
        }
        Ok(())
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, pyo3::types::PyType>,
        _item: &Bound<'py, PyAny>,
    ) -> Bound<'py, pyo3::types::PyType> {
        cls.clone()
    }

    #[pyo3(signature = (_exc_type = None, _exc_val = None, _exc_tb = None))]
    fn __exit__(
        &mut self,
        _exc_type: Option<&Bound<'_, PyAny>>,
        _exc_val: Option<&Bound<'_, PyAny>>,
        _exc_tb: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.close()?;
        Ok(false)
    }
}

#[pymodule]
fn _binforge(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyBinForge>()?;
    m.add_class::<PyRecord>()?;
    Ok(())
}
