use std::collections::HashMap;
use std::fs::File;
use std::io::Cursor;

use memmap2::Mmap;
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyInt, PyList, PyString, PyTuple};

use binforge::{BinForge as CoreBinForge, BinForgeError, Entry, EntryOptions, HeadFlags, Value};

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

fn py_to_value(obj: &Bound<'_, PyAny>) -> PyResult<Value> {
    if obj.is_none() {
        return Ok(Value::Null);
    }
    if obj.is_instance_of::<PyBool>() {
        return Ok(Value::Bool(obj.extract::<bool>()?));
    }
    if obj.is_instance_of::<PyInt>() {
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
            items.push(py_to_value(&item)?);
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
            items.push(py_to_value(&item)?);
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
            map.insert(key, py_to_value(&v)?);
        }
        return Ok(Value::Map(map));
    }
    if let Ok(dc_fields) = obj.getattr("__dataclass_fields__") {
        let fields_dict = dc_fields.cast::<PyDict>()?;
        let mut map = HashMap::with_capacity(fields_dict.len());
        for (k, _) in fields_dict.iter() {
            let key = k.extract::<String>()?;
            let field_val = obj.getattr(key.as_str())?;
            map.insert(key, py_to_value(&field_val)?);
        }
        return Ok(Value::Map(map));
    }

    Err(PyTypeError::new_err(format!(
        "Unsupported Python type for BinForge: {}",
        obj.get_type().name()?
    )))
}

fn py_extract_field_entries(obj: &Bound<'_, PyAny>) -> PyResult<Option<Vec<(String, Entry)>>> {
    if let Ok(dict) = obj.cast::<PyDict>() {
        let mut out = Vec::with_capacity(dict.len());
        for (k, v) in dict.iter() {
            let fname = k.extract::<String>()?;
            if let Ok(rec) = v.extract::<PyRecord>() {
                out.push((
                    fname,
                    Entry {
                        value: rec.value,
                        options: Some(rec.opts),
                    },
                ));
            } else {
                out.push((fname, Entry::from(py_to_value(&v)?)));
            }
        }
        return Ok(Some(out));
    }

    if let Ok(dc_fields) = obj.getattr("__dataclass_fields__") {
        let fields_dict = dc_fields.cast::<PyDict>()?;
        let mut out = Vec::with_capacity(fields_dict.len());
        for (k, _) in fields_dict.iter() {
            let fname = k.extract::<String>()?;
            let fval = obj.getattr(fname.as_str())?;
            if let Ok(rec) = fval.extract::<PyRecord>() {
                out.push((
                    fname,
                    Entry {
                        value: rec.value,
                        options: Some(rec.opts),
                    },
                ));
            } else {
                out.push((fname, Entry::from(py_to_value(&fval)?)));
            }
        }
        return Ok(Some(out));
    }

    Ok(None)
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
        Value::Struct(_, fields) => PyList::new(
            py,
            fields
                .into_iter()
                .map(|pf| PyBytes::new(py, &pf.data).into_any()),
        )?
        .into_any(),
    })
}

#[pyclass(name = "Record", from_py_object)]
#[derive(Clone)]
pub struct PyRecord {
    value: Value,
    field_entries: Option<Vec<(String, Entry)>>,
    opts: EntryOptions,
}

#[pymethods]
impl PyRecord {
    #[new]
    #[pyo3(signature = (value = None))]
    fn new(value: Option<&Bound<'_, PyAny>>) -> PyResult<Self> {
        let (val, field_entries) = match value {
            Some(v) => {
                let entries = py_extract_field_entries(v)?;
                (py_to_value(v)?, entries)
            }
            None => (Value::Null, None),
        };
        Ok(Self {
            value: val,
            field_entries,
            opts: EntryOptions::default(),
        })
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

    fn try_pack_matching_struct(
        &mut self,
        entries: Vec<(String, Entry)>,
    ) -> PyResult<Option<Value>> {
        let bf = self.rw()?;

        let matched_name = bf.schemas().values().find_map(|schema| {
            if schema.fields.len() == entries.len()
                && schema
                    .fields
                    .iter()
                    .all(|f| entries.iter().any(|(k, _)| k == f))
            {
                Some(schema.name.clone())
            } else {
                None
            }
        });

        if let Some(struct_name) = matched_name {
            let val = bf
                .make_struct_entries(&struct_name, entries)
                .map_err(to_py_err)?;
            Ok(Some(val))
        } else {
            Ok(None)
        }
    }
}

#[pymethods]
impl PyBinForge {
    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None, struct_mode = false))]
    fn create(path: &str, cipher_key: Option<&[u8]>, struct_mode: bool) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let flags = HeadFlags {
            struct_mode,
            ..HeadFlags::default()
        };
        let bf = CoreBinForge::create_file(path, flags, key).map_err(to_py_err)?;
        Ok(Self {
            engine: Engine::ReadWrite(bf),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None))]
    fn open(path: &str, cipher_key: Option<&[u8]>) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let bf = CoreBinForge::open_file(path, key).map_err(to_py_err)?;
        Ok(Self {
            engine: Engine::ReadWrite(bf),
        })
    }

    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None))]
    fn open_mmap(path: &str, cipher_key: Option<&[u8]>) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let bf = CoreBinForge::open_mmap(path, key).map_err(to_py_err)?;
        Ok(Self {
            engine: Engine::ReadOnlyMmap(bf),
        })
    }

    /// Регистрирует схему структуры по имени и списку полей или по @dataclass классу.
    /// Можно передать `field_opts={"secret": Record().encrypt().hash()}` для опций отдельных полей.
    #[pyo3(signature = (schema_or_cls, fields = None, field_opts = None))]
    fn register_struct(
        &mut self,
        schema_or_cls: &Bound<'_, PyAny>,
        fields: Option<Vec<String>>,
        field_opts: Option<&Bound<'_, PyDict>>,
    ) -> PyResult<u16> {
        let mut opts_map: HashMap<String, EntryOptions> = HashMap::new();
        if let Some(dict) = field_opts {
            for (k, v) in dict.iter() {
                let fname = k.extract::<String>()?;
                let rec = v.extract::<PyRecord>()?;
                opts_map.insert(fname, rec.opts);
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

        self.rw()?
            .register_struct_with_options(&name, paired)
            .map_err(to_py_err)
    }

    /// Явно записывает структуру с возможностью задать опции и на поля (через Record(val)), и на саму структуру (opts).
    #[pyo3(signature = (key, struct_name, fields, opts = None))]
    fn set_struct(
        &mut self,
        key: &str,
        struct_name: &str,
        fields: &Bound<'_, PyDict>,
        opts: Option<&PyRecord>,
    ) -> PyResult<()> {
        let mut field_entries = Vec::with_capacity(fields.len());
        for (k, v) in fields.iter() {
            let fname = k.extract::<String>()?;
            if let Ok(rec) = v.extract::<PyRecord>() {
                field_entries.push((
                    fname,
                    Entry {
                        value: rec.value,
                        options: Some(rec.opts),
                    },
                ));
            } else {
                field_entries.push((fname, Entry::from(py_to_value(&v)?)));
            }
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
            let final_val = if let Some(entries) = rec.field_entries {
                if let Some(struct_val) = self.try_pack_matching_struct(entries)? {
                    struct_val
                } else {
                    rec.value
                }
            } else {
                rec.value
            };
            return self
                .rw()?
                .set_with(key, final_val, rec.opts)
                .map_err(to_py_err);
        }

        let entry_opts = opts.map(|o| o.opts.clone()).unwrap_or_default();
        if let Some(entries) = py_extract_field_entries(value)?
            && let Some(struct_val) = self.try_pack_matching_struct(entries)?
        {
            return self
                .rw()?
                .set_with(key, struct_val, entry_opts)
                .map_err(to_py_err);
        }

        let val = py_to_value(value)?;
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
                let final_val = if let Some(f_entries) = rec.field_entries {
                    if let Some(struct_val) = self.try_pack_matching_struct(f_entries)? {
                        struct_val
                    } else {
                        rec.value
                    }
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
            } else if let Some(f_entries) = py_extract_field_entries(&v)?
                && let Some(struct_val) = self.try_pack_matching_struct(f_entries)?
            {
                batch.push((key, Entry::from(struct_val)));
            } else {
                batch.push((key, Entry::from(py_to_value(&v)?)));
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
        let val = match &mut self.engine {
            Engine::ReadWrite(bf) => bf.get_value(key).map_err(to_py_err)?,
            Engine::ReadOnlyMmap(bf) => bf.get_value(key).map_err(to_py_err)?,
            Engine::Closed => return Err(PyRuntimeError::new_err("Archive is already closed")),
        };
        value_to_py(py, val)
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
