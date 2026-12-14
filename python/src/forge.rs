use std::collections::HashMap;
use std::fs::File;
use std::io::Cursor;

use memmap2::Mmap;
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString, PyType};
use rayon::prelude::*;

use binforge::{
    BinForge as CoreBinForge, Entry, EntryOptions, HeadFlags, StructSchema, Value, ValueType,
};

use crate::codec::{SliceReader, coerce_value_type, decode_slice_to_py, py_to_value, value_to_py};
use crate::error::{parse_cipher_key, parse_custom_magic, to_py_err};
use crate::record::PyRecord;

/// Threshold above which `set_many` offloads type coercion and struct field packing to `rayon`.
const PARALLEL_BATCH_THRESHOLD: usize = 512;

type InternedFieldMap = HashMap<u16, Vec<Py<PyString>>>;
type CachedSchemaMaps = (HashMap<u64, u16>, InternedFieldMap);

/// Cached metadata for a registered Python class (`@dataclass` / annotated type)
/// enabling O(1) lookup without string-matching field names or HashMap lookups on every object.
struct CachedClassSchema {
    schema_name: String,
    fields: Vec<(String, Py<PyString>, Option<ValueType>)>,
}

/// Intermediate pure-Rust representation of a record extracted under the GIL,
/// ready for single-pass or parallel (`rayon`) struct field packing.
enum PendingItem {
    Ready(Value, Option<EntryOptions>),
    StructFields {
        schema_name: String,
        fields: Vec<(String, Value, Option<EntryOptions>)>,
        entry_opts: Option<EntryOptions>,
    },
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
    class_schemas: HashMap<usize, CachedClassSchema>,
    schema_by_field_hash: HashMap<u64, u16>,
    /// Cached interned Python field names per schema id, avoiding `PyString::intern` on hot reads.
    interned_fields: InternedFieldMap,
    cipher_key: Option<[u8; 32]>,
    struct_mode: bool,
    compact_ints: bool,
}

impl PyBinForge {
    #[inline]
    fn rw(&mut self) -> PyResult<&mut CoreBinForge<File>> {
        match &mut self.engine {
            Engine::ReadWrite(bf) => Ok(bf),
            Engine::ReadOnlyMmap(_) => Err(PyRuntimeError::new_err(
                "Archive is opened in read-only mmap mode",
            )),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    /// Populates `schema_by_field_hash` and `interned_fields` from existing schemas.
    fn cache_schemas_from_map(
        py: Python<'_>,
        schemas: &HashMap<u16, StructSchema>,
    ) -> CachedSchemaMaps {
        use std::hash::{Hash, Hasher};

        let mut schema_by_field_hash = HashMap::with_capacity(schemas.len());
        let mut interned_fields = HashMap::with_capacity(schemas.len());

        for (sid, schema) in schemas {
            let mut sorted_fields = schema.fields.clone();
            sorted_fields.sort();
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            sorted_fields.hash(&mut hasher);
            schema_by_field_hash.insert(hasher.finish(), *sid);

            let py_names = schema
                .fields
                .iter()
                .map(|name| PyString::intern(py, name).unbind())
                .collect();
            interned_fields.insert(*sid, py_names);
        }

        (schema_by_field_hash, interned_fields)
    }

    /// Ensures `interned_fields` is populated and returns cheap GIL-bound references.
    fn bound_interned_fields<'py>(
        &mut self,
        py: Python<'py>,
    ) -> PyResult<HashMap<u16, Vec<Bound<'py, PyString>>>> {
        if self.interned_fields.is_empty() {
            let schemas = match &self.engine {
                Engine::ReadOnlyMmap(bf) => bf.schemas(),
                Engine::ReadWrite(bf) => bf.schemas(),
                Engine::Closed => return Err(PyRuntimeError::new_err("Archive is already closed")),
            };
            for (sid, schema) in schemas {
                let py_names = schema
                    .fields
                    .iter()
                    .map(|name| PyString::intern(py, name).unbind())
                    .collect();
                self.interned_fields.insert(*sid, py_names);
            }
        }

        Ok(self
            .interned_fields
            .iter()
            .map(|(id, names)| (*id, names.iter().map(|s| s.bind(py).clone()).collect()))
            .collect())
    }

    /// Fast O(1) extraction of a Python object into a pure-Rust `PendingItem` under the GIL.
    fn extract_pending_item(&self, obj: &Bound<'_, PyAny>) -> PyResult<PendingItem> {
        if obj.is_instance_of::<PyRecord>() {
            let rec: PyRecord = obj.extract()?;
            if let Some(raw) = &rec.raw_obj {
                let mut inner = self.extract_pending_item(raw.bind(obj.py()))?;
                match &mut inner {
                    PendingItem::Ready(_, opts) => *opts = Some(rec.opts),
                    PendingItem::StructFields { entry_opts, .. } => *entry_opts = Some(rec.opts),
                }
                return Ok(inner);
            }
            return Ok(PendingItem::Ready(rec.value, Some(rec.opts)));
        }

        // Fast path: O(1) lookup by Python class pointer (`PyType` address).
        let type_ptr = obj.get_type().as_ptr() as usize;
        if let Some(cached) = self.class_schemas.get(&type_ptr) {
            let py = obj.py();
            let mut fields = Vec::with_capacity(cached.fields.len());
            for (fname, py_fname, target_type) in &cached.fields {
                let fval = obj.getattr(py_fname.bind(py))?;
                let (mut val, opts) = if fval.is_instance_of::<PyRecord>() {
                    let rec: PyRecord = fval.extract()?;
                    let inner = if let Some(raw) = &rec.raw_obj {
                        self.pack_obj_or_value_imm(raw.bind(py))?
                    } else {
                        rec.value
                    };
                    (inner, Some(rec.opts))
                } else {
                    (self.pack_obj_or_value_imm(&fval)?, None)
                };
                if let Some(t) = target_type {
                    val = coerce_value_type(val, *t)?;
                }
                fields.push((fname.clone(), val, opts));
            }
            return Ok(PendingItem::StructFields {
                schema_name: cached.schema_name.clone(),
                fields,
                entry_opts: None,
            });
        }

        // Fallback path for dicts or unregistered dataclasses when schemas exist.
        if !self.class_schemas.is_empty()
            || matches!(&self.engine, Engine::ReadWrite(bf) if !bf.schemas().is_empty())
        {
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

            if let Some(pairs) = extracted_pairs
                && let Engine::ReadWrite(bf) = &self.engine
            {
                // Fast path: hash the field names and look up schema directly
                let mut field_names: Vec<String> = pairs.iter().map(|(k, _)| k.clone()).collect();
                field_names.sort();
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                use std::hash::{Hash, Hasher};
                field_names.hash(&mut hasher);
                let field_hash = hasher.finish();

                let matched_schema =
                    self.schema_by_field_hash
                        .get(&field_hash)
                        .and_then(|&schema_id| {
                            bf.schemas().get(&schema_id).and_then(|schema| {
                                if schema.fields.len() == pairs.len()
                                    && schema
                                        .fields
                                        .iter()
                                        .all(|f| pairs.iter().any(|(k, _)| k == f))
                                {
                                    Some((schema_id, schema.name.clone()))
                                } else {
                                    None
                                }
                            })
                        });

                if let Some((schema_id, schema_name)) = matched_schema {
                    let mut fields = Vec::with_capacity(pairs.len());
                    for (fname, fval) in pairs {
                        let (mut val, opts) = if fval.is_instance_of::<PyRecord>() {
                            let rec: PyRecord = fval.extract()?;
                            let inner = if let Some(raw) = &rec.raw_obj {
                                self.pack_obj_or_value_imm(raw.bind(fval.py()))?
                            } else {
                                rec.value
                            };
                            (inner, Some(rec.opts))
                        } else {
                            (self.pack_obj_or_value_imm(&fval)?, None)
                        };
                        if let Some(&target_type) =
                            self.field_types.get(&(schema_id, fname.clone()))
                        {
                            val = coerce_value_type(val, target_type)?;
                        }
                        fields.push((fname, val, opts));
                    }
                    return Ok(PendingItem::StructFields {
                        schema_name,
                        fields,
                        entry_opts: None,
                    });
                }
            }
        }

        Ok(PendingItem::Ready(
            py_to_value(obj, self.compact_ints)?,
            None,
        ))
    }

    #[inline]
    fn finalize_pending_item(&self, item: PendingItem) -> PyResult<Entry> {
        match item {
            PendingItem::Ready(val, opts) => Ok(Entry {
                value: val,
                options: opts,
            }),
            PendingItem::StructFields {
                schema_name,
                fields,
                entry_opts,
            } => {
                let entries = fields.into_iter().map(|(fname, val, opts)| {
                    (
                        fname,
                        Entry {
                            value: val,
                            options: opts,
                        },
                    )
                });

                let val = match &self.engine {
                    Engine::ReadWrite(bf) => bf
                        .make_struct_entries(&schema_name, entries)
                        .map_err(to_py_err)?,
                    _ => return Err(PyRuntimeError::new_err("Archive is not writable")),
                };

                Ok(Entry {
                    value: val,
                    options: entry_opts,
                })
            }
        }
    }

    fn pack_obj_or_value_imm(&self, obj: &Bound<'_, PyAny>) -> PyResult<Value> {
        let pending = self.extract_pending_item(obj)?;
        Ok(self.finalize_pending_item(pending)?.value)
    }

    #[inline]
    fn prepare_item(
        key: String,
        item: PendingItem,
        schemas: &HashMap<u16, StructSchema>,
        struct_mode: bool,
        cipher_key: Option<&[u8; 32]>,
        def: &EntryOptions,
    ) -> Result<(String, Value, EntryOptions), String> {
        match item {
            PendingItem::Ready(v, opts) => Ok((key, v, opts.unwrap_or_else(|| def.clone()))),
            PendingItem::StructFields {
                schema_name,
                fields,
                entry_opts,
            } => {
                let entries = fields.into_iter().map(|(fname, val, opts)| {
                    (
                        fname,
                        Entry {
                            value: val,
                            options: opts,
                        },
                    )
                });
                let struct_val = CoreBinForge::<Cursor<Vec<u8>>>::build_struct_with_key(
                    schemas,
                    struct_mode,
                    cipher_key,
                    &schema_name,
                    entries,
                )
                .map_err(|e| e.to_string())?;
                Ok((key, struct_val, entry_opts.unwrap_or_else(|| def.clone())))
            }
        }
    }

    fn get_required<'py>(&mut self, py: Python<'py>, key: &str) -> PyResult<Bound<'py, PyAny>> {
        let interned = self.bound_interned_fields(py)?;
        let cipher_key = self.cipher_key;

        match &mut self.engine {
            Engine::ReadOnlyMmap(bf) => {
                let schemas = bf.schemas();
                let (val_type, raw_cow) = bf.unpack_one_raw(key).map_err(to_py_err)?;
                let mut reader = SliceReader::new(&raw_cow);
                decode_slice_to_py(
                    py,
                    &mut reader,
                    val_type,
                    schemas,
                    &interned,
                    cipher_key.as_ref(),
                )
            }
            Engine::ReadWrite(bf) => {
                let val = bf.get_value(key).map_err(to_py_err)?;
                let schemas = bf.schemas();
                value_to_py(py, val, schemas, &interned, cipher_key.as_ref())
            }
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }
}

#[pymethods]
impl PyBinForge {
    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None, struct_mode = false, custom_magic = None, compact_ints = false, global_compress = false, global_encrypt = false, has_global_hash = false))]
    #[allow(clippy::too_many_arguments)]
    fn create(
        path: &str,
        cipher_key: Option<&[u8]>,
        struct_mode: bool,
        custom_magic: Option<&[u8]>,
        compact_ints: bool,
        global_compress: bool,
        global_encrypt: bool,
        has_global_hash: bool,
    ) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let magic = parse_custom_magic(custom_magic)?;
        let flags = HeadFlags {
            struct_mode,
            global_compress,
            global_encrypt,
            has_custom_magic: magic.is_some(),
            has_global_hash,
        };
        let bf =
            CoreBinForge::create_file_with_magic(path, flags, key, magic).map_err(to_py_err)?;
        Ok(Self {
            engine: Engine::ReadWrite(bf),
            field_types: HashMap::new(),
            class_schemas: HashMap::new(),
            schema_by_field_hash: HashMap::new(),
            interned_fields: HashMap::new(),
            cipher_key: key,
            struct_mode,
            compact_ints,
        })
    }

    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None, compact_ints = false))]
    fn open(
        py: Python<'_>,
        path: &str,
        cipher_key: Option<&[u8]>,
        compact_ints: bool,
    ) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let bf = CoreBinForge::open_file(path, key).map_err(to_py_err)?;
        let struct_mode = bf.is_struct_mode();
        let (schema_by_field_hash, interned_fields) =
            Self::cache_schemas_from_map(py, bf.schemas());

        Ok(Self {
            engine: Engine::ReadWrite(bf),
            field_types: HashMap::new(),
            class_schemas: HashMap::new(),
            schema_by_field_hash,
            interned_fields,
            cipher_key: key,
            struct_mode,
            compact_ints,
        })
    }

    #[staticmethod]
    #[pyo3(signature = (path, cipher_key = None))]
    fn open_mmap(py: Python<'_>, path: &str, cipher_key: Option<&[u8]>) -> PyResult<Self> {
        let key = parse_cipher_key(cipher_key)?;
        let bf = CoreBinForge::open_mmap(path, key).map_err(to_py_err)?;
        let struct_mode = bf.is_struct_mode();
        let (schema_by_field_hash, interned_fields) =
            Self::cache_schemas_from_map(py, bf.schemas());

        Ok(Self {
            engine: Engine::ReadOnlyMmap(bf),
            field_types: HashMap::new(),
            class_schemas: HashMap::new(),
            schema_by_field_hash,
            interned_fields,
            cipher_key: key,
            struct_mode,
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

    #[getter]
    fn global_compress(&self) -> PyResult<bool> {
        match &self.engine {
            Engine::ReadWrite(bf) => Ok(bf.is_global_compress()),
            Engine::ReadOnlyMmap(bf) => Ok(bf.is_global_compress()),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    #[getter]
    fn global_encrypt(&self) -> PyResult<bool> {
        match &self.engine {
            Engine::ReadWrite(bf) => Ok(bf.is_global_encrypt()),
            Engine::ReadOnlyMmap(bf) => Ok(bf.is_global_encrypt()),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    #[getter]
    fn has_global_hash(&self) -> PyResult<bool> {
        match &self.engine {
            Engine::ReadWrite(bf) => Ok(bf.has_global_hash()),
            Engine::ReadOnlyMmap(bf) => Ok(bf.has_global_hash()),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn update_global_hash<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let digest = self.rw()?.update_global_hash().map_err(to_py_err)?;
        Ok(PyBytes::new(py, &digest))
    }

    fn seal<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        let digest = self.rw()?.seal().map_err(to_py_err)?;
        Ok(PyBytes::new(py, &digest))
    }

    fn verify_global_hash(&self) -> PyResult<bool> {
        match &self.engine {
            Engine::ReadWrite(bf) => bf.verify_global_hash().map_err(to_py_err),
            Engine::ReadOnlyMmap(bf) => bf.verify_global_hash().map_err(to_py_err),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    /// Registers a struct schema by name + field list or by `@dataclass` / annotated class.
    #[pyo3(signature = (schema_or_cls, fields = None, field_opts = None, field_capacity = None))]
    fn register_struct(
        &mut self,
        py: Python<'_>,
        schema_or_cls: &Bound<'_, PyAny>,
        fields: Option<Vec<String>>,
        field_opts: Option<&Bound<'_, PyDict>>,
        field_capacity: Option<u64>,
    ) -> PyResult<u16> {
        let mut opts_map: HashMap<String, EntryOptions> = HashMap::new();
        let mut typed_map: HashMap<String, ValueType> = HashMap::new();

        if let Some(dict) = field_opts {
            for (k, v) in dict.iter() {
                let fname = k.extract::<String>()?;
                let rec = v.extract::<PyRecord>()?;
                opts_map.insert(fname.clone(), rec.opts);
                if rec.value.val_type() != ValueType::Null {
                    typed_map.insert(fname, rec.value.val_type());
                }
            }
        }

        let (name, field_names, class_ptr) = if let Some(field_list) = fields {
            (schema_or_cls.extract::<String>()?, field_list, None)
        } else {
            let cls_name = schema_or_cls.getattr("__name__")?.extract::<String>()?;
            let ptr = schema_or_cls.as_ptr() as usize;
            if let Ok(dc_fields) = schema_or_cls.getattr("__dataclass_fields__") {
                let dict = dc_fields.cast::<PyDict>()?;
                let mut names = Vec::with_capacity(dict.len());
                for (k, _) in dict.iter() {
                    names.push(k.extract::<String>()?);
                }
                (cls_name, names, Some(ptr))
            } else if let Ok(ann) = schema_or_cls.getattr("__annotations__") {
                let dict = ann.cast::<PyDict>()?;
                let mut names = Vec::with_capacity(dict.len());
                for (k, _) in dict.iter() {
                    names.push(k.extract::<String>()?);
                }
                (cls_name, names, Some(ptr))
            } else {
                return Err(PyTypeError::new_err(
                    "Pass (name: str, fields: list[str]) or a @dataclass / annotated class",
                ));
            }
        };

        let cached_fields: Vec<(String, Py<PyString>, Option<ValueType>)> = field_names
            .iter()
            .map(|f| {
                (
                    f.clone(),
                    PyString::intern(py, f).unbind(),
                    typed_map.get(f).copied(),
                )
            })
            .collect();

        let py_interned_names: Vec<Py<PyString>> = cached_fields
            .iter()
            .map(|(_, py_name, _)| py_name.clone_ref(py))
            .collect();

        let paired: Vec<(String, EntryOptions)> = field_names
            .clone()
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
        self.struct_mode = true;

        if let Some(ptr) = class_ptr {
            self.class_schemas.insert(
                ptr,
                CachedClassSchema {
                    schema_name: name,
                    fields: cached_fields,
                },
            );
        }

        for (fname, vtype) in typed_map {
            self.field_types.insert((sid, fname), vtype);
        }

        // Compute hash of sorted field names for fast dict lookup
        let mut sorted_fields = field_names;
        sorted_fields.sort();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        use std::hash::{Hash, Hasher};
        sorted_fields.hash(&mut hasher);
        self.schema_by_field_hash.insert(hasher.finish(), sid);

        // Cache interned Py<PyString> field names for fast get() lookups
        self.interned_fields.insert(sid, py_interned_names);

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
            let (mut val, fopts) = if v.is_instance_of::<PyRecord>() {
                let rec: PyRecord = v.extract()?;
                let inner = if let Some(raw) = &rec.raw_obj {
                    self.pack_obj_or_value_imm(raw.bind(v.py()))?
                } else {
                    rec.value
                };
                (inner, Some(rec.opts))
            } else {
                (self.pack_obj_or_value_imm(&v)?, None)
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
        let pending = self.extract_pending_item(value)?;
        let mut entry = self.finalize_pending_item(pending)?;
        if let Some(o) = opts {
            entry.options = Some(o.opts.clone());
        }
        let final_opts = entry.options.unwrap_or_default();
        self.rw()?
            .set_with(key, entry.value, final_opts)
            .map_err(to_py_err)
    }

    /// Batch-inserts dictionary entries, using `rayon` outside the GIL for large batches
    /// and coalescing disk writes in the core engine.
    #[pyo3(signature = (entries, default_opts = None))]
    fn set_many(
        &mut self,
        py: Python<'_>,
        entries: &Bound<'_, PyDict>,
        default_opts: Option<&PyRecord>,
    ) -> PyResult<()> {
        let schemas_snapshot = match &self.engine {
            Engine::ReadWrite(bf) => bf.schemas().clone(),
            Engine::ReadOnlyMmap(_) => {
                return Err(PyRuntimeError::new_err(
                    "Archive is opened in read-only mmap mode",
                ));
            }
            Engine::Closed => return Err(PyRuntimeError::new_err("Archive is already closed")),
        };

        let def = default_opts.map(|o| o.opts.clone()).unwrap_or_default();
        let mut raw_batch = Vec::with_capacity(entries.len());

        // Phase 1 (GIL held): fast O(1) extraction from Python objects into pure-Rust PendingItems
        for (k, v) in entries.iter() {
            let key = k.extract::<String>()?;
            let item = self.extract_pending_item(&v)?;
            raw_batch.push((key, item));
        }

        let cipher_key = self.cipher_key;
        let struct_mode = self.struct_mode;

        // Phase 2: parallel struct packing via rayon for larger batches
        let prepared_batch: Result<Vec<(String, Value, EntryOptions)>, String> =
            if raw_batch.len() >= PARALLEL_BATCH_THRESHOLD {
                py.detach(|| {
                    raw_batch
                        .into_par_iter()
                        .map(|(key, item)| {
                            Self::prepare_item(
                                key,
                                item,
                                &schemas_snapshot,
                                struct_mode,
                                cipher_key.as_ref(),
                                &def,
                            )
                        })
                        .collect()
                })
            } else {
                raw_batch
                    .into_iter()
                    .map(|(key, item)| {
                        Self::prepare_item(
                            key,
                            item,
                            &schemas_snapshot,
                            struct_mode,
                            cipher_key.as_ref(),
                            &def,
                        )
                    })
                    .collect()
            };

        let prepared = prepared_batch.map_err(PyValueError::new_err)?;
        let entries_iter = prepared.into_iter().map(|(k, v, o)| {
            (
                k,
                Entry {
                    value: v,
                    options: Some(o),
                },
            )
        });

        self.rw()?.set_many(entries_iter, def).map_err(to_py_err)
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

    #[pyo3(signature = (key, default = None))]
    fn get<'py>(
        &mut self,
        py: Python<'py>,
        key: &str,
        default: Option<Bound<'py, PyAny>>,
    ) -> PyResult<Bound<'py, PyAny>> {
        let is_missing = match &self.engine {
            Engine::ReadOnlyMmap(bf) => !bf.contains(key),
            Engine::ReadWrite(bf) => !bf.contains(key),
            Engine::Closed => return Err(PyRuntimeError::new_err("Archive is already closed")),
        };

        if is_missing {
            return Ok(default.unwrap_or_else(|| py.None().into_bound(py)));
        }

        self.get_required(py, key)
    }

    /// Reads all records in a single zero-copy pass directly into Python objects
    /// (with parallel decompression/decryption via `rayon` when compressed/encrypted records exist).
    fn get_all<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let interned = self.bound_interned_fields(py)?;
        let cipher_key = self.cipher_key;

        match &mut self.engine {
            Engine::ReadOnlyMmap(bf) => {
                let slice = bf.mmap_slice();
                let schemas = bf.schemas();

                let dict = PyDict::new(py);
                if !bf.has_packed_records() {
                    for (key, val_type, offset, stored_size) in bf.iter_raw_records() {
                        let start = offset as usize;
                        let end = start + stored_size as usize;
                        if end > slice.len() {
                            return Err(PyValueError::new_err(format!(
                                "Record '{key}' exceeds archive bounds"
                            )));
                        }
                        let mut reader = SliceReader::new(&slice[start..end]);
                        let val_obj = decode_slice_to_py(
                            py,
                            &mut reader,
                            val_type,
                            schemas,
                            &interned,
                            cipher_key.as_ref(),
                        )?;
                        dict.set_item(PyString::new(py, key), val_obj)?;
                    }
                } else {
                    let raw_entries = bf.unpack_all_raw().map_err(to_py_err)?;
                    for (key, val_type, raw_cow) in raw_entries {
                        let mut reader = SliceReader::new(&raw_cow);
                        let val_obj = decode_slice_to_py(
                            py,
                            &mut reader,
                            val_type,
                            schemas,
                            &interned,
                            cipher_key.as_ref(),
                        )?;
                        dict.set_item(PyString::new(py, key), val_obj)?;
                    }
                }
                Ok(dict)
            }
            Engine::ReadWrite(bf) => {
                let all_map = bf.get_all_seq().map_err(to_py_err)?;
                let schemas = bf.schemas();

                let dict = PyDict::new(py);
                for (k, v) in all_map {
                    dict.set_item(
                        k,
                        value_to_py(py, v, schemas, &interned, cipher_key.as_ref())?,
                    )?;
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
        let interned = self.bound_interned_fields(py)?;
        let cipher_key = self.cipher_key;

        match &mut self.engine {
            Engine::ReadOnlyMmap(bf) => {
                let raw_entries = bf.unpack_many_raw(&keys).map_err(to_py_err)?;
                let schemas = bf.schemas();

                let dict = PyDict::new(py);
                for (key, val_type, raw_cow) in raw_entries {
                    let mut reader = SliceReader::new(&raw_cow);
                    let val_obj = decode_slice_to_py(
                        py,
                        &mut reader,
                        val_type,
                        schemas,
                        &interned,
                        cipher_key.as_ref(),
                    )?;
                    dict.set_item(PyString::new(py, key), val_obj)?;
                }
                Ok(dict)
            }
            Engine::ReadWrite(bf) => {
                let schemas = bf.schemas().clone();

                let dict = PyDict::new(py);
                for k in keys {
                    let v = bf.get_value(&k).map_err(to_py_err)?;
                    dict.set_item(
                        k,
                        value_to_py(py, v, &schemas, &interned, cipher_key.as_ref())?,
                    )?;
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
        self.get_required(py, key)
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

    fn __contains__(&self, key: &str) -> PyResult<bool> {
        match &self.engine {
            Engine::ReadWrite(bf) => Ok(bf.contains(key)),
            Engine::ReadOnlyMmap(bf) => Ok(bf.contains(key)),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn __len__(&self) -> PyResult<usize> {
        match &self.engine {
            Engine::ReadWrite(bf) => Ok(bf.len()),
            Engine::ReadOnlyMmap(bf) => Ok(bf.len()),
            Engine::Closed => Err(PyRuntimeError::new_err("Archive is already closed")),
        }
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[classmethod]
    fn __class_getitem__<'py>(
        cls: &Bound<'py, PyType>,
        _item: &Bound<'py, PyAny>,
    ) -> Bound<'py, PyType> {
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
