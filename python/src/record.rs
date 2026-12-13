use pyo3::prelude::*;

use binforge::{EntryOptions, Value};

use crate::codec::py_to_value;

#[pyclass(name = "Record", from_py_object)]
pub struct PyRecord {
    pub value: Value,
    pub raw_obj: Option<Py<PyAny>>,
    pub opts: EntryOptions,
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
