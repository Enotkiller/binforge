use std::collections::HashMap;
use std::path::PathBuf;

use binforge::{EntryOptions, Writer as CoreWriter};
use binforge_format::Bytes;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::error::{parse_key, parse_tag, to_py_err};

fn build_opts(
    compress: Option<i32>,
    encrypt: bool,
    hash: bool,
    capacity: Option<u64>,
) -> EntryOptions {
    let mut opts = EntryOptions::new();
    if let Some(level) = compress {
        opts = opts.compress(level);
    }
    if encrypt {
        opts = opts.encrypt();
    }
    if hash {
        opts = opts.hash();
    }
    if let Some(cap) = capacity {
        opts = opts.capacity(cap);
    }
    opts
}

#[gen_stub_pyclass]
#[pyclass(name = "EntryOptions", from_py_object)]
#[derive(Clone, Default)]
pub struct PyEntryOptions {
    #[pyo3(get, set)]
    pub compress: Option<i32>,
    #[pyo3(get, set)]
    pub encrypt: bool,
    #[pyo3(get, set)]
    pub hash: bool,
    #[pyo3(get, set)]
    pub capacity: Option<u64>,
    #[pyo3(get, set)]
    pub custom_key: Option<Vec<u8>>,
}

#[gen_stub_pymethods]
#[pymethods]
impl PyEntryOptions {
    #[new]
    #[pyo3(signature = (compress=None, encrypt=false, hash=false, capacity=None, custom_key=None))]
    fn new(
        compress: Option<i32>,
        encrypt: bool,
        hash: bool,
        capacity: Option<u64>,
        custom_key: Option<Vec<u8>>,
    ) -> Self {
        Self {
            compress,
            encrypt,
            hash,
            capacity,
            custom_key,
        }
    }
}

impl PyEntryOptions {
    fn to_core(&self) -> PyResult<EntryOptions> {
        let mut opts = build_opts(self.compress, self.encrypt, self.hash, self.capacity);
        if let Some(key) = parse_key(self.custom_key.clone())? {
            opts = opts.encrypt_with(key);
        }
        Ok(opts)
    }
}

#[gen_stub_pyclass]
#[pyclass]
pub struct Archive {
    inner: Option<CoreWriter>,
}

impl Archive {
    fn writer_mut(&mut self) -> PyResult<&mut CoreWriter> {
        self.inner
            .as_mut()
            .ok_or_else(|| PyValueError::new_err("archive is closed"))
    }
}

#[gen_stub_pymethods]
#[pymethods]
impl Archive {
    #[new]
    #[pyo3(signature = (path, tag=None, key=None))]
    fn new(path: String, tag: Option<Vec<u8>>, key: Option<Vec<u8>>) -> PyResult<Self> {
        let w = CoreWriter::create(path, parse_tag(tag)?, parse_key(key)?).map_err(to_py_err)?;
        Ok(Self { inner: Some(w) })
    }

    #[pyo3(signature = (key, data, compress=None, encrypt=false, hash=false, capacity=None))]
    fn set_bytes(
        &mut self,
        key: String,
        data: Vec<u8>,
        compress: Option<i32>,
        encrypt: bool,
        hash: bool,
        capacity: Option<u64>,
    ) -> PyResult<()> {
        let opts = build_opts(compress, encrypt, hash, capacity);
        self.writer_mut()?
            .set_with(key, &Bytes(data), opts)
            .map_err(to_py_err)
    }

    #[pyo3(signature = (items, options=None, default_options=None))]
    fn set_many(
        &mut self,
        items: HashMap<String, Vec<u8>>,
        options: Option<HashMap<String, PyEntryOptions>>,
        default_options: Option<PyEntryOptions>,
    ) -> PyResult<()> {
        let bytes_map: HashMap<String, Bytes> =
            items.into_iter().map(|(k, v)| (k, Bytes(v))).collect();
        let mut core_opts = HashMap::new();
        if let Some(map) = options {
            for (k, v) in map {
                core_opts.insert(k, v.to_core()?);
            }
        }
        let default_core = match default_options {
            Some(o) => o.to_core()?,
            None => EntryOptions::new(),
        };
        self.writer_mut()?
            .set_many(bytes_map, &core_opts, &default_core)
            .map_err(to_py_err)
    }

    #[pyo3(signature = (key, data, chunk_size=65536, compress=None, encrypt=false))]
    fn set_stream_bytes(
        &mut self,
        key: String,
        data: Vec<u8>,
        chunk_size: u32,
        compress: Option<i32>,
        encrypt: bool,
    ) -> PyResult<()> {
        let opts = build_opts(compress, encrypt, false, None);
        self.writer_mut()?
            .set_stream_bytes(key, &data, chunk_size, opts)
            .map_err(to_py_err)
    }

    #[pyo3(signature = (key, file_path, compress=None, encrypt=false, hash=false, stream_chunk=None))]
    fn set_file(
        &mut self,
        key: String,
        file_path: String,
        compress: Option<i32>,
        encrypt: bool,
        hash: bool,
        stream_chunk: Option<u32>,
    ) -> PyResult<()> {
        let opts = build_opts(compress, encrypt, hash, None);
        self.writer_mut()?
            .set_file(key, PathBuf::from(file_path), opts, stream_chunk)
            .map_err(to_py_err)
    }

    #[pyo3(signature = (prefix, dir_path, compress=None, encrypt=false, hash=false, stream_chunk=None))]
    fn set_dir(
        &mut self,
        prefix: String,
        dir_path: String,
        compress: Option<i32>,
        encrypt: bool,
        hash: bool,
        stream_chunk: Option<u32>,
    ) -> PyResult<usize> {
        let opts = build_opts(compress, encrypt, hash, None);
        self.writer_mut()?
            .set_dir(&prefix, PathBuf::from(dir_path), opts, stream_chunk)
            .map_err(to_py_err)
    }

    #[pyo3(signature = (prefix, dir_path, file_options=None, default_options=None, stream_chunk=None))]
    fn set_dir_with_options(
        &mut self,
        prefix: String,
        dir_path: String,
        file_options: Option<HashMap<String, PyEntryOptions>>,
        default_options: Option<PyEntryOptions>,
        stream_chunk: Option<u32>,
    ) -> PyResult<usize> {
        let mut core_opts = HashMap::new();
        if let Some(map) = file_options {
            for (k, v) in map {
                core_opts.insert(k, v.to_core()?);
            }
        }
        let default_core = match default_options {
            Some(o) => o.to_core()?,
            None => EntryOptions::new(),
        };
        self.writer_mut()?
            .set_dir_with_options(
                &prefix,
                PathBuf::from(dir_path),
                &core_opts,
                &default_core,
                stream_chunk,
            )
            .map_err(to_py_err)
    }

    fn remove(&mut self, key: String) -> PyResult<bool> {
        Ok(self.writer_mut()?.remove(&key))
    }

    fn commit(&mut self) -> PyResult<()> {
        self.writer_mut()?.commit().map_err(to_py_err)
    }

    #[pyo3(signature = (via_temp=false))]
    fn compact(&mut self, via_temp: bool) -> PyResult<()> {
        self.writer_mut()?.compact_with(via_temp).map_err(to_py_err)
    }

    #[pyo3(signature = (compress=None, encrypt=false))]
    fn seal(&mut self, compress: Option<i32>, encrypt: bool) -> PyResult<()> {
        let w = self
            .inner
            .take()
            .ok_or_else(|| PyValueError::new_err("archive is closed"))?;
        w.seal(compress, encrypt).map_err(to_py_err)
    }

    fn close(&mut self) -> PyResult<()> {
        if let Some(w) = self.inner.take() {
            w.close().map_err(to_py_err)?;
        }
        Ok(())
    }

    fn __enter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    #[pyo3(signature = (_exc_type=None, _exc_value=None, _traceback=None))]
    fn __exit__(
        &mut self,
        _exc_type: Option<Bound<'_, PyAny>>,
        _exc_value: Option<Bound<'_, PyAny>>,
        _traceback: Option<Bound<'_, PyAny>>,
    ) -> PyResult<bool> {
        self.close()?;
        Ok(false)
    }
}
