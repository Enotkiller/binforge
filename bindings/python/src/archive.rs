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

/// Per-entry storage options for compression, encryption, hashing, and capacity.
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
    /// Create a new ``EntryOptions`` instance.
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

/// Writer and mutator for `.bfrg` archives.
///
/// Supports context-manager usage (`with Archive(...) as a:`), in-place
/// updates via `capacity`, directory packing, streaming, and global sealing.
///
/// # Example
/// ```python
/// with Archive("demo.bfrg", tag=b"DEMO") as a:
///     a.set_bytes("greeting", b"hello!", compress=3, hash=True)
/// ```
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
    /// Create a new `.bfrg` archive file (truncates if it already exists).
    #[new]
    #[pyo3(signature = (path, tag=None, key=None))]
    fn new(path: String, tag: Option<Vec<u8>>, key: Option<Vec<u8>>) -> PyResult<Self> {
        let w = CoreWriter::create(path, parse_tag(tag)?, parse_key(key)?).map_err(to_py_err)?;
        Ok(Self { inner: Some(w) })
    }

    /// Store raw bytes under ``key``.
    ///
    /// Args:
    ///     key: Entry key name.
    ///     data: Raw payload bytes.
    ///     compress: Optional Zstd compression level (1-22).
    ///     encrypt: Encrypt entry with archive's ``key``.
    ///     hash: Store SHA-256 hash of the original payload.
    ///     capacity: Pre-allocated slot size in bytes for in-place updates.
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

    /// Write multiple key-value pairs in one call with optional per-key options.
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

    /// Split raw bytes into fixed-size chunks and store as a streamable entry.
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

    /// Read a file from disk and store it under ``key``.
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

    /// Recursively pack all files from ``dir_path`` under ``prefix/``.
    ///
    /// Returns the number of files written.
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

    /// Recursively pack a directory with optional per-file ``EntryOptions``.
    ///
    /// Returns the number of files written.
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

    /// Mark an entry for removal. Call ``compact()`` to reclaim disk space.
    fn remove(&mut self, key: String) -> PyResult<bool> {
        Ok(self.writer_mut()?.remove(&key))
    }

    /// Flush all pending writes and update the archive header and table.
    fn commit(&mut self) -> PyResult<()> {
        self.writer_mut()?.commit().map_err(to_py_err)
    }

    /// Reclaim unused space after removing or shrinking entries.
    #[pyo3(signature = (via_temp=false))]
    fn compact(&mut self, via_temp: bool) -> PyResult<()> {
        self.writer_mut()?.compact_with(via_temp).map_err(to_py_err)
    }

    /// Compress and/or encrypt the entire archive body and close it.
    #[pyo3(signature = (compress=None, encrypt=false))]
    fn seal(&mut self, compress: Option<i32>, encrypt: bool) -> PyResult<()> {
        let w = self
            .inner
            .take()
            .ok_or_else(|| PyValueError::new_err("archive is closed"))?;
        w.seal(compress, encrypt).map_err(to_py_err)
    }

    /// Commit pending changes and close the archive.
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
