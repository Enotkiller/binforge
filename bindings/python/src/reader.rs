use std::path::PathBuf;
use std::sync::Arc;

use binforge::Reader as CoreReader;
use binforge_format::{Bytes, rec_flags};
use pyo3::exceptions::{PyStopIteration, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyBytes;
use pyo3_stub_gen::derive::{gen_stub_pyclass, gen_stub_pymethods};

use crate::error::{parse_key, parse_tag, to_py_err};

/// Iterator over decoded chunks of a streamed archive entry.
#[gen_stub_pyclass]
#[pyclass]
pub struct ChunkIter {
    reader: Arc<CoreReader>,
    key: String,
    custom_key: Option<[u8; 32]>,
    index: usize,
    total_chunks: usize,
}

#[gen_stub_pymethods]
#[pymethods]
impl ChunkIter {
    fn __iter__(slf: PyRef<'_, Self>) -> PyRef<'_, Self> {
        slf
    }

    fn __next__<'py>(&mut self, py: Python<'py>) -> PyResult<Bound<'py, PyBytes>> {
        if self.index >= self.total_chunks {
            return Err(PyStopIteration::new_err(()));
        }
        let mut iter = self
            .reader
            .stream_chunks(&self.key, self.custom_key.as_ref())
            .map_err(to_py_err)?;
        let chunk = iter
            .nth(self.index)
            .transpose()
            .map_err(to_py_err)?
            .ok_or_else(|| PyStopIteration::new_err(()))?;
        self.index += 1;
        Ok(PyBytes::new(py, &chunk))
    }
}

/// Memory-mapped reader for `.bfrg` archives.
///
/// # Example
/// ```python
/// r = Reader("demo.bfrg", tag=b"DEMO")
/// print(r.keys())
/// data = r.get_bytes("greeting")
/// ```
#[gen_stub_pyclass]
#[pyclass]
pub struct Reader {
    inner: Arc<CoreReader>,
}

#[gen_stub_pymethods]
#[pymethods]
impl Reader {
    /// Open a `.bfrg` archive for reading.
    #[new]
    #[pyo3(signature = (path, key=None, tag=None))]
    fn new(path: String, key: Option<Vec<u8>>, tag: Option<Vec<u8>>) -> PyResult<Self> {
        let r = CoreReader::open(path, parse_key(key)?, parse_tag(tag)?).map_err(to_py_err)?;
        Ok(Self { inner: Arc::new(r) })
    }

    /// Return a list of all entry keys in the archive.
    fn keys(&self) -> PyResult<Vec<String>> {
        let table = self.inner.table().map_err(to_py_err)?;
        let mut out = Vec::with_capacity(table.count);
        for i in 0..table.count {
            let e = table.entry(i).map_err(to_py_err)?;
            let k = std::str::from_utf8(table.key_of(&e).map_err(to_py_err)?)
                .map_err(|e| PyValueError::new_err(e.to_string()))?;
            out.push(k.to_string());
        }
        Ok(out)
    }

    /// Return ``True`` if ``key`` exists in the archive.
    fn contains(&self, key: String) -> PyResult<bool> {
        let table = self.inner.table().map_err(to_py_err)?;
        Ok(table.find(key.as_bytes()).map_err(to_py_err)?.is_some())
    }

    fn __len__(&self) -> PyResult<usize> {
        Ok(self.inner.table().map_err(to_py_err)?.count)
    }

    /// Read and decode an entry as raw ``bytes``, or ``None`` if not found.
    #[pyo3(signature = (key, custom_key=None))]
    fn get_bytes<'py>(
        &self,
        py: Python<'py>,
        key: String,
        custom_key: Option<Vec<u8>>,
    ) -> PyResult<Option<Bound<'py, PyBytes>>> {
        let parsed_key = parse_key(custom_key)?;
        let table = self.inner.table().map_err(to_py_err)?;
        let Some(rec) = table.find(key.as_bytes()).map_err(to_py_err)? else {
            return Ok(None);
        };

        if rec.flags & rec_flags::STREAM != 0 {
            let mut out = Vec::new();
            for chunk in self
                .inner
                .stream_chunks(&key, parsed_key.as_ref())
                .map_err(to_py_err)?
            {
                out.extend_from_slice(&chunk.map_err(to_py_err)?);
            }
            return Ok(Some(PyBytes::new(py, &out)));
        }

        let res = match parsed_key {
            Some(ref k) => self.inner.get_with_key::<Bytes>(&key, k),
            None => self.inner.get::<Bytes>(&key),
        }
        .map_err(to_py_err)?;

        Ok(res.map(|b| PyBytes::new(py, &b.0)))
    }

    /// Return an iterator over the decoded chunks of a streamed entry.
    #[pyo3(signature = (key, custom_key=None))]
    fn stream_chunks(&self, key: String, custom_key: Option<Vec<u8>>) -> PyResult<ChunkIter> {
        let parsed_key = parse_key(custom_key)?;
        let table = self.inner.table().map_err(to_py_err)?;
        let rec = table
            .find(key.as_bytes())
            .map_err(to_py_err)?
            .ok_or_else(|| PyValueError::new_err(format!("record not found: '{key}'")))?;
        let extra = &table.extras[rec.extra_off as usize..];
        let total_chunks = if extra.len() >= 8 {
            u32::from_le_bytes(extra[4..8].try_into().unwrap()) as usize
        } else {
            0
        };

        Ok(ChunkIter {
            reader: Arc::clone(&self.inner),
            key,
            custom_key: parsed_key,
            index: 0,
            total_chunks,
        })
    }

    /// Extract an entry directly to ``output_path``. Returns ``False`` if missing.
    #[pyo3(signature = (key, output_path, custom_key=None))]
    fn get_file(
        &self,
        key: String,
        output_path: String,
        custom_key: Option<Vec<u8>>,
    ) -> PyResult<bool> {
        let parsed_key = parse_key(custom_key)?;
        self.inner
            .get_file(&key, PathBuf::from(output_path), parsed_key.as_ref())
            .map_err(to_py_err)
    }

    /// Extract all entries under ``prefix/`` into ``output_dir``.
    #[pyo3(signature = (prefix, output_dir, custom_key=None))]
    fn extract_dir(
        &self,
        prefix: String,
        output_dir: String,
        custom_key: Option<Vec<u8>>,
    ) -> PyResult<usize> {
        let parsed_key = parse_key(custom_key)?;
        self.inner
            .extract_dir(&prefix, PathBuf::from(output_dir), parsed_key.as_ref())
            .map_err(to_py_err)
    }

    /// Verify the stored SHA-256 hash of ``key``.
    #[pyo3(signature = (key, custom_key=None))]
    fn verify(&self, key: String, custom_key: Option<Vec<u8>>) -> PyResult<bool> {
        let parsed_key = parse_key(custom_key)?;
        self.inner
            .verify(&key, parsed_key.as_ref())
            .map_err(to_py_err)
    }
}
