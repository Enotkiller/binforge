use pyo3::PyErr;
use pyo3::exceptions::{PyIOError, PyValueError};

pub fn to_py_err<E: std::fmt::Display>(e: E) -> PyErr {
    PyIOError::new_err(e.to_string())
}

pub fn parse_key(key: Option<Vec<u8>>) -> Result<Option<[u8; 32]>, PyErr> {
    match key {
        None => Ok(None),
        Some(v) => v
            .try_into()
            .map(Some)
            .map_err(|_| PyValueError::new_err("key must be exactly 32 bytes")),
    }
}

pub fn parse_tag(tag: Option<Vec<u8>>) -> Result<Option<[u8; 4]>, PyErr> {
    match tag {
        None => Ok(None),
        Some(v) => v
            .try_into()
            .map(Some)
            .map_err(|_| PyValueError::new_err("tag must be exactly 4 bytes")),
    }
}
