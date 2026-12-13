use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;

use binforge::BinForgeError;

pub fn to_py_err(err: BinForgeError) -> PyErr {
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

pub fn parse_cipher_key(key: Option<&[u8]>) -> PyResult<Option<[u8; 32]>> {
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

pub fn parse_custom_magic(magic: Option<&[u8]>) -> PyResult<Option<[u8; 4]>> {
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
