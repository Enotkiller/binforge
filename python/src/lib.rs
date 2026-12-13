mod codec;
mod error;
mod forge;
mod record;

use pyo3::prelude::*;

use crate::forge::PyBinForge;
use crate::record::PyRecord;

#[pymodule]
fn _binforge(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyBinForge>()?;
    m.add_class::<PyRecord>()?;
    Ok(())
}
