mod archive;
mod error;
mod reader;

use pyo3::prelude::*;
use pyo3_stub_gen::define_stub_info_gatherer;

pub use archive::{Archive, PyEntryOptions};
pub use reader::{ChunkIter, Reader};

#[pymodule]
fn _binforge(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Archive>()?;
    m.add_class::<PyEntryOptions>()?;
    m.add_class::<Reader>()?;
    m.add_class::<ChunkIter>()?;
    Ok(())
}

define_stub_info_gatherer!(stub_info);
