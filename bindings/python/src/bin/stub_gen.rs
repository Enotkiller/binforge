use pyo3_stub_gen::Result;

fn main() -> Result<()> {
    let stub = _binforge::stub_info()?;
    stub.generate()?;
    Ok(())
}
