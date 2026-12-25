use std::fs;
use std::path::Path;

fn main() -> std::io::Result<()> {
    let root = Path::new("cli/test_data");
    let nested = root.join("nested");
    let logs = root.join("logs");

    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(&nested)?;
    fs::create_dir_all(&logs)?;

    fs::write(
        root.join("readme.txt"),
        "BinForge v2 CLI test archive\nLine 2: hello world\n",
    )?;
    fs::write(
        root.join("config.toml"),
        "name = \"demo\"\nmax_players = 64\ncompression = 3\n",
    )?;
    fs::write(
        nested.join("data.bin"),
        (0..4096).map(|i| (i % 256) as u8).collect::<Vec<u8>>(),
    )?;
    fs::write(
        logs.join("server.log"),
        "[INFO] server started; [INFO] tick ok;\n".repeat(100),
    )?;

    println!("Created test files in {}", root.display());
    Ok(())
}
