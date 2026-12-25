use binforge::stream::{open_chunk, seal_stream};
use binforge::{BResult, EntryOptions, Writer};

fn main() -> BResult<()> {
    let key = [7u8; 32];
    let chunk_size = 1024;
    let total_chunks = 10;

    // Generate a 10 KiB payload
    let raw: Vec<u8> = (0..(chunk_size as usize * total_chunks))
        .map(|i| (i % 256) as u8)
        .collect();

    // --- 1. Low-level chunk sealing & random-access reading ---
    let (stored, extra, flags) = seal_stream(&raw, chunk_size, Some(3), Some(&key))?;
    println!(
        "Stream sealed: {} bytes -> {} bytes ({total_chunks} chunks)",
        raw.len(),
        stored.len()
    );

    let target = 4;
    let start = target * chunk_size as usize;
    let end = start + chunk_size as usize;

    let decoded = open_chunk(&stored, flags, &extra, target, Some(&key))?;
    assert_eq!(decoded, &raw[start..end]);
    println!(
        "Random-access chunk #{target}: {} bytes, head={:?}",
        decoded.len(),
        &decoded[..8]
    );

    // --- 2. Writing a real file as a stream via Writer::set_file ---
    let tmp = std::env::temp_dir();
    let src_file = tmp.join("binforge_stream_input.bin");
    let db_path = tmp.join("binforge_stream_demo.bfrg");
    std::fs::write(&src_file, &raw)?;

    {
        let mut w = Writer::create(&db_path, None, Some(key))?;
        w.set_file(
            "video/clip.bin",
            &src_file,
            EntryOptions::new().compress(3).encrypt(),
            Some(chunk_size),
        )?;
        w.close()?;
    }

    println!(
        "Saved streamed file to archive ({} bytes on disk)",
        std::fs::metadata(&db_path)?.len()
    );

    let _ = std::fs::remove_file(&src_file);
    let _ = std::fs::remove_file(&db_path);
    Ok(())
}
