use ket_lang::{ChunkPackIndex, ChunkStore};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let store = ChunkStore::open_readonly(".");
    let mut hashes = Vec::new();
    for path in std::env::args_os().skip(1).map(std::path::PathBuf::from) {
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or("invalid manifest or pack name")?;
        if path.extension().is_some_and(|ext| ext == "kcpack") {
            hashes.extend(ChunkPackIndex::open(&path, id)?.manifest_hashes_hex());
        } else {
            hashes.push(id.to_owned());
        }
    }
    for hash in hashes {
        println!(
            "{}",
            serde_json::to_string(&store.get_manifest_verified(&hash)?)?
        );
    }
    Ok(())
}
