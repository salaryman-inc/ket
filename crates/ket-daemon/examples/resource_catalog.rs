//! Prepare detached signing inputs or an ephemeral test catalog from native release builds.
use ket_crypto::ActorKeyPair;
use ket_daemon::plugins::{Artifact, Package, Release};
use std::{env, fs, io, path::PathBuf};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let mode = args.next().ok_or("Expected prepare or test")?;
    let key = match mode.as_str() {
        "prepare" => None,
        "test" => Some(ActorKeyPair::generate("test-resources")?),
        _ => return Err("Expected prepare or test".into()),
    };
    let out = PathBuf::from(args.next().ok_or("Expected a new output directory")?);
    let inputs: Vec<_> = args.collect();
    let metadata: serde_json::Value = serde_json::from_reader(io::stdin())?;
    fs::create_dir(&out)?;
    let mut index = vec![];
    for id in [
        "markdown",
        "structured",
        "database",
        "dataset",
        "model",
        "archive",
        "pdf",
    ] {
        let name = format!("ket-resource-{id}");
        let version = metadata["packages"]
            .as_array()
            .ok_or("Missing Cargo packages")?
            .iter()
            .find(|p| p["name"] == name)
            .and_then(|p| p["version"].as_str())
            .ok_or("Missing worker version")?;
        let registry = ket_lang::create_default_resource_registry();
        let adapter;
        let (extensions, capability) = match id {
            "database" => (vec![".db", ".sqlite", ".sqlite3"], "codec"),
            "dataset" => (vec![".parquet"], "codec"),
            "model" => (vec![".onnx", ".safetensors", ".npy", ".gguf"], "codec"),
            "archive" => (
                vec![
                    ".zip", ".docx", ".xlsx", ".pptx", ".epub", ".jar", ".apk", ".odt", ".sketch",
                    ".usdz", ".kmz",
                ],
                "codec",
            ),
            "pdf" => (vec![".pdf"], "codec"),
            _ => {
                adapter = registry.get_adapter(id)?;
                (adapter.extensions(), ket_lang::plugin::resource::LAYOUT)
            }
        };
        let mut package = Package {
            id: id.into(),
            version: version.parse()?,
            protocol: ket_lang::plugin::V2.into(),
            semantic_schema: 1,
            storage_version: 1,
            extensions: extensions.into_iter().map(str::to_string).collect(),
            media_types: vec![],
            signatures: vec![],
            capabilities: if matches!(id, "archive" | "pdf") {
                [
                    "codec".into(),
                    "resource.inspect".into(),
                    "resource.diff".into(),
                ]
                .into()
            } else {
                ["resource".into(), capability.into()].into()
            },
            platforms: std::collections::BTreeMap::new(),
        };
        for input in &inputs {
            let (platform, path) = input.split_once('=').ok_or("Expected OS-ARCH=directory")?;
            let suffix = match platform {
                "windows-x86_64" => ".exe",
                "linux-x86_64" | "linux-aarch64" | "macos-x86_64" | "macos-aarch64" => "",
                _ => return Err("Unknown release platform".into()),
            };
            let bytes = fs::read(PathBuf::from(path).join(format!("{id}{suffix}")))?;
            let file = format!("{id}-{version}-{platform}{suffix}");
            if bytes.is_empty()
                || package
                    .platforms
                    .insert(
                        platform.into(),
                        Artifact {
                            file: file.clone(),
                            sha512: ket_lang::sha512_hex(&bytes),
                        },
                    )
                    .is_some()
            {
                return Err("Empty or duplicate artifact".into());
            }
            fs::write(out.join(file), bytes)?;
        }
        if package.platforms.is_empty() {
            return Err("Missing platforms".into());
        }
        let payload = package.payload()?;
        if let Some(signer) = &key {
            index.push(Release {
                signature: signer.sign_bytes(&payload)?,
                package,
            });
        } else {
            fs::write(out.join(format!("{id}.payload")), payload)?;
            fs::write(
                out.join(format!("{id}.json")),
                serde_json::to_vec_pretty(&package)?,
            )?;
        }
    }
    if let Some(signer) = key {
        fs::write(out.join("index.json"), serde_json::to_vec_pretty(&index)?)?;
        println!("{}", signer.public_key_b64);
    }
    Ok(())
}
