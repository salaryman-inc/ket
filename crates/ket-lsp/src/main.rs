//! Standalone `ket-lsp` stdio Language Server binary.

use std::path::PathBuf;

fn main() {
    let mut args = std::env::args().skip(1);
    let mut workspace: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "--workspace" {
            if let Some(dir) = args.next() {
                workspace = Some(PathBuf::from(dir));
            }
        } else if !arg.starts_with('-') && workspace.is_none() {
            workspace = Some(PathBuf::from(arg));
        }
    }
    if let Err(err) = ket_lsp::run_stdio(workspace) {
        eprintln!("ket-lsp error: {err}");
        std::process::exit(1);
    }
}
