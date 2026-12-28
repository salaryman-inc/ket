//! Language Server Protocol (`ket-lsp`) server connecting to the local `ket daemon`
//! over live SSE for zero-polling inline diagnostics, hover provenance, `CodeLens`, and status updates.

mod backend;
mod model;
mod server;
mod transport;
pub mod uri;

pub use server::{run_stdio, run_stdio_with_workspace};
