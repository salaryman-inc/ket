use super::{credentials, Credentials};
use crate::{
    bridge, init_ket_workspace_with_options, open_human_lens, InitKeyMode, KetWorkspaceServer,
    McpProfile,
};
use ket_daemon::remote;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(clap::Args)]
pub(crate) struct CloneArgs {
    remote: String,
    #[arg(long)]
    auto_install_plugins: bool,
    dir: Option<PathBuf>,
    /// Independent local signing actor (hosted clones require `KET_REMOTE_TOKEN` and trust pins)
    #[arg(long)]
    actor: Option<String>,
    /// Out-of-band trusted public actor key (repeatable)
    #[arg(long = "trusted-key")]
    trusted_keys: Vec<PathBuf>,
    /// Out-of-band release public key JSON (repeatable)
    #[arg(long = "release-root")]
    release_roots: Vec<PathBuf>,
    #[arg(long = "trusted-ca")]
    trusted_cas: Vec<PathBuf>,
    /// Locally approved external language plugin pin JSON
    #[arg(long = "plugin-pin")]
    plugins: Vec<PathBuf>,
}

impl CloneArgs {
    pub(crate) fn run(self) -> Result<(), String> {
        let origin = remote::remote_config(self.remote.clone())?;
        let name = Path::new(&origin.url)
            .file_name()
            .ok_or("Missing repository name")?;
        let dest = std::path::absolute(self.dir.as_deref().unwrap_or_else(|| Path::new(name)))
            .map_err(|e| e.to_string())?;
        if dest.is_symlink()
            || (dest.exists()
                && (!dest.is_dir()
                    || fs::read_dir(&dest)
                        .map_err(|e| e.to_string())?
                        .next()
                        .is_some()))
        {
            return Err("Clone destination must be absent or an empty directory".into());
        }
        let independent = remote::is_http_remote(&origin.url) && self.actor.is_some();
        let read_auth = if independent {
            if self.trusted_keys.is_empty() && self.trusted_cas.is_empty() {
                return Err("Pin a trusted public key or CA for independent clones".into());
            }
            let token = std::env::var("KET_REMOTE_TOKEN")
                .ok()
                .filter(|t| !t.is_empty())
                .ok_or("Independent hosted clones require KET_REMOTE_TOKEN")?;
            Some(remote::RemoteAuth::bearer(token))
        } else {
            None
        };
        let login = if remote::is_http_remote(&origin.url) && !independent {
            Some(credentials(&origin.url, None)?.ok_or("Run ket login for this repository first")?)
        } else {
            None
        };
        let parent = dest.parent().ok_or("Invalid destination")?;
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        let staging = tempfile::Builder::new()
            .prefix(".ket-clone-")
            .tempdir_in(parent)
            .map_err(|e| e.to_string())?;
        let root = staging.path();
        let mode = login.as_ref().map_or(InitKeyMode::NewIdentity, |c| {
            InitKeyMode::Login(Box::new(c.identity.key.clone()))
        });
        let actor = self.actor.unwrap_or_else(|| {
            format!(
                "local-{}",
                root.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .trim_start_matches(".ket-clone-")
            )
        });
        init_ket_workspace_with_options(root, Some(&actor), None, &mode, None)?;
        let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
        if login.is_none() && self.trusted_keys.is_empty() && self.trusted_cas.is_empty() {
            trust_local_signers(&mut ws, Path::new(&origin.url))?;
        }
        bridge::load_trusted_keys_and_cas(&mut ws, &self.trusted_keys, &self.trusted_cas)?;
        for path in self.release_roots {
            let key = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            ws.pin_release_trust_root(&key, 0)?;
        }
        for file in self.plugins {
            let mut pin: ket_lang::ExternalLanguagePluginPin =
                serde_json::from_slice(&fs::read(file).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            fs::canonicalize(&pin.entry_path)
                .map_err(|e| e.to_string())?
                .to_str()
                .ok_or("Invalid plugin path")?
                .clone_into(&mut pin.entry_path);
            ket_lang::verify_external_plugin_digest(&pin)?;
            ws.external_plugins.push(pin);
        }
        if !ws.external_plugins.is_empty() {
            ws.persist_all()?;
            ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
        }
        if let Some(c) = &login {
            ws.add_trusted_ca(&c.identity.ca);
            ws.import_signed_crl(&c.session.crl)?;
            ws.sync_crl_from_url(&format!("{}/v1/ca/crl", c.session.server))?;
            if ws.revoked_cert_ids.contains(&c.session.cert.cert_id) {
                return Err("Login certificate revoked".into());
            }
        }
        let auth = login.map(Credentials::auth).or(read_auth);
        let url = origin.url.clone();
        ws.remotes.insert("origin".into(), origin);
        ws.auto_install_plugins = self.auto_install_plugins;
        remote::pull_target(&mut ws, &url, auth.as_ref())?;
        let track = ws.default_landing_track();
        let ids = &ws
            .tracks
            .tracks
            .get(&track)
            .ok_or("Missing default landing track")?
            .patch_ids;
        let graph = ws.tracks.materialize_graph_with(ids, |graph, patch| {
            let touched = ket_lang::collect_touched_node_ids(std::slice::from_ref(patch));
            ws.registry.relink_incremental(graph, &touched).map(|_| ())
        })?;
        let graph = graph.with_store_root(root).with_project_root(root);
        let mut manifest = open_human_lens(&ws.registry, &graph, root, &ws.repo.frontier_id())?;
        let canonical = parent
            .canonicalize()
            .map_err(|e| e.to_string())?
            .join(dest.file_name().ok_or("Invalid destination")?);
        manifest.store_root = Some(canonical.clone());
        manifest.source_dir = Some(canonical);
        manifest.save(root)?;
        drop(ws);
        #[cfg(windows)]
        let replace_empty = dest.is_dir();
        #[cfg(windows)]
        if replace_empty {
            fs::remove_dir(&dest).map_err(|e| e.to_string())?;
        }
        if let Err(error) = fs::rename(root, &dest) {
            #[cfg(windows)]
            if replace_empty {
                let _ = fs::create_dir(&dest);
            }
            return Err(error.to_string());
        }
        println!("Cloned {url} into {} ({track})", dest.display());
        Ok(())
    }
}

/// Only import a local public key if the remote already publishes that exact identity.
fn trust_local_signers(ws: &mut KetWorkspaceServer, remote: &Path) -> Result<(), String> {
    let published = remote::filesystem_public_keys(remote)?;
    let keys = super::home()?.join("keys");
    for entry in fs::read_dir(keys).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        if !entry.file_type().map_err(|e| e.to_string())?.is_dir() {
            continue;
        }
        let path = entry.path().join("signer-key.json");
        if let Ok(key) = super::load::<ket_crypto::ActorKeyPair>(&path) {
            if published.get(&key.actor_id) == Some(&key.public_key_b64)
                && ws.keys.get(&key.actor_id).is_none()
            {
                ws.keys
                    .register_public_key(&key.actor_id, &key.public_key_b64);
            }
        }
    }
    Ok(())
}
