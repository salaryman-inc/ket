use super::{
    allow_insecure_http_from_env, encode, resolve_auth_with_workspace, HttpStore,
    KetWorkspaceServer, RemoteAuth, Result, DEFAULT_REMOTE_CONNECT_TIMEOUT,
    DEFAULT_REMOTE_REQUEST_TIMEOUT,
};
use crate::advisory::{Lease, Request};
pub fn refresh_leases(
    ws: &KetWorkspaceServer,
    remote: &str,
    auth: Option<&RemoteAuth>,
    request: &Request,
) -> Result<Vec<Lease>> {
    let store = HttpStore::new_with_timeouts(
        remote,
        resolve_auth_with_workspace(ws, auth).as_ref(),
        allow_insecure_http_from_env(),
        DEFAULT_REMOTE_CONNECT_TIMEOUT,
        DEFAULT_REMOTE_REQUEST_TIMEOUT,
    )?;
    let url = format!("{}/advisory-leases", store.base_url);
    let payload = encode(request)?;
    let mut response = store
        .auth
        .apply_headers("POST", &url, &payload, store.agent.post(&url))?
        .send(&payload[..])
        .map_err(|e| e.to_string())?;
    HttpStore::check_status(&mut response, "advisory lease")?;
    let leases: Vec<Lease> = response.body_mut().read_json().map_err(|e| e.to_string())?;
    let dir = ws.store_root.join(".ket");
    let tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|e| e.to_string())?;
    serde_json::to_writer(tmp.as_file(), &leases).map_err(|e| e.to_string())?;
    tmp.persist(dir.join("advisory.json"))
        .map_err(|e| e.to_string())?;
    Ok(leases)
}
