use super::{
    map_storage_error, policy_is_unrestricted_for_reads, unix_now, TenantCaller, TenantError,
    TenantManager,
};
use ket_workspace::advisory::{Lease, Request};
use std::collections::BTreeMap;
fn update(
    items: &mut BTreeMap<String, Lease>,
    patterns: &[String],
    holder: &str,
    request: Request,
    now: u64,
) -> Result<(), TenantError> {
    let mut globs = globset::GlobSetBuilder::new();
    for p in patterns {
        globs.add(globset::Glob::new(p).map_err(|e| TenantError::BadRequest(e.to_string()))?);
    }
    let allowed = globs
        .build()
        .map_err(|e| TenantError::BadRequest(e.to_string()))?;
    items.retain(|path, l| l.expires_at > now && allowed.is_match(path));
    if let Some(path) = request.path {
        ket_core::validate_relative_path(&path).map_err(TenantError::BadRequest)?;
        if !allowed.is_match(&path) || request.seconds > 86400 || path.len() > 1024 {
            return Err(TenantError::BadRequest(
                "Path or duration outside lease policy".into(),
            ));
        }
        if let Some(lease) = items.get(&path).filter(|l| l.holder != holder) {
            return Err(TenantError::Conflict(format!(
                "Held by {} until {}",
                lease.holder, lease.expires_at
            )));
        }
        if request.seconds == 0 {
            items.remove(&path);
        } else {
            if items.len() >= 4096 && !items.contains_key(&path) {
                return Err(TenantError::QuotaExceeded("Lease limit".into()));
            }
            items.insert(
                path.clone(),
                Lease {
                    path,
                    holder: holder.into(),
                    expires_at: now + request.seconds,
                },
            );
        }
    }
    Ok(())
}
impl TenantManager {
    pub(crate) fn advisory_leases(
        &self,
        caller: &TenantCaller,
        request: Request,
    ) -> Result<Vec<Lease>, TenantError> {
        let write = request.path.is_some();
        if (write && !caller.can_write)
            || !policy_is_unrestricted_for_reads(&self.effective_read_policy(caller)?)
        {
            return Err(TenantError::Forbidden("Insufficient lease access".into()));
        }
        let lock = self.write_lock(&format!("{}/{}", caller.org, caller.repo))?;
        let _guard = lock.enter();
        let mut repo = self
            .metadata
            .get_repo(&caller.org, &caller.repo)?
            .ok_or_else(|| TenantError::NotFound("Repository".into()))?;
        update(
            &mut repo.advisory_leases,
            &repo.repo_override.advisory_lease_globs,
            &caller.actor_id,
            request,
            unix_now(),
        )?;
        let leases = repo.advisory_leases.values().cloned().collect();
        if write {
            self.metadata
                .compare_and_swap_repo(repo.version, repo)
                .map_err(map_storage_error)?;
        }
        Ok(leases)
    }
}
#[test]
fn lease_expiry_and_ownership() {
    let mut items = BTreeMap::new();
    let patterns = ["**/*.blend".to_owned()];
    let req = |path: &str, seconds| Request {
        path: Some(path.into()),
        seconds,
    };
    assert!(update(&mut items, &patterns, "a", req("lib.rs", 10), 1).is_err());
    update(&mut items, &patterns, "a", req("a.blend", 10), 1).unwrap();
    assert!(update(&mut items, &patterns, "b", req("a.blend", 0), 2).is_err());
    update(&mut items, &patterns, "b", req("b.blend", 20), 2).unwrap();
    update(&mut items, &patterns, "b", req("a.blend", 5), 11).unwrap();
    update(&mut items, &patterns, "b", req("a.blend", 0), 12).unwrap();
    assert_eq!(items.len(), 1);
}
