use clap::{Args, Subcommand, ValueEnum};
use ket_crypto::{persistence::write_private, ActorKeyPair, CertScope, ShortLivedCert};
use ket_workspace::{workspace::ActorRole, write_atomic, KetWorkspaceServer, McpProfile};
use serde::{de::DeserializeOwned, Serialize};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Generate keys and manage trusted public identities
    Actor {
        #[arg(long, global = true)]
        store: Option<PathBuf>,
        #[command(subcommand)]
        action: Actor,
    },
    /// Issue, inspect or verify short-lived certificates
    Cert {
        #[arg(long, global = true)]
        store: Option<PathBuf>,
        #[command(subcommand)]
        action: Cert,
    },
    /// Manage per-actor capability gates
    Policy {
        #[arg(long, global = true)]
        store: Option<PathBuf>,
        #[command(subcommand)]
        action: Policy,
    },
}

#[derive(ValueEnum, Clone, Copy)]
pub(super) enum Role {
    Human,
    Agent,
    Ci,
}

#[derive(Subcommand)]
pub(super) enum Actor {
    /// Generate an independent key pair. Share only --public-out.
    Keygen {
        actor: String,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        public_out: PathBuf,
    },
    /// Enroll a public ML-DSA-87 key
    Add {
        actor: String,
        #[arg(long, value_enum)]
        role: Role,
        #[arg(long)]
        public_key: PathBuf,
    },
    List,
    /// Permanently disable an ID while retaining its audit key
    Revoke {
        actor: String,
        /// Preview actor revocation impact and emit a plan ID without mutating state
        #[arg(long)]
        dry_run: bool,
        /// Authorize revocation only if live workspace state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
    },
    /// Verify and reconnect a moved checkout to its enrolled local signing key
    ReconnectKey {
        #[arg(long)]
        key: Option<PathBuf>,
        #[command(flatten)]
        trust: crate::maintenance::TrustReanchorArgs,
    },
}

#[derive(Subcommand)]
pub(super) enum Cert {
    /// Issue or rotate a certificate. Subsequent requests must present it.
    Issue(Box<Issue>),
    /// Decode the public claims without checking trust
    Inspect { file: PathBuf },
    /// Verify the signature, issuer, validity window and current workspace trust
    Verify { file: PathBuf },
}

#[derive(Args)]
pub(super) struct Issue {
    #[arg(long, alias = "goal")]
    pinned_goal_id: Option<String>,
    actor: String,
    /// Required for a new actor
    #[arg(long)]
    public_key: Option<PathBuf>,
    #[arg(long)]
    out: PathBuf,
    /// Optional explicit issuer private key for delegated certificate issuance
    #[arg(long)]
    issuer_key: Option<PathBuf>,
    /// Optional issuer certificate when sub-delegating from a cert-authenticated principal
    #[arg(long)]
    issuer_cert: Option<PathBuf>,
    /// Lifetime in seconds, maximum one day
    #[arg(long, default_value_t = 3600)]
    ttl: u64,
    #[arg(long, value_delimiter = ',', default_value = "*")]
    allowed_nodes: Vec<String>,
    #[arg(long, value_delimiter = ',', default_value = "*")]
    allowed_modules: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    allowed_tracks: Option<Vec<String>>,
    #[arg(long)]
    allow_network_effects: bool,
    #[arg(long)]
    allow_db_effects: bool,
    #[arg(long, alias = "require-human-approval")]
    require_approval: bool,
    #[arg(long)]
    allow_protected_witness_edits: bool,
    #[arg(long)]
    can_approve_effects: bool,
    #[arg(long)]
    can_approve_protected_witnesses: bool,
    #[arg(long)]
    can_approve_proposals: bool,
    #[arg(long, value_delimiter = ',')]
    can_approve_tracks: Vec<String>,
    #[arg(long)]
    can_issue_certs: bool,
    #[arg(long)]
    can_land_lens: bool,
    #[arg(long)]
    can_sync_remote: bool,
    #[arg(long)]
    can_excise_actors: bool,
    #[arg(long, value_delimiter = ',')]
    allowed_read_modules: Option<Vec<String>>,
    #[arg(long, value_delimiter = ',')]
    allowed_secret_scopes: Vec<String>,
    #[arg(long)]
    can_manage_scopes: bool,
    #[arg(long)]
    can_rotate_deks: bool,
    #[arg(long, value_delimiter = ',')]
    allowed_repos: Vec<String>,
}

#[derive(Subcommand)]
pub(super) enum Policy {
    /// Show gates for one or all actors
    Show { actor: Option<String> },
    /// Change only the specified gates
    Set {
        actor: String,
        #[arg(long, value_delimiter = ',')]
        allowed_nodes: Option<Vec<String>>,
        #[arg(long, value_delimiter = ',')]
        allowed_read_modules: Option<Vec<String>>,
        #[arg(long, value_delimiter = ',')]
        allowed_secret_scopes: Option<Vec<String>>,
        #[arg(long, action = clap::ArgAction::Set)]
        allow_network_effects: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        allow_db_effects: Option<bool>,
        #[arg(long, alias = "require-human-approval", action = clap::ArgAction::Set)]
        require_approval: Option<bool>,
        #[arg(long, value_delimiter = ',')]
        protected_witnesses: Option<Vec<String>>,
        #[arg(long, action = clap::ArgAction::Set)]
        allow_protected_witness_edits: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_approve_effects: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_approve_protected_witnesses: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_approve_proposals: Option<bool>,
        #[arg(long, value_delimiter = ',')]
        can_approve_tracks: Option<Vec<String>>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_issue_certs: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_land_lens: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_sync_remote: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_excise_actors: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_manage_policy: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_manage_scopes: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_rotate_deks: Option<bool>,
        #[arg(long, action = clap::ArgAction::Set)]
        can_declassify: Option<bool>,
    },
}

fn read<T: DeserializeOwned>(path: &Path) -> Result<T, String> {
    let bytes = fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|e| format!("Invalid {}: {e}", path.display()))
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, String> {
    serde_json::to_vec_pretty(value).map_err(|e| e.to_string())
}

fn public_key(path: &Path, actor: &str) -> Result<ActorKeyPair, String> {
    let key: ActorKeyPair = read(path)?;
    if key.private_key_b64.is_some() || key.actor_id != actor {
        return Err("Expected a public-only key for the specified actor".into());
    }
    key.validate_public()?;
    Ok(key)
}

fn workspace(store: Option<PathBuf>) -> Result<KetWorkspaceServer, String> {
    let root = super::daily::work_dir(store)?;
    if !root.join(".ket/config.json").is_file() {
        return Err("Run ket init first".into());
    }
    crate::service::fail_closed_if_service_enabled("access", Some(&root), None)?;
    KetWorkspaceServer::new(root, None, McpProfile::Full)
}

fn issue(ws: &mut KetWorkspaceServer, args: Issue) -> Result<(), String> {
    let key = match args.public_key {
        Some(path) => public_key(&path, &args.actor)?,
        None => ws
            .keys
            .get(&args.actor)
            .ok_or("Supply --public-key for a new actor")?
            .public_only(),
    };
    let scope = CertScope {
        pinned_goal_id: args.pinned_goal_id,
        allowed_modules: args.allowed_modules,
        allowed_read_modules: args
            .allowed_read_modules
            .unwrap_or_else(|| vec!["*".to_string()]),
        allowed_secret_scopes: args.allowed_secret_scopes,
        allowed_tracks: args
            .allowed_tracks
            .unwrap_or_else(|| vec![ws.default_landing_track()]),
        allow_network_effects: args.allow_network_effects,
        allow_db_effects: args.allow_db_effects,
        require_approval: args.require_approval,
        allow_protected_witness_edits: args.allow_protected_witness_edits,
        can_approve_effects: args.can_approve_effects,
        can_approve_protected_witnesses: args.can_approve_protected_witnesses,
        can_approve_proposals: args.can_approve_proposals,
        can_approve_tracks: args.can_approve_tracks,
        can_issue_certs: args.can_issue_certs,
        can_land_lens: args.can_land_lens,
        can_sync_remote: args.can_sync_remote,
        can_excise_actors: args.can_excise_actors,
        can_manage_scopes: args.can_manage_scopes,
        can_rotate_deks: args.can_rotate_deks,
        allowed_repos: args.allowed_repos,
    };
    let cert = if let Some(issuer_key_path) = args.issuer_key {
        let issuer_key: ActorKeyPair = read(&issuer_key_path)?;
        let issuer_cert = match args.issuer_cert {
            Some(path) => Some(read::<ShortLivedCert>(&path)?),
            None => None,
        };
        ws.issue_cert_by(
            &issuer_key,
            issuer_cert.as_ref(),
            &key,
            args.ttl,
            args.allowed_nodes,
            scope,
        )?
    } else {
        ws.issue_agent_cert(&key, args.ttl, args.allowed_nodes, scope)?
    };
    write_atomic(&args.out, &encode(&cert)?)?;
    println!(
        "Issued {} for {} through {}",
        cert.cert_id, cert.actor_id, cert.not_after
    );
    Ok(())
}

fn policy(ws: &mut KetWorkspaceServer, action: Policy) -> Result<(), String> {
    let actor = match action {
        Policy::Show { actor } => actor,
        Policy::Set {
            actor,
            allowed_nodes,
            allowed_read_modules,
            allowed_secret_scopes,
            allow_network_effects,
            allow_db_effects,
            require_approval,
            protected_witnesses,
            allow_protected_witness_edits,
            can_approve_effects,
            can_approve_protected_witnesses,
            can_approve_proposals,
            can_approve_tracks,
            can_issue_certs,
            can_land_lens,
            can_sync_remote,
            can_excise_actors,
            can_manage_policy,
            can_manage_scopes,
            can_rotate_deks,
            can_declassify,
        } => {
            ws.update_policy(&actor, |policy, approval| {
                if let Some(nodes) = allowed_nodes {
                    policy.allowed_nodes = nodes;
                }
                if let Some(read_mods) = allowed_read_modules {
                    policy.allowed_read_modules = read_mods;
                }
                if let Some(secret_scopes) = allowed_secret_scopes {
                    policy.allowed_secret_scopes = secret_scopes;
                }
                if let Some(net) = allow_network_effects {
                    policy.allow_new_network_effect = net;
                }
                if let Some(db) = allow_db_effects {
                    policy.allow_new_db_effect = db;
                }
                if let Some(required) = require_approval {
                    *approval = required;
                }
                if let Some(protected) = protected_witnesses {
                    policy.protected_witnesses = protected;
                }
                if let Some(v) = allow_protected_witness_edits {
                    policy.allow_protected_witness_edits = v;
                }
                if let Some(v) = can_approve_effects {
                    policy.can_approve_effects = v;
                }
                if let Some(v) = can_approve_protected_witnesses {
                    policy.can_approve_protected_witnesses = v;
                }
                if let Some(v) = can_approve_proposals {
                    policy.can_approve_proposals = v;
                }
                if let Some(tracks) = can_approve_tracks {
                    policy.can_approve_tracks = tracks;
                }
                if let Some(v) = can_issue_certs {
                    policy.can_issue_certs = v;
                }
                if let Some(v) = can_land_lens {
                    policy.can_land_lens = v;
                }
                if let Some(v) = can_sync_remote {
                    policy.can_sync_remote = v;
                }
                if let Some(v) = can_excise_actors {
                    policy.can_excise_actors = v;
                }
                if let Some(v) = can_manage_policy {
                    policy.can_manage_policy = v;
                }
                if let Some(v) = can_manage_scopes {
                    policy.can_manage_scopes = v;
                }
                if let Some(v) = can_declassify {
                    policy.can_declassify = v;
                }
                if let Some(v) = can_rotate_deks {
                    policy.can_rotate_deks = v;
                }
            })?;
            Some(actor)
        }
    };
    let mut actor_ids: std::collections::BTreeSet<String> = ws.policies.keys().cloned().collect();
    actor_ids.extend(ws.access.active_certs.keys().cloned());
    if actor
        .as_ref()
        .is_some_and(|id| ws.effective_actor_policy(id).is_none())
    {
        return Err("No active policy for actor".into());
    }
    let mut result = serde_json::Map::new();
    for id in actor_ids {
        if actor.as_ref().is_none_or(|selected| selected == &id) {
            if let Some(p) = ws.effective_actor_policy(&id) {
                result.insert(
                    id.clone(),
                    json!({
                        "allowedNodes": p.allowed_nodes,
                        "allowedReadModules": p.allowed_read_modules,
                        "allowedSecretScopes": p.allowed_secret_scopes,
                        "allowNetworkEffects": p.allow_new_network_effect,
                        "allowDbEffects": p.allow_new_db_effect,
                        "requireApproval": ws.access.require_approval.contains(&id),
                        "protectedWitnesses": p.protected_witnesses,
                        "allowProtectedWitnessEdits": p.allow_protected_witness_edits,
                        "canApproveEffects": p.can_approve_effects,
                        "canApproveProtectedWitnesses": p.can_approve_protected_witnesses,
                        "canApproveProposals": p.can_approve_proposals,
                        "canApproveTracks": p.can_approve_tracks,
                        "canIssueCerts": p.can_issue_certs,
                        "canLandLens": p.can_land_lens,
                        "canSyncRemote": p.can_sync_remote,
                        "canExciseActors": p.can_excise_actors,
                        "canManagePolicy": p.can_manage_policy,
                        "canManageScopes": p.can_manage_scopes,
                        "canDeclassify": p.can_declassify,
                        "canRotateDeks": p.can_rotate_deks,
                    }),
                );
            }
        }
    }
    println!("{}", json!(result));
    Ok(())
}

pub(super) fn run(command: Commands) -> Result<(), String> {
    match command {
        Commands::Actor { store, action } => match action {
            Actor::Keygen {
                actor,
                key,
                public_out,
            } => {
                let pair = ActorKeyPair::generate(actor)?;
                pair.validate_public()?;
                write_private(&key, &encode(&pair)?, false)?;
                write_private(&public_out, &encode(&pair.public_only())?, false)?;
                println!(
                    "Generated {}. Share {}",
                    key.display(),
                    public_out.display()
                );
            }
            Actor::Add {
                actor,
                role,
                public_key: path,
            } => {
                let role = match role {
                    Role::Human => ActorRole::Human,
                    Role::Agent => ActorRole::Agent,
                    Role::Ci => ActorRole::Ci,
                };
                workspace(store)?.enroll_actor(&public_key(&path, &actor)?, role)?;
                println!("Enrolled {actor}");
            }
            Actor::List => {
                let ws = workspace(store)?;
                let actors: Vec<_> = ws
                    .keys
                    .keys
                    .iter()
                    .map(|(id, key)| {
                        json!({
                            "actorId": id,
                            "role": ws.actor_role(id),
                            "publicKeyB64": key.public_key_b64,
                            "revoked": ws.access.revoked_actors.contains_key(id),
                            "certificateId": ws.access.active_certs.get(id),
                            "issuer": ws.trusted_cas.contains_key(id),
                            "enrolled": ws.policies.contains_key(id),
                        })
                    })
                    .collect();
                println!("{}", json!(actors));
            }
            Actor::Revoke {
                actor,
                dry_run,
                plan,
            } => {
                let mut ws = workspace(store)?;
                let already_revoked = ws.access.revoked_actors.contains_key(&actor);
                let active_cert = ws.access.active_certs.get(&actor).cloned();
                let preview_state = json!({
                    "logTip": ws.log.tip_hash(),
                    "frontier": ws.repo.frontier_id(),
                    "actorId": actor,
                    "enrolled": ws.keys.keys.contains_key(&actor),
                    "alreadyRevoked": already_revoked,
                    "activeCertId": active_cert,
                });
                let plan_id =
                    crate::cli_contract::compute_plan_digest("actor-revoke", &preview_state);
                let refresh_cmd = format!("ket actor revoke {actor} --dry-run");
                let apply_cmd = format!("ket actor revoke {actor} --plan {plan_id}");
                if dry_run {
                    if crate::cli_contract::is_json() {
                        let mut payload = preview_state;
                        payload["ok"] = json!(true);
                        payload["dryRun"] = json!(true);
                        payload["planId"] = json!(plan_id);
                        payload["nextSteps"] = json!([apply_cmd]);
                        crate::cli_contract::emit_json_value(&payload)?;
                    } else if !crate::cli_contract::is_quiet() {
                        println!(
                            "Actor revoke preview (dry-run): {actor} (alreadyRevoked={already_revoked}, activeCert={})",
                            active_cert.as_deref().unwrap_or("none")
                        );
                        println!("  planId: {plan_id}");
                        println!("Next: run `{apply_cmd}` to revoke {actor}.");
                    }
                    return Ok(());
                }
                if let Some(ref supplied) = plan {
                    crate::cli_contract::verify_plan_digest(
                        "actor revoke",
                        supplied,
                        &plan_id,
                        &refresh_cmd,
                    )?;
                }
                ws.revoke_actor(&actor)?;
                if crate::cli_contract::is_json() {
                    crate::cli_contract::emit_json_value(&json!({
                        "ok": true,
                        "revokedActor": actor,
                        "planId": plan_id,
                    }))?;
                } else if !crate::cli_contract::is_quiet() {
                    println!("Revoked {actor}");
                }
            }
            Actor::ReconnectKey { key, trust } => {
                let root = super::daily::work_dir(store.clone())?;
                if !root.join(".ket/config.json").is_file() {
                    return Err("Run ket init first".into());
                }
                let inspection =
                    ket_workspace::workspace::maintenance::inspect_workspace_trust(&root, None)?;
                if inspection.requires_reapproval || trust.has_any_trust_flag() {
                    crate::maintenance::run_trust_reanchor_flow(
                        &root,
                        key.as_deref(),
                        key.is_none(),
                        &trust,
                        "actor reconnect-key",
                    )?;
                } else {
                    let (actor, path) = workspace(store)?.reconnect_local_key(key.as_deref())?;
                    println!("Reconnected local signing key for {actor} at {}", path.display());
                }
            }
        },
        Commands::Cert { store, action } => match action {
            Cert::Issue(args) => issue(&mut workspace(store)?, *args)?,
            Cert::Inspect { file } => println!("{}", json!(read::<ShortLivedCert>(&file)?)),
            Cert::Verify { file } => {
                let cert: ShortLivedCert = read(&file)?;
                workspace(store)?
                    .verify_agent_cert(&cert)
                    .map_err(|e| e.as_oracle_str())?;
                println!("VERIFIED {} for {}", cert.cert_id, cert.actor_id);
            }
        },
        Commands::Policy { store, action } => policy(&mut workspace(store)?, action)?,
    }
    Ok(())
}
