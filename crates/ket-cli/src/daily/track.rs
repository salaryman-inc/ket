use super::{call_signed_tool, signer};
use crate::cli_contract::{self, CliError};
use clap::{Args, Subcommand};
use ket_core::{SecretScopeConfig, VerificationTier};
use ket_workspace::KetWorkspaceServer;
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Args)]
pub(crate) struct CreateArgs {
    pub(super) name: String,
    /// Seed initial patches from an existing track instead of genesis
    #[arg(long = "from")]
    pub(super) from_track: Option<String>,
    /// Allowed upstream tracks in the integration DAG (comma-separated)
    #[arg(long, value_delimiter = ',')]
    pub(super) integrate_from: Vec<String>,
    /// Require independent approval (approver != author)
    #[arg(long)]
    pub(super) require_approval: bool,
    /// Minimum verification attestation tier: `none`, `self_attested`, or `runner_attested`
    #[arg(long)]
    pub(super) min_verification_tier: Option<String>,
    /// Confidentiality secret scope (defaults to secrets/<name>; pass "none" to disable)
    #[arg(long)]
    pub(super) secret_scope: Option<String>,
    /// Protect track from accidental deletion
    #[arg(long)]
    pub(super) protected: bool,
    /// Initialize the configured secretScope in .ket/keyring.json immediately
    #[arg(long)]
    pub(super) init_secret_scope: bool,
    #[arg(long)]
    pub(super) key_file: Option<PathBuf>,
    #[arg(long)]
    pub(super) cert_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct UpdateArgs {
    pub(super) name: String,
    #[arg(long, action = clap::ArgAction::Set)]
    pub(super) require_approval: Option<bool>,
    /// Comma-separated allowed upstream tracks (pass empty string "" to clear)
    #[arg(long)]
    pub(super) integrate_from: Option<String>,
    /// Minimum verification attestation tier: `none`, `self_attested`, or `runner_attested`
    #[arg(long)]
    pub(super) min_verification_tier: Option<String>,
    /// Confidentiality secret scope ("none" to disable, "default" for secrets/<name>)
    #[arg(long)]
    pub(super) secret_scope: Option<String>,
    #[arg(long, action = clap::ArgAction::Set)]
    pub(super) protected: Option<bool>,
    #[arg(long)]
    pub(super) key_file: Option<PathBuf>,
    #[arg(long)]
    pub(super) cert_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct SetDefaultArgs {
    pub(super) name: String,
    #[arg(long)]
    pub(super) proposal_base: Option<String>,
    #[arg(long)]
    pub(super) key_file: Option<PathBuf>,
    #[arg(long)]
    pub(super) cert_file: Option<PathBuf>,
}

#[derive(Subcommand)]
pub(crate) enum Action {
    /// List tracks, integration graph, Frontier labels, active gates, secret scopes, and open proposals
    List,
    /// Show detailed topology, gates, Frontier label, and secret scope binding for one track
    Show { name: String },
    /// Create a new project track (requires canManagePolicy + ML-DSA-87 signing)
    Create(Box<CreateArgs>),
    /// Update declarative gates on an existing track (requires canManagePolicy + ML-DSA-87 signing)
    Update(Box<UpdateArgs>),
    /// Set defaultLanding and optionally defaultProposalBase (requires canManagePolicy + ML-DSA-87 signing)
    SetDefault(Box<SetDefaultArgs>),
    /// Delete a non-protected, non-default track not targeted by active proposals
    Delete {
        name: String,
        /// Preview track deletion impact and emit a plan ID without deleting
        #[arg(long)]
        dry_run: bool,
        /// Authorize deletion only if live workspace state matches the reviewed plan ID
        #[arg(long, conflicts_with = "dry_run")]
        plan: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
    /// Configure whether a track requires independent approval
    SetApproval {
        /// Target track name
        track: String,
        #[arg(action = clap::ArgAction::Set)]
        require_approval: bool,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
    /// Integrate a source track or proposal:<slug> into a destination track
    Integrate(Box<Integrate>),
    /// Manage proposals
    Proposal {
        #[command(subcommand)]
        action: Box<Proposal>,
    },
}

#[derive(Args)]
pub(crate) struct Integrate {
    /// Source track or proposal:<slug>
    pub(super) from: String,
    /// Destination track
    pub(super) to: String,
    /// Optional explicit signing key for the integrating principal
    #[arg(long)]
    pub(super) key_file: Option<PathBuf>,
    /// Optional short-lived certificate for the integrating principal
    #[arg(long)]
    pub(super) cert_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct RevisionArgs {
    pub(super) slug: String,
    #[arg(long)]
    pub(super) expected_revision: u64,
    #[arg(long)]
    pub(super) key_file: Option<PathBuf>,
    #[arg(long)]
    pub(super) cert_file: Option<PathBuf>,
}

#[derive(Args)]
pub(crate) struct ReviseArgs {
    #[command(flatten)]
    pub(super) target: RevisionArgs,
    #[arg(long)]
    pub(super) base: Option<String>,
    #[arg(long)]
    pub(super) goal: Option<String>,
    pub(super) patches: Vec<String>,
}

#[derive(Args)]
pub(crate) struct ReviewArgs {
    #[command(flatten)]
    pub(super) target: RevisionArgs,
    #[arg(long)]
    pub(super) instructions: String,
}

#[derive(Args)]
pub(crate) struct InspectArgs {
    pub(super) slug: String,
    #[arg(long, default_value_t = 0)]
    pub(super) after: u64,
    #[arg(long)]
    pub(super) diff_revision: Option<u64>,
}

#[derive(Args)]
pub(crate) struct Export {
    pub(super) slug: String,
    #[arg(long)]
    pub(super) out: PathBuf,
}

#[derive(Args)]
pub(crate) struct Import {
    pub(super) file: PathBuf,
    #[arg(long)]
    pub(super) target: String,
}

#[derive(Args)]
pub(crate) struct Staged {
    pub(super) bundle: String,
    #[arg(long)]
    pub(super) target: String,
}

#[derive(Args)]
pub(crate) struct Selection {
    #[command(flatten)]
    pub(super) staged: Staged,
    #[arg(long = "patch")]
    pub(super) patches: Vec<String>,
}

#[derive(Args)]
pub(crate) struct Admit {
    #[command(flatten)]
    pub(super) selection: Selection,
    #[arg(long)]
    pub(super) expected_revision: Option<u64>,
}

#[derive(Args)]
pub(crate) struct Submit {
    pub(super) slug: String,
    /// Configured remote name or hosted URL ending in /v1/repos/ORG/REPO
    #[arg(long)]
    pub(super) to: String,
    #[arg(long)]
    pub(super) target: String,
    #[command(flatten)]
    pub(super) auth: crate::bridge::RemoteAuthArgs,
}

impl Proposal {
    pub(super) const fn inert(&self) -> bool {
        matches!(
            self,
            Self::Submit(_)
                | Self::Import(_)
                | Self::ReviewBundle(_)
                | Self::RejectBundle(_)
                | Self::Export(_)
                | Self::Inspect(_)
        )
    }
}

#[derive(Subcommand)]
pub(crate) enum Proposal {
    /// Send a signed public revision for upstream admission
    Submit(Box<Submit>),
    /// Write a signed, public offline submission
    Export(Box<Export>),
    /// Validate and stage a submission without running checks
    Import(Box<Import>),
    /// Inspect the selected changes against the current destination
    ReviewBundle(Box<Selection>),
    /// Decline a staged bundle before admission
    RejectBundle(Box<Staged>),
    /// Sign and land the reviewed selection locally, then submit for integration
    Admit(Box<Admit>),
    /// Inspect history and replay feedback after an exclusive cursor
    Inspect(Box<InspectArgs>),
    /// Submit a replacement selection of landed patches
    Revise(Box<ReviseArgs>),
    /// Run verification on the specified revision
    Verify(Box<RevisionArgs>),
    RequestChanges(Box<ReviewArgs>),
    Reject(Box<ReviewArgs>),
    Withdraw(Box<RevisionArgs>),
    /// Create a proposal from landed patch IDs
    Create {
        slug: String,
        /// Base track (defaults to tracks.defaultProposalBase in .ket/config.json)
        #[arg(long)]
        base: Option<String>,
        #[arg(long)]
        goal: Option<String>,
        #[arg(long, requires = "goal")]
        complete: bool,
        patches: Vec<String>,
    },
    /// Algebraically combine two or more proposals onto a shared base track
    Combine {
        slug: String,
        #[arg(long)]
        base: Option<String>,
        #[arg(required = true, num_args = 2..)]
        sources: Vec<String>,
    },
    /// Sign approval with an authorized principal's signing key
    Approve {
        slug: String,
        #[arg(long)]
        expected_revision: Option<u64>,
        /// Target track being approved (defaults to proposal baseTrack)
        #[arg(long)]
        target_track: Option<String>,
        /// Use the key of a different authorized principal
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Optional short-lived certificate for a cert-authenticated approver
        #[arg(long)]
        cert_file: Option<PathBuf>,
    },
    /// List active proposals
    List,
}

pub(super) fn load_key_and_cert(
    ws: &KetWorkspaceServer,
    key_file: Option<PathBuf>,
    cert_file: Option<PathBuf>,
) -> Result<(ket_crypto::ActorKeyPair, Option<Value>), String> {
    match (key_file, cert_file) {
        (Some(path), Some(cpath)) => {
            let raw_k =
                std::fs::read(&path).map_err(|e| format!("Read {}: {e}", path.display()))?;
            let key: ket_crypto::ActorKeyPair = ket_crypto::schema::decode(&raw_k)?;
            let raw_c =
                std::fs::read(&cpath).map_err(|e| format!("Read {}: {e}", cpath.display()))?;
            let cert: Value = serde_json::from_slice(&raw_c)
                .map_err(|e| format!("Invalid {}: {e}", cpath.display()))?;
            Ok((key, Some(cert)))
        }
        (Some(path), None) => Ok((ws.signer_at(&path)?, None)),
        (None, Some(_)) => Err("Supply --key-file alongside --cert-file".into()),
        (None, None) => Ok((signer(ws)?, None)),
    }
}

fn secret_scope_to_json(raw: &str) -> Result<Value, String> {
    match SecretScopeConfig::parse_cli(raw)? {
        SecretScopeConfig::Default => Ok(Value::String("default".into())),
        SecretScopeConfig::Disabled => Ok(Value::Null),
        SecretScopeConfig::Custom(scope) => Ok(Value::String(scope)),
    }
}

fn list_proposals(ws: &KetWorkspaceServer) {
    for p in ws.tracks.proposals.values() {
        let authors = if p.authors.is_empty() {
            p.author.clone()
        } else {
            p.authors.join(", ")
        };
        println!(
            "proposal:{} by {} on {}  clean={}  conflicts={}  approved=[{}]  patches=[{}]",
            p.slug,
            authors,
            p.base_frontier,
            p.clean,
            p.conflict_count,
            p.approved_by.join(", "),
            p.patch_ids.join(", ")
        );
    }
}

fn list(ws: &KetWorkspaceServer) {
    let default_landing = ws.default_landing_track();
    let default_proposal_base = ws.default_proposal_base();
    println!("defaults: landing={default_landing}  proposalBase={default_proposal_base}");
    for track in ws.tracks.tracks.values() {
        let mut flags = Vec::new();
        if track.name == default_landing {
            flags.push("defaultLanding".to_string());
        }
        if track.name == default_proposal_base {
            flags.push("defaultProposalBase".to_string());
        }
        if track.require_approval {
            flags.push("approval required".to_string());
        }
        if !track.min_verification_tier.is_none() {
            flags.push(format!("minTier={}", track.min_verification_tier.as_str()));
        }
        if track.protected {
            flags.push("protected".to_string());
        }
        if !track.integrate_from.is_empty() {
            flags.push(format!("integrateFrom=[{}]", track.integrate_from.join(",")));
        }
        match track.resolved_secret_scope() {
            Some(scope) => flags.push(format!("secretScope={scope}")),
            None => flags.push("secretScope=none".to_string()),
        }
        let meta = if flags.is_empty() {
            String::new()
        } else {
            format!(" ({})", flags.join(", "))
        };
        println!(
            "{}{}  {}",
            track.frontier_label(),
            meta,
            track.patch_ids.join(" ")
        );
    }
    list_proposals(ws);
}

fn show(ws: &mut KetWorkspaceServer, name: &str, as_json: bool) -> Result<(), String> {
    let res = ws.call_tool("ket_track_show", &json!({ "name": name }))?;
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    let track = &res["track"];
    println!("{}", track["frontierLabel"].as_str().unwrap_or(name));
    println!(
        "  defaultLanding:      {}",
        track["isDefaultLanding"].as_bool().unwrap_or(false)
    );
    println!(
        "  defaultProposalBase: {}",
        track["isDefaultProposalBase"].as_bool().unwrap_or(false)
    );
    println!(
        "  requireApproval:     {}",
        track["requireApproval"].as_bool().unwrap_or(false)
    );
    println!(
        "  minVerificationTier: {}",
        track["minVerificationTier"].as_str().unwrap_or("none")
    );
    println!(
        "  protected:           {}",
        track["protected"].as_bool().unwrap_or(false)
    );
    let integrate_from: Vec<&str> = track["integrateFrom"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!(
        "  integrateFrom:       {}",
        if integrate_from.is_empty() {
            "(any)".to_string()
        } else {
            integrate_from.join(", ")
        }
    );
    let downstream: Vec<&str> = track["downstreamTracks"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!(
        "  downstreamTracks:    {}",
        if downstream.is_empty() {
            "(none)".to_string()
        } else {
            downstream.join(", ")
        }
    );
    println!(
        "  secretScope:         {}",
        track["resolvedSecretScope"]
            .as_str()
            .unwrap_or("disabled (null)")
    );
    let patches: Vec<&str> = track["patchIds"]
        .as_array()
        .map_or_default(|a| a.iter().filter_map(Value::as_str).collect());
    println!("  patches ({}):         {}", patches.len(), patches.join(" "));
    Ok(())
}

fn revision_action(
    ws: &mut KetWorkspaceServer,
    name: &str,
    target: RevisionArgs,
    mut args: Value,
) -> Result<Option<Value>, String> {
    let (key, cert) = load_key_and_cert(ws, target.key_file, target.cert_file)?;
    args["slug"] = json!(target.slug);
    args["expectedRevision"] = json!(target.expected_revision);
    args["actorId"] = json!(key.actor_id);
    call_signed_tool(ws, name, args, &key, cert.as_ref()).map(Some)
}

fn proposal(ws: &mut KetWorkspaceServer, action: Proposal) -> Result<Option<Value>, String> {
    match action {
        Proposal::Submit(args) => {
            let url = ws
                .remotes
                .get(&args.to)
                .map_or(args.to.as_str(), |r| &r.url);
            let auth = args
                .auth
                .resolve_for(url)?
                .ok_or("Authentication required")?;
            let (data, _) = ws.signed_proposal(&args.slug)?;
            let bundle = std::str::from_utf8(&data).map_err(|e| e.to_string())?;
            ket_workspace::remote::submit_proposal(url, &auth, &args.target, bundle).map(Some)
        }
        Proposal::Export(args) => Ok(Some(ws.export_proposal(&args.slug, &args.out)?)),
        Proposal::Import(args) => Ok(Some(ws.import_proposal(&args.file, &args.target)?)),
        Proposal::ReviewBundle(args) => Ok(Some(ws.review_staged(
            &args.staged.bundle,
            &args.staged.target,
            &args.patches,
        )?)),
        Proposal::RejectBundle(args) => {
            ws.reject_bundle(&args.bundle, &args.target)?;
            Ok(Some(
                json!({"ok":true,"bundle":args.bundle,"rejected":true}),
            ))
        }
        Proposal::Admit(args) => {
            let selection = &args.selection;
            Ok(Some(ws.admit_bundle(
                &selection.staged.bundle,
                &selection.staged.target,
                &selection.patches,
                args.expected_revision,
            )?))
        }
        Proposal::Inspect(args) => {
            let key = signer(ws)?;
            call_signed_tool(ws, "ket_proposal_inspect", json!({"slug":args.slug,"actorId":key.actor_id,"after":args.after,"diffRevision":args.diff_revision}), &key, None).map(Some)
        }
        Proposal::Revise(args) => {
            let ReviseArgs {
                target,
                base,
                goal,
                patches,
            } = *args;
            revision_action(
                ws,
                "ket_proposal_revise",
                target,
                json!({"goalId":goal,"baseTrack":base,"patchIds":patches}),
            )
        }
        Proposal::Verify(args) => revision_action(ws, "ket_proposal_verify", *args, json!({})),
        Proposal::Withdraw(args) => revision_action(ws, "ket_proposal_withdraw", *args, json!({})),
        Proposal::Reject(args) => revision_action(
            ws,
            "ket_proposal_review",
            args.target,
            json!({"decision":"reject","instructions":args.instructions}),
        ),
        Proposal::RequestChanges(args) => revision_action(
            ws,
            "ket_proposal_review",
            args.target,
            json!({"decision":"request_changes","instructions":args.instructions}),
        ),
        Proposal::List => {
            if cli_contract::is_json() {
                let proposals: Vec<Value> = ws
                    .tracks
                    .proposals
                    .values()
                    .map(|p| {
                        json!({
                            "slug": p.slug,
                            "author": p.author,
                            "authors": p.authors,
                            "baseFrontier": p.base_frontier,
                            "clean": p.clean,
                            "conflictCount": p.conflict_count,
                            "approvedBy": p.approved_by,
                            "patchIds": p.patch_ids,
                        })
                    })
                    .collect();
                cli_contract::emit_json_value(&json!({
                    "ok": true,
                    "proposals": proposals,
                }))?;
            } else if ws.tracks.proposals.is_empty() {
                if !cli_contract::is_quiet() {
                    println!("No active proposals.");
                }
            } else {
                list_proposals(ws);
            }
            Ok(None)
        }
        Proposal::Create {
            slug,
            base,
            goal,
            complete,
            patches,
        } => {
            if ws.tracks.proposals.contains_key(&slug) {
                return Err(format!("Proposal {slug} already exists"));
            }
            ws.ensure_patch_catalog_hydrated()?;
            for id in &patches {
                if !ws.has_active_committed_patch(id) {
                    return Err(format!("Unknown or excised patch {id}"));
                }
            }
            let base_track = base.unwrap_or_else(|| ws.default_proposal_base());
            let key = signer(ws)?;
            call_signed_tool(
                ws,
                "ket_proposal_create",
                json!({
                    "slug": slug, "actorId": key.actor_id, "baseTrack": base_track, "patchIds": patches, "goalId":goal,"complete":complete,
                }),
                &key,
                None,
            )
            .map(Some)
        }
        Proposal::Combine {
            slug,
            base,
            sources,
        } => {
            let key = signer(ws)?;
            call_signed_tool(
                ws,
                "ket_proposal_combine",
                json!({
                    "slug": slug,
                    "actorId": key.actor_id,
                    "baseTrack": base,
                    "sourceSlugs": sources,
                }),
                &key,
                None,
            )
            .map(Some)
        }
        Proposal::Approve {
            slug,
            target_track,
            expected_revision,
            key_file,
            cert_file,
        } => {
            let (key, cert) = load_key_and_cert(ws, key_file, cert_file)?;
            let mut args = json!({
                "slug": slug,
                "approverId": key.actor_id,
            });
            if let Some(revision) = expected_revision {
                args["expectedRevision"] = json!(revision);
            }
            if let Some(track) = target_track {
                args["targetTrack"] = json!(track);
            }
            call_signed_tool(ws, "ket_proposal_approve", args, &key, cert.as_ref()).map(Some)
        }
    }
}

pub(super) fn run(ws: &mut KetWorkspaceServer, action: Action) -> Result<(), String> {
    let result = match action {
        Action::List => {
            if cli_contract::is_json() {
                let res = ws.call_tool("ket_tracks", &json!({}))?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else if !cli_contract::is_quiet() {
                list(ws);
            }
            return Ok(());
        }
        Action::Show { name } => {
            show(ws, &name, cli_contract::is_json())?;
            return Ok(());
        }
        Action::Create(args) => {
            let CreateArgs {
                name,
                from_track,
                integrate_from,
                require_approval,
                min_verification_tier,
                secret_scope,
                protected,
                init_secret_scope,
                key_file,
                cert_file,
            } = *args;
            let (key, cert) = load_key_and_cert(ws, key_file, cert_file)?;
            let mut payload = json!({
                "name": name,
                "actorId": key.actor_id,
                "integrateFrom": integrate_from,
                "requireApproval": require_approval,
                "protected": protected,
                "initSecretScope": init_secret_scope,
            });
            if let Some(src) = from_track {
                payload["fromTrack"] = json!(src);
            }
            if let Some(tier_raw) = min_verification_tier {
                let tier = VerificationTier::parse(&tier_raw)?;
                payload["minVerificationTier"] = json!(tier.as_str());
            }
            if let Some(scope_raw) = secret_scope {
                payload["secretScope"] = secret_scope_to_json(&scope_raw)?;
            }
            call_signed_tool(ws, "ket_track_create", payload, &key, cert.as_ref())?
        }
        Action::Update(args) => {
            let UpdateArgs {
                name,
                require_approval,
                integrate_from,
                min_verification_tier,
                secret_scope,
                protected,
                key_file,
                cert_file,
            } = *args;
            let (key, cert) = load_key_and_cert(ws, key_file, cert_file)?;
            let mut payload = json!({
                "name": name,
                "actorId": key.actor_id,
            });
            if let Some(req) = require_approval {
                payload["requireApproval"] = json!(req);
            }
            if let Some(raw_upstreams) = integrate_from {
                let list: Vec<String> = raw_upstreams
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect();
                payload["integrateFrom"] = json!(list);
            }
            if let Some(tier_raw) = min_verification_tier {
                let tier = VerificationTier::parse(&tier_raw)?;
                payload["minVerificationTier"] = json!(tier.as_str());
            }
            if let Some(scope_raw) = secret_scope {
                payload["secretScope"] = secret_scope_to_json(&scope_raw)?;
            }
            if let Some(prot) = protected {
                payload["protected"] = json!(prot);
            }
            call_signed_tool(ws, "ket_track_update", payload, &key, cert.as_ref())?
        }
        Action::SetDefault(args) => {
            let SetDefaultArgs {
                name,
                proposal_base,
                key_file,
                cert_file,
            } = *args;
            let (key, cert) = load_key_and_cert(ws, key_file, cert_file)?;
            let mut payload = json!({
                "actorId": key.actor_id,
                "defaultLanding": name,
            });
            if let Some(base) = proposal_base {
                payload["defaultProposalBase"] = json!(base);
            }
            call_signed_tool(ws, "ket_track_set_default", payload, &key, cert.as_ref())?
        }
        Action::Delete {
            name,
            dry_run,
            plan,
            key_file,
            cert_file,
        } => {
            let track = ws
                .tracks
                .tracks
                .get(&name)
                .ok_or_else(|| format!("Unknown track '{name}'"))?;
            let blocking_proposals: Vec<&str> = ws
                .tracks
                .proposals
                .values()
                .filter(|p| p.base_track == name)
                .map(|p| p.slug.as_str())
                .collect();
            let preview_state = json!({
                "logTip": ws.log.tip_hash(),
                "frontier": ws.repo.frontier_id(),
                "track": name,
                "patchIds": track.patch_ids,
                "protected": track.protected,
                "isDefaultLanding": name == ws.default_landing_track(),
                "isDefaultProposalBase": name == ws.default_proposal_base(),
                "blockingProposals": blocking_proposals,
            });
            let plan_id = cli_contract::compute_plan_digest("track-delete", &preview_state);
            let refresh_cmd = format!("ket track delete {name} --dry-run");
            let apply_cmd = format!("ket track delete {name} --plan {plan_id}");
            if dry_run {
                if cli_contract::is_json() {
                    let mut payload = preview_state;
                    payload["ok"] = json!(true);
                    payload["dryRun"] = json!(true);
                    payload["planId"] = json!(plan_id);
                    payload["nextSteps"] = json!([apply_cmd]);
                    cli_contract::emit_json_value(&payload)?;
                } else if !cli_contract::is_quiet() {
                    println!(
                        "Track delete preview (dry-run): {name} ({} patch(es), protected={}, blockingProposals={})",
                        track.patch_ids.len(),
                        track.protected,
                        blocking_proposals.len()
                    );
                    println!("  planId: {plan_id}");
                    println!("Next: run `{apply_cmd}` to delete this track.");
                }
                return Ok(());
            }
            if let Some(ref supplied) = plan {
                cli_contract::verify_plan_digest("track delete", supplied, &plan_id, &refresh_cmd)?;
            }
            let (key, cert) = load_key_and_cert(ws, key_file, cert_file)?;
            call_signed_tool(
                ws,
                "ket_track_delete",
                json!({
                    "name": name,
                    "actorId": key.actor_id,
                }),
                &key,
                cert.as_ref(),
            )?
        }
        Action::SetApproval {
            track,
            require_approval,
            key_file,
            cert_file,
        } => {
            let (key, cert) = load_key_and_cert(ws, key_file, cert_file)?;
            call_signed_tool(
                ws,
                "ket_track_update",
                json!({
                    "name": track,
                    "actorId": key.actor_id,
                    "requireApproval": require_approval,
                }),
                &key,
                cert.as_ref(),
            )?
        }
        Action::Proposal { action } => match proposal(ws, *action)? {
            Some(v) => v,
            None => return Ok(()),
        },
        Action::Integrate(args) => {
            let Integrate {
                from,
                to,
                key_file,
                cert_file,
            } = *args;
            let (key, cert) = load_key_and_cert(ws, key_file, cert_file)?;
            call_signed_tool(
                ws,
                "ket_integrate",
                json!({
                    "fromTrack": from,
                    "toTrack": to,
                    "proposalSlug": from.strip_prefix("proposal:"),
                    "integratedBy": key.actor_id,
                }),
                &key,
                cert.as_ref(),
            )?
        }
    };
    if result["ok"] != true {
        return Err(result["reason"]
            .as_str()
            .unwrap_or("Track update rejected")
            .into());
    }
    if result.get("currentRevision").is_some()
        || result.get("bundle").is_some()
        || result.get("cursor").is_some()
    {
        println!("{result}");
    } else {
        list(ws);
    }
    Ok(())
}

fn build_excise_tool_args(
    args: &super::ExciseArgs,
    requester_id: &str,
    dry_run: bool,
    plan_id: Option<&str>,
    audit_tip_hash: Option<&str>,
    excised_patch_digests: Option<&Value>,
    quarantined_dependent_ids: Option<&Value>,
) -> Value {
    let has_selected = !args.patches.is_empty() || !args.change_sets.is_empty();
    let actor_target = if has_selected {
        "@selected"
    } else if args.goal.is_some() {
        "@goal"
    } else {
        args.actor.as_deref().unwrap_or("@goal")
    };
    let mut payload = json!({
        "actorId": actor_target,
        "requesterId": requester_id,
        "dryRun": dry_run,
        "goalId": args.goal,
        "wholeGoals": args.whole_goals,
    });
    if !args.patches.is_empty() {
        payload["patchIds"] = json!(args.patches);
    }
    if !args.change_sets.is_empty() {
        payload["changeSetIds"] = json!(args.change_sets);
    }
    if !args.additional_patches.is_empty() {
        payload["additionalPatchIds"] = json!(args.additional_patches);
    }
    if let Some(ref reason) = args.reason {
        payload["reason"] = json!(reason);
    }
    if let Some(ref policy) = args.unsafe_dependents {
        payload["unsafeDependentPolicy"] = json!(policy);
    }
    if let Some(pid) = plan_id {
        payload["planId"] = json!(pid);
    }
    if let Some(tip) = audit_tip_hash {
        if !tip.is_empty() {
            payload["auditTipHash"] = json!(tip);
        }
    }
    if let Some(digests) = excised_patch_digests {
        if digests.as_object().is_some_and(|m| !m.is_empty()) {
            payload["excisedPatchDigests"] = digests.clone();
        }
    }
    if let Some(qids) = quarantined_dependent_ids {
        if qids.as_array().is_some_and(|a| !a.is_empty()) {
            payload["quarantinedDependentIds"] = qids.clone();
        }
    }
    payload
}

pub(super) fn excise(ws: &mut KetWorkspaceServer, args: &super::ExciseArgs) -> Result<(), String> {
    let has_selected = !args.patches.is_empty() || !args.change_sets.is_empty();
    let actor_target = if has_selected {
        "@selected"
    } else if args.goal.is_some() {
        "@goal"
    } else {
        args.actor.as_deref().unwrap_or("@goal")
    };
    if !has_selected && args.goal.is_none() {
        let audit_entries = ws.audit_entries()?;
        let has_committed = audit_entries.iter().any(|entry| {
            entry
                .causal_patches()
                .iter()
                .any(|p| p.author == actor_target)
        });
        let has_pending = ws
            .repo
            .pending_patches
            .iter()
            .any(|p| p.author == actor_target);
        if !has_committed && !has_pending {
            return Err(format!("No patches by {actor_target}"));
        }
    }
    let (key, cert) = load_key_and_cert(ws, args.key_file.clone(), args.cert_file.clone())?;
    let is_extended = has_selected
        || args.reason.is_some()
        || !args.additional_patches.is_empty()
        || args.unsafe_dependents.is_some();
    let initial_tip = ws.audit_tip_hash();
    let mut preview = call_signed_tool(
        ws,
        "ket_excise_actor",
        build_excise_tool_args(
            args,
            &key.actor_id,
            true,
            None,
            is_extended.then_some(initial_tip.as_str()),
            None,
            None,
        ),
        &key,
        cert.as_ref(),
    )?;
    if preview["ok"] != true {
        if let Some(ws_err) = ket_workspace::WorkspaceError::from_tool_payload(&preview) {
            return Err(cli_contract::map_workspace_err(ws_err));
        }
        return Err(preview["reason"]
            .as_str()
            .unwrap_or("Actor excision rejected")
            .into());
    }

    let log_tip = ws.audit_tip_hash();
    let frontier = ws.repo.frontier_id();
    let plan_id = preview["planId"].as_str().map_or_else(
        || {
            let canonical_plan_state = json!({
                "logTip": log_tip,
                "frontier": frontier,
                "actor": actor_target,
                "goal": args.goal,
                "wholeGoals": args.whole_goals,
                "preview": preview,
            });
            cli_contract::compute_plan_digest("excise", &canonical_plan_state)
        },
        String::from,
    );
    let preview_cmd = build_excise_command(args, "--dry-run");
    let apply_cmd = build_excise_command(args, &format!("--plan {plan_id}"));

    if args.dry_run {
        if let Some(obj) = preview.as_object_mut() {
            obj.insert("dryRun".into(), json!(true));
            obj.insert("planId".into(), json!(plan_id));
            obj.insert("frontier".into(), json!(frontier));
            obj.insert("logTip".into(), json!(log_tip));
            obj.insert("nextSteps".into(), json!([apply_cmd]));
        }
        if cli_contract::is_json() || args.goal.is_some() {
            cli_contract::emit_json_value(&preview)?;
        } else if !cli_contract::is_quiet() {
            let malicious = preview["malicious"].as_array().map_or(0, Vec::len);
            let tainted = preview["tainted"].as_array().map_or(0, Vec::len);
            let surviving = preview["surviving"].as_array().map_or(0, Vec::len);
            let siblings = preview["unaffectedSiblings"].as_array().map_or(0, Vec::len);
            let conflicts = preview["invariantConflicts"].as_array().map_or(0, Vec::len);
            println!(
                "Excise preview (dry-run) for {actor_target} @ {frontier}: malicious={malicious}, tainted={tainted}, surviving={surviving}, unaffected_sibling_groups={siblings}, invariant_conflicts={conflicts}"
            );
            println!("  planId: {plan_id}");
            println!("Next: run `{apply_cmd}` to execute this reviewed excision.");
        }
        return Ok(());
    }

    if let Some(supplied) = args.plan.as_deref() {
        cli_contract::verify_plan_digest("excise", supplied, &plan_id, &preview_cmd)?;
    } else if args.interactive {
        cli_contract::require_interactive_tty("excise", &apply_cmd)?;
        let malicious = preview["malicious"].as_array().map_or(0, Vec::len);
        let tainted = preview["tainted"].as_array().map_or(0, Vec::len);
        let surviving = preview["surviving"].as_array().map_or(0, Vec::len);
        eprintln!(
            "Excise impact for {actor_target} @ {frontier}: malicious={malicious}, tainted={tainted}, surviving={surviving}"
        );
        cli_contract::confirm_destructive_plan_tty("excise", &plan_id, &apply_cmd)?;
        let fresh = KetWorkspaceServer::new(
            &ws.source_dir,
            Some(ws.store_root.clone()),
            ws.profile,
        )?;
        if fresh.audit_tip_hash() != log_tip || fresh.repo.frontier_id() != frontier {
            return Err(CliError::stale_plan(
                "Workspace state changed while waiting for excision confirmation",
            )
            .with_next_step(format!(
                "Re-run `{preview_cmd}` to review updated impact and obtain a fresh --plan digest."
            ))
            .into_tagged_string());
        }
    } else {
        let malicious = preview["malicious"].as_array().map_or(0, Vec::len);
        let tainted = preview["tainted"].as_array().map_or(0, Vec::len);
        return Err(CliError::confirmation_required(format!(
            "Refusing destructive excision of {actor_target} (malicious={malicious}, tainted={tainted}) without explicit plan authorization"
        ))
        .with_next_step(format!("Preview impact: `{preview_cmd}`"))
        .with_next_step(format!("Authorize reviewed plan: `{apply_cmd}`"))
        .with_details(json!({
            "planId": plan_id,
            "frontier": frontier,
            "maliciousCount": malicious,
            "taintedCount": tainted,
            "preview": preview,
        }))
        .into_tagged_string());
    }

    let pin_plan = is_extended.then_some(plan_id.as_str());
    let exec_args = build_excise_tool_args(
        args,
        &key.actor_id,
        false,
        pin_plan,
        is_extended.then_some(log_tip.as_str()),
        is_extended.then(|| &preview["excisedPatchDigests"]),
        is_extended.then(|| &preview["plannedQuarantinedDependentIds"]),
    );
    let mut result = call_signed_tool(ws, "ket_excise_actor", exec_args, &key, cert.as_ref())?;
    if result["ok"] != true {
        if result["status"] == "stale_plan" {
            return Err(CliError::stale_plan(
                result["reason"]
                    .as_str()
                    .unwrap_or("Excision plan is stale"),
            )
            .with_next_step(format!(
                "Re-run `{preview_cmd}` to review updated impact and obtain a fresh --plan digest."
            ))
            .with_details(result)
            .into_tagged_string());
        }
        if let Some(ws_err) = ket_workspace::WorkspaceError::from_tool_payload(&result) {
            return Err(cli_contract::map_workspace_err(ws_err));
        }
        return Err(result["reason"]
            .as_str()
            .unwrap_or("Actor excision rejected")
            .into());
    }
    if let Some(obj) = result.as_object_mut() {
        obj.insert("planId".into(), json!(plan_id));
        obj.insert("nextSteps".into(), json!(["ket sync"]));
    }
    if cli_contract::is_json() || args.goal.is_some() {
        cli_contract::emit_json_value(&result)?;
        return Ok(());
    }
    if !cli_contract::is_quiet() {
        println!(
            "Excised {actor_target} -> {} ({} total excised patches). Run 'ket sync' to update files.",
            ws.repo.frontier_id(),
            result["excisedCount"]
        );
    }
    Ok(())
}

fn build_excise_command(args: &super::ExciseArgs, mode_flag: &str) -> String {
    let mut parts = if let Some(slug) = args.goal.as_deref() {
        if args.actor.is_none()
            && args.key_file.is_none()
            && args.cert_file.is_none()
            && !args.whole_goals
            && args.reason.is_none()
            && args.additional_patches.is_empty()
            && args.unsafe_dependents.is_none()
        {
            vec!["ket".to_owned(), "goal".to_owned(), "abort".to_owned(), slug.to_owned()]
        } else {
            vec!["ket".to_owned(), "excise".to_owned(), "--goal".to_owned(), slug.to_owned()]
        }
    } else if !args.patches.is_empty() || !args.change_sets.is_empty() {
        let mut v = vec!["ket".to_owned(), "excise".to_owned()];
        for p in &args.patches {
            v.push("--patch".to_owned());
            v.push(p.clone());
        }
        for cs in &args.change_sets {
            v.push("--change-set".to_owned());
            v.push(cs.clone());
        }
        v
    } else {
        vec![
            "ket".to_owned(),
            "excise".to_owned(),
            args.actor.as_deref().unwrap_or("@goal").to_owned(),
        ]
    };
    if args.whole_goals {
        parts.push("--whole-goals".to_owned());
    }
    for ap in &args.additional_patches {
        parts.push("--additional-patch".to_owned());
        parts.push(ap.clone());
    }
    if let Some(ref reason) = args.reason {
        parts.push("--reason".to_owned());
        parts.push(format!("{reason:?}"));
    }
    if let Some(ref policy) = args.unsafe_dependents {
        parts.push("--unsafe-dependents".to_owned());
        parts.push(policy.clone());
    }
    if let Some(ref kf) = args.key_file {
        parts.push("--key-file".to_owned());
        parts.push(kf.display().to_string());
    }
    if let Some(ref cf) = args.cert_file {
        parts.push("--cert-file".to_owned());
        parts.push(cf.display().to_string());
    }
    parts.push(mode_flag.to_owned());
    parts.join(" ")
}
