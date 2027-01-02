use clap::Subcommand;
use ket_workspace::{KetWorkspaceServer, McpProfile};
use ket_lang::unsafe_unsandboxed_env_enabled;
use serde_json::json;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(super) enum Commands {
    /// Manage regression witnesses and counterexample pinning
    Witness {
        #[arg(long, global = true)]
        store: Option<PathBuf>,
        #[command(subcommand)]
        action: WitnessAction,
    },
}

#[derive(Subcommand)]
pub(super) enum WitnessAction {
    /// List registered Layer-1 witnesses and captured finality counterexamples
    List,
    /// Pin a captured counterexample trace as a fast deterministic Layer-1 regression witness
    PinCounterexample {
        /// Patch ID (e.g. `p_1_alice`) or probe/witness ID with a captured counterexample trace
        source: String,
        /// Target semantic node ID(s) or `module::name` symbol alias(es) to guard
        #[arg(long = "target-node")]
        target_nodes: Vec<String>,
        /// Optional explicit regression witness ID
        #[arg(long)]
        id: Option<String>,
        /// Optional target language override (py, ts, rs)
        #[arg(long)]
        language: Option<String>,
        /// Optional explicit deterministic regression witness code override
        #[arg(long)]
        code: Option<String>,
        /// Actor ID used to sign the witness registration patch
        #[arg(long)]
        actor: Option<String>,
        /// Allow pinning even if the witness currently fails on HEAD
        #[arg(long)]
        allow_failing: bool,
        /// Allow witnesses to execute without full OS-level isolation if host primitives are unavailable
        #[arg(long)]
        unsafe_unsandboxed_witnesses: bool,
    },
}

pub(super) fn run(command: Commands) -> Result<(), String> {
    match command {
        Commands::Witness { store, action } => {
            let root = super::daily::work_dir(store)?;
            crate::service::fail_closed_if_service_enabled("witness", Some(&root), None)?;
            match action {
                WitnessAction::List => {
                    let ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?;
                    println!(
                        "Registered Layer-1 witnesses ({}):",
                        ws.repo.registered_witnesses.len()
                    );
                    for w in &ws.repo.registered_witnesses {
                        println!(
                            "  {} [targets={}] — {}",
                            w.id,
                            if w.target_nodes.is_empty() {
                                "*".to_string()
                            } else {
                                w.target_nodes.join(",")
                            },
                            w.description
                        );
                    }
                    let traces: Vec<_> = ws
                        .finality
                        .records
                        .values()
                        .filter_map(|rec| rec.counterexample.as_ref().map(|ce| (rec, ce)))
                        .collect();
                    if !traces.is_empty() {
                        println!("Captured finality counterexamples ({}):", traces.len());
                        for (rec, ce) in traces {
                            println!(
                                "  {} ({:?}, runner={}, shrunk={})",
                                rec.patch_id, rec.state, ce.runner_kind, ce.shrunk
                            );
                            if let Some(ref inv) = ce.invariant_violated {
                                println!("    invariant: {inv}");
                            }
                            if let Some(ref input) = ce.minimal_input {
                                println!("    counterexample: {input}");
                            }
                            if let Some(ref seed) = ce.seed {
                                println!("    seed: {seed}");
                            }
                        }
                    }
                    let blocked = ws.load_blocked_landings();
                    let blocked_traces: Vec<_> = blocked
                        .iter()
                        .flat_map(|rec| rec.counterexamples.iter().map(move |ce| (rec, ce)))
                        .collect();
                    if !blocked_traces.is_empty() {
                        println!(
                            "Captured blocked-landing counterexamples ({}):",
                            blocked_traces.len()
                        );
                        for (rec, ce) in blocked_traces {
                            println!(
                                "  {} (blocked, runner={}, shrunk={})",
                                rec.patch_id, ce.runner_kind, ce.shrunk
                            );
                            if let Some(ref inv) = ce.invariant_violated {
                                println!("    invariant: {inv}");
                            }
                            if let Some(ref input) = ce.minimal_input {
                                println!("    counterexample: {input}");
                            }
                            if let Some(ref seed) = ce.seed {
                                println!("    seed: {seed}");
                            }
                        }
                    }
                    Ok(())
                }
                WitnessAction::PinCounterexample {
                    source,
                    target_nodes,
                    id,
                    language,
                    code,
                    actor,
                    allow_failing,
                    unsafe_unsandboxed_witnesses,
                } => {
                    let allow_unsandboxed =
                        unsafe_unsandboxed_witnesses || unsafe_unsandboxed_env_enabled();
                    let mut ws = KetWorkspaceServer::new(root, None, McpProfile::Full)?
                        .with_unsafe_unsandboxed_witnesses(allow_unsandboxed);
                    let key = super::daily::signer(&ws)?;
                    if let Some(requested_actor) = actor {
                        if requested_actor != key.actor_id {
                            return Err(format!(
                                "Local signing key belongs to '{}', not '--actor {requested_actor}'. Set KET_SIGNING_KEY to sign as {requested_actor}.",
                                key.actor_id
                            ));
                        }
                    }
                    let mut payload = json!({
                        "source": source,
                        "actorId": key.actor_id,
                        "allowFailing": allow_failing,
                    });
                    if !target_nodes.is_empty() {
                        payload["targetNodes"] = json!(target_nodes);
                    }
                    if let Some(wid) = id {
                        payload["id"] = json!(wid);
                    }
                    if let Some(lang) = language {
                        payload["language"] = json!(lang);
                    }
                    if let Some(custom) = code {
                        payload["code"] = json!(custom);
                    }
                    let res = super::daily::call_signed_tool(
                        &mut ws,
                        "ket_pin_counterexample",
                        payload,
                        &key,
                        None,
                    )?;
                    if res["ok"] != true {
                        return Err(res["reason"]
                            .as_str()
                            .unwrap_or("Failed to pin counterexample regression witness")
                            .to_string());
                    }
                    println!(
                        "Pinned regression witness {} in patch {} -> {}",
                        res["witness"]["id"].as_str().unwrap_or_default(),
                        res["patchId"].as_str().unwrap_or_default(),
                        res["frontier"].as_str().unwrap_or_default()
                    );
                    Ok(())
                }
            }
        }
    }
}
