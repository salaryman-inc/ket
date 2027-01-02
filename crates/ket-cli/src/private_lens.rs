use crate::bridge::RemoteAuthArgs;
use ket_crypto::{schema, ActorEncryptionKeyPair};
use ket_workspace::{remote, KetWorkspaceServer, McpProfile};
use serde_json::json;
use std::path::PathBuf;

#[derive(clap::Args)]
pub(super) struct Args {
    /// Hosted repository URL ending in /v1/repos/ORG/REPO
    #[arg(long)]
    url: String,
    #[arg(long, default_value = ".")]
    store: PathBuf,
    #[command(flatten)]
    auth: RemoteAuthArgs,
    /// Local ML-KEM private key (defaults to the checkout key)
    #[arg(long)]
    kem: Option<PathBuf>,
    #[command(subcommand)]
    action: Action,
}

#[derive(clap::Subcommand)]
enum Action {
    /// Print opaque handles and current encrypted revision digests
    List,
    /// Check and publish a private proposal from a local JSON draft
    Create {
        draft: PathBuf,
        #[arg(long)]
        recipient: Vec<PathBuf>,
        /// Dedicated agent ML-KEM public key files
        #[arg(long)]
        agent: Vec<PathBuf>,
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
    },
    /// Decrypt a proposal to standard output
    Show { scope: String },
    /// Materialize the private projection with restricted modules stubbed
    Checkout { scope: String, dir: PathBuf },
    /// Check and upload edited text files from a private checkout
    Checkpoint { scope: String, dir: PathBuf },
    /// Recheck against the current public Frontier and append a checkpoint
    Rebase {
        scope: String,
        /// Replacement cumulative draft, requiring the revision from list
        #[arg(long, requires = "expected")]
        draft: Option<PathBuf>,
        #[arg(long)]
        expected: Option<String>,
    },
    /// Sign and land a release locally. Push the public Frontier to seal the archive
    Integrate {
        scope: String,
        #[arg(long)]
        expected: String,
        #[arg(long)]
        cosigner_key: Option<PathBuf>,
        /// Land independent final edits separately
        #[arg(long)]
        no_squash: bool,
    },
}

pub(super) fn run(args: Args) -> Result<(), String> {
    let url = args.url.trim_end_matches('/');
    let (_, ns) = url
        .rsplit_once("/v1/repos/")
        .ok_or("Expected hosted repository URL")?;
    let tenant = format!("ket-tenant-v1:{ns}");
    let auth = args
        .auth
        .resolve_for(url)?
        .ok_or("Authentication required")?;
    crate::service::fail_closed_if_service_enabled("private-lens", Some(&args.store), None)?;
    let mut ws = KetWorkspaceServer::new(args.store, None, McpProfile::Full)?;
    let signer = ws.local_signer()?;
    let pull = || remote::sync_private_lenses(url, &auth, None);
    if matches!(args.action, Action::List) {
        for lens in pull()? {
            lens.verify(&tenant, &ws.keys)?;
            println!(
                "{}",
                json!({"scope":lens.certificate.scope,"revision":lens.tip()?})
            );
        }
        return Ok(());
    }
    let key = match args.kem {
        Some(path) => ws.encryption_key_at(&path)?,
        None => ws.ensure_local_encryption_key(&signer)?.1,
    };
    if key.actor_id != signer.actor_id {
        return Err("Mismatched signing and encryption keys".into());
    }
    let get = |scope: &str| {
        pull()?
            .into_iter()
            .find(|l| l.certificate.scope == scope)
            .ok_or_else(|| "Private lens unavailable".to_string())
    };
    let lens = match args.action {
        Action::List => unreachable!(),
        Action::Create {
            draft,
            recipient,
            agent,
            ttl,
        } => {
            let mut recipients = vec![key.public_only()];
            let mut grants = std::collections::BTreeMap::new();
            for path in recipient {
                recipients.push(schema::read(&path)?);
            }
            for path in agent {
                let k: ActorEncryptionKeyPair = schema::read(&path)?;
                grants.insert(k.actor_id.clone(), ttl);
                recipients.push(k);
            }
            ws.create_private_lens(
                &tenant,
                &signer,
                &recipients,
                &grants,
                schema::read(&draft)?,
            )?
        }
        Action::Show { scope } => {
            let draft = get(&scope)?.open(&tenant, &key, &ws.keys)?;
            println!("{}", json!(draft));
            return Ok(());
        }
        Action::Checkout { scope, dir } => {
            return ws.checkout_private_lens(&tenant, &get(&scope)?, &key, &dir)
        }
        Action::Checkpoint { scope, dir } => {
            let mut lens = get(&scope)?;
            let manifest = ket_workspace::LocalLensManifest::load(&dir)?;
            if manifest.metadata.get("privateRevision").map(String::as_str) != Some(lens.tip()?) {
                return Err("Stale or unrelated private checkout".into());
            }
            let mut draft = lens.open(&tenant, &key, &ws.keys)?;
            for (file, data) in manifest.changes(&dir)? {
                let code =
                    String::from_utf8(data.ok_or("File deletion requires an explicit draft")?)
                        .map_err(|e| e.to_string())?;
                draft.changes.retain(|change| change["file"] != file);
                draft.changes.push(json!({"file":file,"code":code}));
            }
            ws.rebase_private_lens(&tenant, &mut lens, &signer, &key, Some(draft))?;
            remote::sync_private_lenses(url, &auth, Some(&lens))?;
            let mut manifest = manifest;
            manifest
                .metadata
                .insert("privateRevision".into(), lens.tip()?.into());
            manifest.save(&dir)?;
            println!("{}", json!({"scope":scope,"revision":lens.tip()?}));
            return Ok(());
        }
        Action::Rebase {
            scope,
            draft,
            expected,
        } => {
            let mut lens = get(&scope)?;
            if let Some(e) = expected {
                if lens.tip()? != e {
                    return Err("Stale private revision".into());
                }
            }
            ws.rebase_private_lens(
                &tenant,
                &mut lens,
                &signer,
                &key,
                draft.as_deref().map(schema::read).transpose()?,
            )?;
            lens
        }
        Action::Integrate {
            scope,
            expected,
            cosigner_key,
            no_squash,
        } => {
            let lens = get(&scope)?;
            if lens.tip()? != expected {
                return Err("Stale private revision".into());
            }
            let reviewer = cosigner_key
                .as_deref()
                .map(|p| ws.signer_at(p))
                .transpose()?;
            let ids = ws.declassify_private_lens(
                &tenant,
                &lens,
                &signer,
                &key,
                reviewer.as_ref(),
                !no_squash,
            )?;
            println!("{}", json!({"patchIds":ids}));
            return Ok(());
        }
    };
    remote::sync_private_lenses(url, &auth, Some(&lens))?;
    println!(
        "{}",
        json!({"scope":lens.certificate.scope,"revision":lens.tip()?})
    );
    Ok(())
}
