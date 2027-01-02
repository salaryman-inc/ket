mod custody;
use crate::cli_contract::{self, CliError};
use clap::Subcommand;
use ket_core::{infer_track_from_scope, SecretValueKind};
use ket_crypto::persistence::write_private;
use ket_crypto::{schema, ActorEncryptionKeyPair, ActorKeyPair};
use ket_workspace::{KetWorkspaceServer, McpProfile, SetSecretRequest};
use serde_json::json;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Subcommand)]
pub(super) enum SecretAction {
    /// Split the current scope key among registered custodians
    ConfigureRecovery(Box<custody::Configure>),
    /// Seal and sign a custodian share for a recovery operator
    ApproveRecovery(Box<custody::Approve>),
    /// Recover with distinct signed approvals and immediately rotate
    Recover(Box<custody::Recover>),
    /// Add a KMS or hardware recipient using a trusted local adapter
    GrantExternal(Box<custody::GrantExternal>),
    /// Remove a KMS or hardware recipient and rotate the epoch
    RevokeExternal(Box<custody::RevokeExternal>),
    /// Generate a principal ML-KEM-1024 encryption keypair bound by an ML-DSA-87 signing key
    Keygen {
        actor: String,
        #[arg(long)]
        signing_key: PathBuf,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        public_out: PathBuf,
    },
    /// Register an actor's ML-DSA-87-bound public ML-KEM-1024 key in the workspace keyring
    RegisterKey {
        public_key: PathBuf,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Encrypt and store a secret value (reads secret strictly from stdin/TTY, never argv)
    Set {
        scope: String,
        key: String,
        /// Target track (defaults to scope suffix, e.g. secrets/prod -> prod)
        #[arg(long)]
        track: Option<String>,
        /// Value validator type: string, url, int, bool, or secret
        #[arg(long = "type", default_value = "secret")]
        value_type: String,
        /// Tracks where this key is required (comma-separated)
        #[arg(long, value_delimiter = ',')]
        required_tracks: Vec<String>,
        /// Optional rotation TTL in seconds
        #[arg(long)]
        rotation_ttl: Option<u64>,
        /// Optional non-secret default value (forbidden for type=secret)
        #[arg(long)]
        default: Option<String>,
        /// Mark non-secret key as safe for client bundles (forbidden for type=secret)
        #[arg(long)]
        client_exposed: bool,
        /// Optional human-readable description
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        encryption_key: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
        /// Prompt interactively for the secret value when stdin is a TTY (automation should pipe stdin)
        #[arg(long)]
        interactive: bool,
    },
    /// Grant an enrolled actor access to a confidentiality scope
    Grant {
        scope: String,
        actor: String,
        #[arg(long)]
        public_encryption_key: Option<PathBuf>,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        encryption_key: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Revoke an actor from a scope, rotate its DEK, and flag exposed secrets as `NeedsRotation`
    Revoke {
        #[arg(long)]
        provider: Option<PathBuf>,
        scope: String,
        actor: String,
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Verify keyring/envelope integrity and report scopes and secrets needing rotation
    Audit {
        #[arg(long)]
        store: Option<PathBuf>,
    },
    /// Decrypt authorized track secrets strictly in memory and inject into a child command
    Run {
        #[arg(long, requires = "external_key", conflicts_with = "encryption_key")]
        provider: Option<PathBuf>,
        #[arg(long, requires = "provider")]
        external_key: Option<String>,
        #[arg(long, requires = "provider")]
        key_file: Option<PathBuf>,
        #[arg(long)]
        track: String,
        #[arg(long)]
        encryption_key: Option<PathBuf>,
        #[arg(long)]
        store: Option<PathBuf>,
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

fn open_workspace(store: Option<PathBuf>) -> Result<KetWorkspaceServer, String> {
    let root = super::daily::work_dir(store)?;
    if !root.join(".ket/config.json").is_file() {
        return Err("Run ket init first".into());
    }
    crate::service::fail_closed_if_service_enabled("secret", Some(&root), None)?;
    KetWorkspaceServer::new(root, None, McpProfile::Full)
}

fn read_signing_key(path: &Path) -> Result<ActorKeyPair, String> {
    let raw = fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    schema::decode(&raw).map_err(|e| format!("Invalid signing key {}: {e}", path.display()))
}

fn read_encryption_key(path: &Path) -> Result<ActorEncryptionKeyPair, String> {
    let raw = fs::read(path).map_err(|e| format!("Read {}: {e}", path.display()))?;
    schema::decode(&raw).map_err(|e| format!("Invalid encryption key {}: {e}", path.display()))
}

fn read_secret_from_stdin(
    key: &str,
    scope: &str,
    env: &str,
    interactive: bool,
) -> Result<Vec<u8>, String> {
    let stdin = io::stdin();
    let mut raw = String::new();
    if stdin.is_terminal() {
        if !interactive {
            return Err(CliError::interactive_required(
                "Refusing to wait for interactive secret input on a TTY without --interactive",
            )
            .with_next_step(format!(
                "Pipe the secret on stdin (e.g. `printf '%s' \"$SECRET\" | ket secret set {scope} {key}`) or pass `--interactive`."
            ))
            .into_tagged_string());
        }
        eprint!("Enter value for {key} ({scope} / {env}): ");
        io::stderr().flush().map_err(|e| e.to_string())?;
        stdin
            .lock()
            .read_line(&mut raw)
            .map_err(|e| format!("Failed to read secret from TTY: {e}"))?;
    } else {
        if interactive {
            cli_contract::require_interactive_tty(
                "secret input",
                &format!(
                    "Pipe the secret value directly on stdin without `--interactive`: `printf '%s' \"$SECRET\" | ket secret set {scope} {key}`."
                ),
            )?;
        }
        stdin
            .lock()
            .read_to_string(&mut raw)
            .map_err(|e| format!("Failed to read secret from stdin: {e}"))?;
    }
    while raw.ends_with('\n') || raw.ends_with('\r') {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(CliError::invalid_invocation(
            "No secret value provided on stdin (empty or closed input)",
        )
        .with_next_step(format!(
            "Pipe a non-empty value on stdin or run `ket secret set {scope} {key} --interactive` in a TTY."
        ))
        .into_tagged_string());
    }
    Ok(raw.into_bytes())
}

pub(super) fn run(action: SecretAction) -> Result<(), String> {
    match action {
        SecretAction::ConfigureRecovery(a) => custody::configure(&a),
        SecretAction::ApproveRecovery(a) => custody::approve(&a),
        SecretAction::Recover(a) => custody::recover(*a),
        SecretAction::GrantExternal(a) => custody::grant(*a),
        SecretAction::RevokeExternal(a) => custody::revoke(*a),
        SecretAction::Keygen {
            actor,
            signing_key,
            key,
            public_out,
        } => {
            let signing_kp = read_signing_key(&signing_key)?;
            if signing_kp.actor_id != actor {
                return Err(format!(
                    "Signing key belongs to '{}', not '{actor}'",
                    signing_kp.actor_id
                ));
            }
            let enc_kp = ActorEncryptionKeyPair::generate_bound(&signing_kp)?;
            let priv_bytes = serde_json::to_vec_pretty(&enc_kp).map_err(|e| e.to_string())?;
            let pub_bytes =
                serde_json::to_vec_pretty(&enc_kp.public_only()).map_err(|e| e.to_string())?;
            write_private(&key, &priv_bytes, false)?;
            write_private(&public_out, &pub_bytes, false)?;
            println!(
                "Generated ML-KEM-1024 keypair for {actor} (bound by ML-DSA-87). Private: {}, Public: {}",
                key.display(),
                public_out.display()
            );
            Ok(())
        }
        SecretAction::RegisterKey {
            public_key,
            key_file,
            store,
        } => {
            let mut ws = open_workspace(store)?;
            let signer = key_file.as_deref().map(read_signing_key).transpose()?;
            let pub_enc = read_encryption_key(&public_key)?;
            if pub_enc.decapsulation_key_b64.is_some() {
                return Err("Refusing to register a private ML-KEM-1024 key; pass --public-out".into());
            }
            let actor = pub_enc.actor_id.clone();
            ws.register_actor_encryption_key(&pub_enc, signer.as_ref())?;
            println!("Registered bound ML-KEM-1024 public key for {actor}");
            Ok(())
        }
        SecretAction::Set {
            scope,
            key,
            track,
            value_type,
            required_tracks,
            rotation_ttl,
            default,
            client_exposed,
            description,
            key_file,
            encryption_key,
            store,
            interactive,
        } => {
            let as_json = cli_contract::is_json();
            let track_name = track.unwrap_or_else(|| infer_track_from_scope(&scope));
            let value_kind = SecretValueKind::parse_kind(&value_type)?;
            let plaintext_value = read_secret_from_stdin(&key, &scope, &track_name, interactive)?;
            let mut ws = open_workspace(store)?;
            let signer = key_file.as_deref().map(read_signing_key).transpose()?;
            let enc_kp = encryption_key
                .as_deref()
                .map(|p| ws.encryption_key_at(p))
                .transpose()?;
            let report = ws.set_secret(
                SetSecretRequest {
                    scope_id: scope,
                    key_name: key,
                    env_name: track_name,
                    value_kind,
                    required_envs: required_tracks,
                    rotation_ttl_secs: rotation_ttl,
                    default_value: default,
                    client_exposed,
                    description,
                    plaintext_value,
                },
                signer.as_ref(),
                enc_kp.as_ref(),
            )?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Encrypted {} ({} / {}) under DEK_v{} -> {} ({})",
                    report.key_name,
                    report.scope_id,
                    report.env_name,
                    report.dek_epoch,
                    report.frontier,
                    report.patch_id
                );
            }
            Ok(())
        }
        SecretAction::Grant {
            scope,
            actor,
            public_encryption_key,
            key_file,
            encryption_key,
            store,
        } => {
            let as_json = cli_contract::is_json();
            let mut ws = open_workspace(store)?;
            let signer = key_file.as_deref().map(read_signing_key).transpose()?;
            let enc_kp = encryption_key
                .as_deref()
                .map(|p| ws.encryption_key_at(p))
                .transpose()?;
            let pub_enc = public_encryption_key
                .as_deref()
                .map(read_encryption_key)
                .transpose()?;
            let report = ws.grant_secret_scope(
                &scope,
                &actor,
                pub_enc,
                signer.as_ref(),
                enc_kp.as_ref(),
            )?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Granted {} access to {} (DEK_v{}, authorized=[{}])",
                    report.actor_id,
                    report.scope_id,
                    report.dek_epoch,
                    report.authorized_actors.join(", ")
                );
            }
            Ok(())
        }
        SecretAction::Revoke {
            provider,
            scope,
            actor,
            key_file,
            store,
        } => {
            let as_json = cli_contract::is_json();
            let mut ws = open_workspace(store)?;
            let signer = key_file.as_deref().map(read_signing_key).transpose()?;
            let report = ws.revoke_secret_scope_with_provider(
                &scope,
                &actor,
                signer.as_ref(),
                None,
                provider.map(custody::Adapter).as_ref().map(custody::Adapter::as_provider),
            )?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Revoked {} from {}: rotated DEK_v{} -> DEK_v{} (remaining=[{}])",
                    report.revoked_actor,
                    report.scope_id,
                    report.previous_epoch,
                    report.new_epoch,
                    report.remaining_actors.join(", ")
                );
                for item in &report.needs_rotation {
                    println!(
                        "  [{}] {} ({} / {}) DEK_v{} < DEK_v{}: {}",
                        item.status,
                        item.key_name,
                        item.scope_id,
                        item.env_name,
                        item.secret_dek_epoch,
                        item.current_scope_epoch,
                        item.reason
                    );
                }
            }
            Ok(())
        }
        SecretAction::Audit { store } => {
            let as_json = cli_contract::is_json();
            let ws = open_workspace(store)?;
            let report = ws.audit_secrets()?;
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "Secret audit: ok={} keyringVerified={} scopes={} secrets={} needsRotation={}",
                    report.ok,
                    report.keyring_verified,
                    report.scopes.len(),
                    report.secrets.len(),
                    report.needs_rotation.len()
                );
                for event in &report.lifecycle {
                    println!(
                        "  {:?} {} DEK_v{} signer={} subjects={:?}",
                        event.action, event.scope_id, event.epoch, event.signer, event.subjects
                    );
                }
                for scope in &report.scopes {
                    println!(
                        "  scope {} DEK_v{} authorized=[{}] revoked=[{}]",
                        scope.scope_id,
                        scope.current_epoch,
                        scope.authorized_actors.join(", "),
                        scope.revoked_actors.join(", ")
                    );
                }
                for secret in &report.secrets {
                    let rot = if secret.needs_rotation {
                        " NeedsRotation"
                    } else {
                        ""
                    };
                    println!(
                        "  secret {} type={} scope={} configured=[{}] missing=[{}]{rot}",
                        secret.key_name,
                        secret.value_kind.as_str(),
                        secret.scope_id,
                        secret.configured_envs.join(", "),
                        secret.missing_required_envs.join(", ")
                    );
                }
                for item in &report.needs_rotation {
                    println!(
                        "  [{}] {} ({} / {}): {}",
                        item.status, item.key_name, item.scope_id, item.env_name, item.reason
                    );
                }
                for err in &report.errors {
                    println!("  ERROR: {err}");
                }
            }
            if !report.ok {
                return Err(json!({ "errors": report.errors }).to_string());
            }
            Ok(())
        }
        SecretAction::Run {
            provider,
            external_key,
            key_file,
            track,
            encryption_key,
            store,
            command,
        } => {
            let (program, args) = command
                .split_first()
                .ok_or_else(|| "ket secret run requires a command after `--`".to_string())?;
            let mut ws = open_workspace(store)?;
            let decrypted = if let (Some(path), Some(id)) = (provider, external_key) {
                let signer = key_file
                    .as_deref()
                    .map_or_else(|| ws.local_signer(), read_signing_key)?;
                ws.decrypt_track_with_provider(&track, &id, &custody::Adapter(path), &signer)?
            } else {
                let enc_kp = encryption_key
                    .as_deref()
                    .map_or_else(|| ws.local_encryption_key(), |p| ws.encryption_key_at(p))?;
                ws.decrypt_track_secrets_in_memory(&track, &enc_kp)?
            };
            let status = Command::new(program)
                .args(args)
                .envs(&decrypted)
                .status()
                .map_err(|e| format!("Failed to spawn '{program}': {e}"))?;
            if !status.success() {
                let code = status.code().unwrap_or(1);
                std::process::exit(code);
            }
            Ok(())
        }
    }
}
