//! Local operator-selected adapter. No command paths or credentials come from the store.
use super::{
    json, open_workspace, read_encryption_key, read_signing_key, schema, write_private,
    ActorEncryptionKeyPair, ActorKeyPair, Command, KetWorkspaceServer, PathBuf,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ket_crypto::envelope::custody::{DekProvider, ExternalRecipient, RecoveryApproval};
use ket_crypto::ScopeDek;
use std::process::Stdio;

#[derive(clap::Args)]
pub(crate) struct Operator {
    scope: String,
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    encryption_key: Option<PathBuf>,
}

impl Operator {
    fn open(&self) -> Result<(KetWorkspaceServer, ActorKeyPair, ActorEncryptionKeyPair), String> {
        let ws = open_workspace(self.store.clone())?;
        let signer = self
            .key_file
            .as_deref()
            .map_or_else(|| ws.local_signer(), read_signing_key)?;
        let key = self
            .encryption_key
            .as_deref()
            .map_or_else(|| ws.local_encryption_key(), read_encryption_key)?;
        Ok((ws, signer, key))
    }
}

#[derive(clap::Args)]
pub(crate) struct Configure {
    #[command(flatten)]
    operator: Operator,
    #[arg(long)]
    threshold: u8,
    #[arg(long, required = true, value_delimiter = ',')]
    custodian: Vec<String>,
}

#[derive(clap::Args)]
pub(crate) struct Approve {
    #[command(flatten)]
    operator: Operator,
    #[arg(long)]
    target_public_key: PathBuf,
    #[arg(long)]
    out: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct Recover {
    #[command(flatten)]
    operator: Operator,
    #[arg(long, required = true)]
    approval: Vec<PathBuf>,
    #[arg(long)]
    provider: Option<PathBuf>,
}

#[derive(clap::Args)]
pub(crate) struct GrantExternal {
    #[command(flatten)]
    operator: Operator,
    /// JSON file with kind and keyId
    #[arg(long)]
    recipient: PathBuf,
    #[arg(long)]
    provider: PathBuf,
}

#[derive(clap::Args)]
pub(crate) struct RevokeExternal {
    scope: String,
    key_id: String,
    #[arg(long)]
    store: Option<PathBuf>,
    #[arg(long)]
    key_file: Option<PathBuf>,
    #[arg(long)]
    provider: Option<PathBuf>,
}

pub(crate) struct Adapter(pub PathBuf);

impl Adapter {
    pub(super) fn as_provider(&self) -> &dyn DekProvider {
        self
    }
    fn invoke(
        &self,
        operation: &str,
        recipient: &ExternalRecipient,
        aad: &[u8],
        input: &[u8],
    ) -> Result<Vec<u8>, String> {
        if !self.0.is_absolute() {
            return Err("Provider requires an absolute executable path".into());
        }
        let mut child = Command::new(&self.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "Provider unavailable")?;
        let request = json!({"version":1,"operation":operation,"recipient":recipient,"aad":B64.encode(aad),"input":B64.encode(input)});
        let sent = serde_json::to_writer(
            child.stdin.take().ok_or("Missing provider input")?,
            &request,
        );
        let output = child
            .wait_with_output()
            .map_err(|_| "Provider unavailable")?;
        if sent.is_err() || !output.status.success() {
            return Err("Provider failed".into());
        }
        B64.decode(output.stdout.trim_ascii())
            .map_err(|_| "Invalid provider response".into())
    }
}

impl DekProvider for Adapter {
    fn wrap(&self, r: &ExternalRecipient, aad: &[u8], key: &ScopeDek) -> Result<Vec<u8>, String> {
        self.invoke("wrap", r, aad, key.as_bytes())
    }
    fn unwrap(&self, r: &ExternalRecipient, aad: &[u8], input: &[u8]) -> Result<ScopeDek, String> {
        Ok(ScopeDek::from_bytes(
            self.invoke("unwrap", r, aad, input)?
                .try_into()
                .map_err(|_| "Invalid key length")?,
        ))
    }
}

pub(super) fn configure(args: &Configure) -> Result<(), String> {
    let (mut ws, signer, key) = args.operator.open()?;
    ws.configure_scope_recovery(
        &args.operator.scope,
        args.threshold,
        &args.custodian,
        &signer,
        &key,
    )
}

pub(super) fn approve(args: &Approve) -> Result<(), String> {
    let (ws, signer, key) = args.operator.open()?;
    let target = read_encryption_key(&args.target_public_key)?;
    if target.decapsulation_key_b64.is_some() {
        return Err("Provide only the target public key".into());
    }
    let receipt = ws.approve_scope_recovery(&args.operator.scope, &signer, &key, &target)?;
    write_private(
        &args.out,
        &serde_json::to_vec(&receipt).map_err(|e| e.to_string())?,
        false,
    )
}

pub(super) fn recover(args: Recover) -> Result<(), String> {
    let (mut ws, signer, key) = args.operator.open()?;
    let approvals = args
        .approval
        .iter()
        .map(|p| schema::read::<RecoveryApproval>(p))
        .collect::<Result<Vec<_>, _>>()?;
    let epoch = ws.recover_secret_scope(
        &args.operator.scope,
        &signer,
        &key,
        &approvals,
        args.provider
            .map(Adapter)
            .as_ref()
            .map(Adapter::as_provider),
    )?;
    println!(
        "Recovered {} and rotated to DEK_v{epoch}",
        args.operator.scope
    );
    Ok(())
}

pub(super) fn grant(args: GrantExternal) -> Result<(), String> {
    let (mut ws, signer, key) = args.operator.open()?;
    ws.grant_external_recipient(
        &args.operator.scope,
        schema::read(&args.recipient)?,
        &Adapter(args.provider),
        &signer,
        &key,
    )
}

pub(super) fn revoke(args: RevokeExternal) -> Result<(), String> {
    let mut ws = open_workspace(args.store)?;
    let signer = args
        .key_file
        .as_deref()
        .map_or_else(|| ws.local_signer(), read_signing_key)?;
    let epoch = ws.revoke_external_recipient(
        &args.scope,
        &args.key_id,
        args.provider
            .map(Adapter)
            .as_ref()
            .map(Adapter::as_provider),
        &signer,
    )?;
    println!("Revoked external recipient and rotated to DEK_v{epoch}");
    Ok(())
}
