//! Shared replay protection, writer exclusion and ordered per-repository event delivery.

use crate::{storage::StorageError, tenant::RepoSseEvent, PostgresSqlBackend};
use std::collections::BTreeMap;

/// Implementations must serialize sequence allocation with publication and retain scope metadata.
pub trait Coordination: Send + Sync {
    fn claim(&self, principal: &str, nonce: &str, expiry: u64) -> Result<bool, StorageError>;
    fn lock(&self, resource: &str) -> Result<Box<dyn Send>, StorageError>;
    fn publish(&self, item: &mut RepoSseEvent, capacity: usize) -> Result<(), StorageError>;
    fn after(&self, ns: &str, seq: u64) -> Result<Vec<RepoSseEvent>, StorageError>;
    fn pack_revision(&self, ns: &str, advance: bool) -> Result<i64, StorageError>;
    fn pin(&self, ns: &str, keys: &[String], expiry: u64) -> Result<(), StorageError>;
    fn leases(&self, ns: &str) -> Result<BTreeMap<String, u64>, StorageError>;
}

pub(crate) const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS ket_nonces (principal text, nonce text, expiry bigint NOT NULL, PRIMARY KEY(principal,nonce));
CREATE INDEX IF NOT EXISTS ket_nonce_expiry ON ket_nonces(expiry);
CREATE TABLE IF NOT EXISTS ket_event_heads (ns text PRIMARY KEY, seq bigint NOT NULL);
CREATE TABLE IF NOT EXISTS ket_events (ns text, seq bigint, payload text NOT NULL, PRIMARY KEY(ns,seq));
CREATE TABLE IF NOT EXISTS ket_pack_versions (ns text PRIMARY KEY, revision bigint NOT NULL);
CREATE TABLE IF NOT EXISTS ket_pins (ns text, object_key text, expiry bigint NOT NULL, PRIMARY KEY(ns,object_key));";

impl From<postgres::Error> for StorageError {
    fn from(e: postgres::Error) -> Self {
        Self::Io(format!("PostgreSQL coordination: {e}"))
    }
}

impl Coordination for PostgresSqlBackend {
    fn claim(&self, principal: &str, nonce: &str, expiry: u64) -> Result<bool, StorageError> {
        self.with_client(|client| {
            let mut tx = client.transaction()?;
            tx.execute(
                "DELETE FROM ket_nonces WHERE expiry < extract(epoch from now())::bigint - 1",
                &[],
            )?;
            let inserted = tx.execute(
                "INSERT INTO ket_nonces VALUES ($1,$2,$3) ON CONFLICT DO NOTHING",
                &[&principal, &nonce, &(expiry as i64)],
            )?;
            tx.commit()?;
            Ok(inserted == 1)
        })
    }

    /// The dedicated session holds a transaction-level lock across metadata and object I/O.
    /// Dropping the guard closes the session, rolling back this lock-only transaction.
    fn lock(&self, resource: &str) -> Result<Box<dyn Send>, StorageError> {
        let mut connection = self.session()?;
        connection.batch_execute("BEGIN")?;
        connection.query_one(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 175))",
            &[&resource],
        )?;
        Ok(Box::new(connection))
    }

    fn publish(&self, item: &mut RepoSseEvent, capacity: usize) -> Result<(), StorageError> {
        self.with_client(|client| {
            let ns = &item.event.tenant;
            let mut tx = client.transaction()?;
            let seq: i64 = tx
                .query_one(
                    "INSERT INTO ket_event_heads VALUES ($1,1)
                 ON CONFLICT(ns) DO UPDATE SET seq=ket_event_heads.seq+1 RETURNING seq",
                    &[ns],
                )?
                .get(0);
            item.event.seq = seq as u64;
            let payload =
                serde_json::to_string(item).map_err(|e| StorageError::Codec(e.to_string()))?;
            let created_at = item.event.timestamp_unix_secs as i64;
            tx.execute(
                "INSERT INTO ket_event_outbox (ns,seq,event_id,created_at,payload_json) VALUES ($1,$2,$3,$4,$5)",
                &[ns, &seq, &item.event.event_id, &created_at, &payload],
            )?;
            let cutoff = seq.saturating_sub(i64::try_from(capacity.max(1)).unwrap_or(i64::MAX));
            tx.execute(
                "DELETE FROM ket_event_outbox WHERE ns=$1 AND seq <= $2",
                &[ns, &cutoff],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    fn after(&self, ns: &str, seq: u64) -> Result<Vec<RepoSseEvent>, StorageError> {
        self.with_client(|client| {
            client
                .query(
                    "SELECT seq,payload_json FROM ket_event_outbox WHERE ns=$1 AND seq>$2 ORDER BY seq",
                    &[&ns, &(seq as i64)],
                )?
                .into_iter()
                .map(|row| {
                    let event: RepoSseEvent = serde_json::from_str(row.get(1))
                        .map_err(|e| StorageError::Codec(e.to_string()))?;
                    if event.event.tenant != ns || event.event.seq != row.get::<_, i64>(0) as u64 {
                        return Err(StorageError::Codec("invalid shared event".into()));
                    }
                    Ok(event)
                })
                .collect()
        })
    }

    fn pack_revision(&self, ns: &str, advance: bool) -> Result<i64, StorageError> {
        self.with_client(|client| {
            if advance {
                let row = client.query_one(
                    "INSERT INTO ket_pack_versions VALUES ($1,1)
                     ON CONFLICT(ns) DO UPDATE SET revision=ket_pack_versions.revision+1
                     RETURNING revision",
                    &[&ns],
                )?;
                Ok(row.get(0))
            } else {
                let current = client
                    .query_opt("SELECT revision FROM ket_pack_versions WHERE ns=$1", &[&ns])?;
                Ok(current.map_or(0, |r| r.get(0)))
            }
        })
    }

    fn pin(&self, ns: &str, keys: &[String], expiry: u64) -> Result<(), StorageError> {
        self.with_client(|client| {
            client.execute(
                "INSERT INTO ket_pins SELECT $1,unnest($2::text[]),$3
                 ON CONFLICT(ns,object_key) DO UPDATE SET expiry=GREATEST(ket_pins.expiry,excluded.expiry)",
                &[&ns,&keys,&(expiry as i64)],
            )?;
            Ok(())
        })
    }

    fn leases(&self, ns: &str) -> Result<BTreeMap<String, u64>, StorageError> {
        self.with_client(|client| {
            client.execute(
                "DELETE FROM ket_pins WHERE ns=$1 AND expiry < extract(epoch from now())::bigint - 1",
                &[&ns],
            )?;
            let rows = client.query("SELECT object_key,expiry FROM ket_pins WHERE ns=$1", &[&ns])?;
            Ok(rows.into_iter()
                .map(|row| (row.get(0), row.get::<_, i64>(1) as u64))
                .collect())
        })
    }
}
