//! Production SQLite (WAL) and PostgreSQL [`SqlTableBackend`] implementations,
//! database URL router, and `LocalJsonMetadataStore` -> SQL migration utilities.

use crate::storage::{
    sql_like_prefix_pattern, LocalJsonMetadataStore, MetadataStore, SqlTableBackend, SqlWriteOp,
    StorageError, StructuredSqlMetadataStore,
};
use rusqlite::{params, Connection, TransactionBehavior};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CURRENT_SCHEMA_VERSION: i64 = 1;
const POSTGRES_MIGRATION_LOCK_KEY: i64 = 7_382_910_451;

const ALLOWED_TABLES: &[&str] = &[
    "orgs",
    "repos",
    "crl_state",
    "audit_index",
    "tenant_tokens",
    "delegated_certs",
];

fn validate_sql_table(table: &str) -> Result<&'static str, StorageError> {
    ALLOWED_TABLES
        .iter()
        .copied()
        .find(|allowed| *allowed == table)
        .ok_or_else(|| StorageError::InvalidIdentifier(format!("unsupported SQL metadata table '{table}'")))
}

fn unix_now_i64() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Durable SQLite [`SqlTableBackend`] configured in WAL mode with `BEGIN IMMEDIATE`
/// transactional CAS semantics for single-node VPS / self-hosted deployments.
pub struct SqliteSqlBackend {
    path: String,
    conn: Mutex<Connection>,
}

impl fmt::Debug for SqliteSqlBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteSqlBackend")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl SqliteSqlBackend {
    /// Open or create a durable SQLite database file at `path`, enabling WAL mode and
    /// applying versioned schema migrations automatically.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| StorageError::Io(e.to_string()))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| StorageError::Io(format!("sqlite open: {e}")))?;
        Self::initialize_connection(&conn, true)?;
        Ok(Self {
            path: path.display().to_string(),
            conn: Mutex::new(conn),
        })
    }

    /// Open an isolated in-memory SQLite database for tests.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn =
            Connection::open_in_memory().map_err(|e| StorageError::Io(format!("sqlite memory: {e}")))?;
        Self::initialize_connection(&conn, false)?;
        Ok(Self {
            path: ":memory:".to_string(),
            conn: Mutex::new(conn),
        })
    }

    /// Return the applied schema migration version recorded in `ket_schema_migrations`.
    pub fn schema_version(&self) -> Result<i64, StorageError> {
        let guard = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM ket_schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| StorageError::Io(format!("sqlite schema_version: {e}")))
    }

    fn initialize_connection(conn: &Connection, enable_wal: bool) -> Result<(), StorageError> {
        conn.busy_timeout(Duration::from_secs(10))
            .map_err(|e| StorageError::Io(format!("sqlite busy_timeout: {e}")))?;
        if enable_wal {
            conn.pragma_update(None, "journal_mode", "WAL")
                .map_err(|e| StorageError::Io(format!("sqlite WAL pragma: {e}")))?;
            conn.pragma_update(None, "synchronous", "FULL")
                .map_err(|e| StorageError::Io(format!("sqlite synchronous pragma: {e}")))?;
        }
        conn.pragma_update(None, "foreign_keys", "ON")
            .map_err(|e| StorageError::Io(format!("sqlite foreign_keys pragma: {e}")))?;

        let tx = conn
            .unchecked_transaction()
            .map_err(|e| StorageError::Io(format!("sqlite migration tx: {e}")))?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS ket_schema_migrations (
                version INTEGER PRIMARY KEY NOT NULL,
                applied_at INTEGER NOT NULL
            );",
        )
        .map_err(|e| StorageError::Io(format!("sqlite create migrations table: {e}")))?;

        let current: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(version), 0) FROM ket_schema_migrations",
                [],
                |row| row.get(0),
            )
            .map_err(|e| StorageError::Io(format!("sqlite read migration version: {e}")))?;

        if current < 1 {
            for table in ALLOWED_TABLES {
                let ddl = format!(
                    "CREATE TABLE IF NOT EXISTS {table} (
                        pk TEXT PRIMARY KEY NOT NULL,
                        payload_json TEXT NOT NULL
                    );"
                );
                tx.execute_batch(&ddl)
                    .map_err(|e| StorageError::Io(format!("sqlite create table {table}: {e}")))?;
            }
            tx.execute(
                "INSERT OR IGNORE INTO ket_schema_migrations (version, applied_at) VALUES (?1, ?2)",
                params![CURRENT_SCHEMA_VERSION, unix_now_i64()],
            )
            .map_err(|e| StorageError::Io(format!("sqlite record migration v1: {e}")))?;
        }
        tx.commit()
            .map_err(|e| StorageError::Io(format!("sqlite commit migration: {e}")))?;
        Ok(())
    }
}

impl SqlTableBackend for SqliteSqlBackend {
    fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError> {
        let table = validate_sql_table(table)?;
        let guard = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sql = format!(
            "INSERT INTO {table} (pk, payload_json) VALUES (?1, ?2) \
             ON CONFLICT(pk) DO UPDATE SET payload_json = excluded.payload_json"
        );
        guard
            .execute(&sql, params![pk, payload_json])
            .map_err(|e| StorageError::Io(format!("sqlite upsert {table}: {e}")))?;
        Ok(())
    }

    fn execute_transaction(&self, ops: &[SqlWriteOp]) -> Result<(), StorageError> {
        let mut guard = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tx = guard
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| StorageError::Io(format!("sqlite begin immediate: {e}")))?;
        for op in ops {
            match op {
                SqlWriteOp::InsertIfAbsent {
                    table,
                    pk,
                    payload_json,
                } => {
                    let table = validate_sql_table(table)?;
                    let sql = format!(
                        "INSERT OR IGNORE INTO {table} (pk, payload_json) VALUES (?1, ?2)"
                    );
                    let changed = tx
                        .execute(&sql, params![pk, payload_json])
                        .map_err(|e| StorageError::Io(format!("sqlite insert {table}: {e}")))?;
                    if changed == 0 {
                        return Err(StorageError::Conflict(format!(
                            "row '{pk}' already exists in table '{table}'"
                        )));
                    }
                }
                SqlWriteOp::CompareAndSwap {
                    table,
                    pk,
                    expected_payload_json,
                    new_payload_json,
                } => {
                    let table = validate_sql_table(table)?;
                    let changed = if let Some(expected) = expected_payload_json {
                        let sql = format!(
                            "UPDATE {table} SET payload_json = ?1 WHERE pk = ?2 AND payload_json = ?3"
                        );
                        tx.execute(&sql, params![new_payload_json, pk, expected])
                            .map_err(|e| StorageError::Io(format!("sqlite cas {table}: {e}")))?
                    } else {
                        let sql = format!(
                            "INSERT OR IGNORE INTO {table} (pk, payload_json) VALUES (?1, ?2)"
                        );
                        tx.execute(&sql, params![pk, new_payload_json])
                            .map_err(|e| StorageError::Io(format!("sqlite cas insert {table}: {e}")))?
                    };
                    if changed == 0 {
                        return Err(StorageError::Conflict(format!(
                            "compare-and-swap conflict on '{table}.{pk}'"
                        )));
                    }
                }
                SqlWriteOp::Upsert {
                    table,
                    pk,
                    payload_json,
                } => {
                    let table = validate_sql_table(table)?;
                    let sql = format!(
                        "INSERT INTO {table} (pk, payload_json) VALUES (?1, ?2) \
                         ON CONFLICT(pk) DO UPDATE SET payload_json = excluded.payload_json"
                    );
                    tx.execute(&sql, params![pk, payload_json])
                        .map_err(|e| StorageError::Io(format!("sqlite tx upsert {table}: {e}")))?;
                }
            }
        }
        tx.commit()
            .map_err(|e| StorageError::Io(format!("sqlite commit tx: {e}")))?;
        Ok(())
    }

    fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError> {
        let table = validate_sql_table(table)?;
        let guard = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sql = format!("SELECT payload_json FROM {table} WHERE pk = ?1");
        let mut stmt = guard
            .prepare(&sql)
            .map_err(|e| StorageError::Io(format!("sqlite prepare select {table}: {e}")))?;
        let mut rows = stmt
            .query(params![pk])
            .map_err(|e| StorageError::Io(format!("sqlite query select {table}: {e}")))?;
        match rows
            .next()
            .map_err(|e| StorageError::Io(format!("sqlite next row {table}: {e}")))?
        {
            Some(row) => {
                let payload: String = row
                    .get(0)
                    .map_err(|e| StorageError::Io(format!("sqlite get payload {table}: {e}")))?;
                Ok(Some(payload))
            }
            None => Ok(None),
        }
    }

    fn select_rows_by_prefix(
        &self,
        table: &str,
        pk_prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError> {
        let table = validate_sql_table(table)?;
        let pattern = sql_like_prefix_pattern(pk_prefix);
        let guard = self
            .conn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sql = format!(
            "SELECT pk, payload_json FROM {table} WHERE pk LIKE ?1 ESCAPE '\\' ORDER BY pk ASC"
        );
        let mut stmt = guard
            .prepare(&sql)
            .map_err(|e| StorageError::Io(format!("sqlite prepare prefix {table}: {e}")))?;
        let rows = stmt
            .query_map(params![pattern], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|e| StorageError::Io(format!("sqlite query prefix {table}: {e}")))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| StorageError::Io(format!("sqlite read prefix {table}: {e}")))?);
        }
        Ok(out)
    }
}

/// Multi-replica-safe PostgreSQL [`SqlTableBackend`] using transactional row-level CAS
/// and advisory-locked versioned schema migrations.
pub struct PostgresSqlBackend {
    config: postgres::Config,
    tls: tokio_postgres_rustls::MakeRustlsConnect,
    client: Mutex<postgres::Client>,
}

impl fmt::Debug for PostgresSqlBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PostgresSqlBackend").finish_non_exhaustive()
    }
}

impl PostgresSqlBackend {
    /// Connect to a PostgreSQL database URL (`postgres://...` / `postgresql://...`) and run
    /// advisory-locked versioned schema migrations.
    pub fn connect(database_url: &str) -> Result<Self, StorageError> {
        let config = database_url
            .parse::<postgres::Config>()
            .map_err(|_| StorageError::Io("Invalid PostgreSQL URL".into()))?;
        Self::connect_config(
            config,
            std::env::var_os("KET_SERVER_DB_CA_FILE")
                .map(PathBuf::from)
                .as_deref(),
        )
    }

    /// Share verified TLS settings across migrations, reconnects and coordination sessions.
    pub fn connect_config(
        mut config: postgres::Config,
        ca: Option<&Path>,
    ) -> Result<Self, StorageError> {
        use postgres::config::SslMode;
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        use tokio_postgres_rustls::MakeRustlsConnect;
        let roots = if let Some(path) = ca {
            if config.get_ssl_mode() == SslMode::Disable {
                return Err(StorageError::Io(
                    "Cannot disable TLS with a configured CA".into(),
                ));
            }
            let mut roots = rustls::RootCertStore::empty();
            let pem =
                fs::read(path).map_err(|e| StorageError::Io(format!("Read PostgreSQL CA: {e}")))?;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                roots
                    .add(cert.map_err(|_| StorageError::Io("Invalid PostgreSQL CA PEM".into()))?)
                    .map_err(|_| StorageError::Io("Invalid PostgreSQL CA certificate".into()))?;
            }
            if roots.is_empty() {
                return Err(StorageError::Io("Empty PostgreSQL CA bundle".into()));
            }
            roots
        } else {
            rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            }
        };
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let tls = MakeRustlsConnect::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| StorageError::Io(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        if config.get_ssl_mode() != SslMode::Disable {
            config.ssl_mode(SslMode::Require);
        }
        let mut client = config.connect(tls.clone())?;
        Self::run_migrations(&mut client)?;
        Ok(Self {
            config,
            tls,
            client: Mutex::new(client),
        })
    }

    /// Open a dedicated session under the same authenticated transport policy.
    pub fn session(&self) -> Result<postgres::Client, StorageError> {
        Ok(self.config.connect(self.tls.clone())?)
    }

    fn run_migrations(client: &mut postgres::Client) -> Result<(), StorageError> {
        let mut tx = client
            .transaction()
            .map_err(|e| StorageError::Io(format!("postgres migration tx: {e}")))?;
        tx.execute(
            "SELECT pg_advisory_xact_lock($1)",
            &[&POSTGRES_MIGRATION_LOCK_KEY],
        )
        .map_err(|e| StorageError::Io(format!("postgres advisory lock: {e}")))?;
        tx.batch_execute(
            "CREATE TABLE IF NOT EXISTS ket_schema_migrations (
                version BIGINT PRIMARY KEY NOT NULL,
                applied_at BIGINT NOT NULL
            );",
        )
        .map_err(|e| StorageError::Io(format!("postgres create migrations table: {e}")))?;
        let current: i64 = tx
            .query_one(
                "SELECT COALESCE(MAX(version), 0) FROM ket_schema_migrations",
                &[],
            )
            .map_err(|e| StorageError::Io(format!("postgres read schema version: {e}")))?
            .get(0);
        if current < 1 {
            for table in ALLOWED_TABLES {
                let ddl = format!(
                    "CREATE TABLE IF NOT EXISTS {table} (
                        pk TEXT PRIMARY KEY NOT NULL,
                        payload_json TEXT NOT NULL
                    );"
                );
                tx.batch_execute(&ddl)
                    .map_err(|e| StorageError::Io(format!("postgres create table {table}: {e}")))?;
            }
            tx.execute(
                "INSERT INTO ket_schema_migrations (version, applied_at) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING",
                &[&CURRENT_SCHEMA_VERSION, &unix_now_i64()],
            )
            .map_err(|e| StorageError::Io(format!("postgres record migration v1: {e}")))?;
        }
        tx.batch_execute(crate::coordination::SCHEMA)?;
        tx.commit()
            .map_err(|e| StorageError::Io(format!("postgres commit migration: {e}")))?;
        Ok(())
    }

    pub(crate) fn with_client<T>(
        &self,
        f: impl FnOnce(&mut postgres::Client) -> Result<T, StorageError>,
    ) -> Result<T, StorageError> {
        let mut guard = self
            .client
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.is_closed() {
            *guard = self.session()?;
        }
        f(&mut guard)
    }

    /// Return the applied schema migration version recorded in `ket_schema_migrations`.
    pub fn schema_version(&self) -> Result<i64, StorageError> {
        self.with_client(|client| {
            let row = client
                .query_one(
                    "SELECT COALESCE(MAX(version), 0) FROM ket_schema_migrations",
                    &[],
                )
                .map_err(|e| StorageError::Io(format!("postgres schema_version: {e}")))?;
            Ok(row.get(0))
        })
    }
}

impl SqlTableBackend for PostgresSqlBackend {
    fn coordination(&self) -> Option<&dyn crate::coordination::Coordination> {
        Some(self)
    }

    fn upsert_row(&self, table: &str, pk: &str, payload_json: &str) -> Result<(), StorageError> {
        let table = validate_sql_table(table)?;
        self.with_client(|client| {
            let sql = format!(
                "INSERT INTO {table} (pk, payload_json) VALUES ($1, $2) \
                 ON CONFLICT (pk) DO UPDATE SET payload_json = EXCLUDED.payload_json"
            );
            client
                .execute(&sql, &[&pk, &payload_json])
                .map_err(|e| StorageError::Io(format!("postgres upsert {table}: {e}")))?;
            Ok(())
        })
    }

    fn execute_transaction(&self, ops: &[SqlWriteOp]) -> Result<(), StorageError> {
        self.with_client(|client| {
            let mut tx = client
                .transaction()
                .map_err(|e| StorageError::Io(format!("postgres begin tx: {e}")))?;
            for op in ops {
                match op {
                    SqlWriteOp::InsertIfAbsent {
                        table,
                        pk,
                        payload_json,
                    } => {
                        let table = validate_sql_table(table)?;
                        let sql = format!(
                            "INSERT INTO {table} (pk, payload_json) VALUES ($1, $2) ON CONFLICT (pk) DO NOTHING"
                        );
                        let changed = tx
                            .execute(&sql, &[pk, payload_json])
                            .map_err(|e| StorageError::Io(format!("postgres insert {table}: {e}")))?;
                        if changed == 0 {
                            return Err(StorageError::Conflict(format!(
                                "row '{pk}' already exists in table '{table}'"
                            )));
                        }
                    }
                    SqlWriteOp::CompareAndSwap {
                        table,
                        pk,
                        expected_payload_json,
                        new_payload_json,
                    } => {
                        let table = validate_sql_table(table)?;
                        let changed = if let Some(expected) = expected_payload_json {
                            let sql = format!(
                                "UPDATE {table} SET payload_json = $1 WHERE pk = $2 AND payload_json = $3"
                            );
                            tx.execute(&sql, &[new_payload_json, pk, expected])
                                .map_err(|e| StorageError::Io(format!("postgres cas {table}: {e}")))?
                        } else {
                            let sql = format!(
                                "INSERT INTO {table} (pk, payload_json) VALUES ($1, $2) ON CONFLICT (pk) DO NOTHING"
                            );
                            tx.execute(&sql, &[pk, new_payload_json]).map_err(|e| {
                                StorageError::Io(format!("postgres cas insert {table}: {e}"))
                            })?
                        };
                        if changed == 0 {
                            return Err(StorageError::Conflict(format!(
                                "compare-and-swap conflict on '{table}.{pk}'"
                            )));
                        }
                    }
                    SqlWriteOp::Upsert {
                        table,
                        pk,
                        payload_json,
                    } => {
                        let table = validate_sql_table(table)?;
                        let sql = format!(
                            "INSERT INTO {table} (pk, payload_json) VALUES ($1, $2) \
                             ON CONFLICT (pk) DO UPDATE SET payload_json = EXCLUDED.payload_json"
                        );
                        tx.execute(&sql, &[pk, payload_json])
                            .map_err(|e| StorageError::Io(format!("postgres tx upsert {table}: {e}")))?;
                    }
                }
            }
            tx.commit()
                .map_err(|e| StorageError::Io(format!("postgres commit tx: {e}")))?;
            Ok(())
        })
    }

    fn select_row(&self, table: &str, pk: &str) -> Result<Option<String>, StorageError> {
        let table = validate_sql_table(table)?;
        self.with_client(|client| {
            let sql = format!("SELECT payload_json FROM {table} WHERE pk = $1");
            let row = client
                .query_opt(&sql, &[&pk])
                .map_err(|e| StorageError::Io(format!("postgres select {table}: {e}")))?;
            Ok(row.map(|r| r.get(0)))
        })
    }

    fn select_rows_by_prefix(
        &self,
        table: &str,
        pk_prefix: &str,
    ) -> Result<Vec<(String, String)>, StorageError> {
        let table = validate_sql_table(table)?;
        let pattern = sql_like_prefix_pattern(pk_prefix);
        self.with_client(|client| {
            let sql = format!(
                "SELECT pk, payload_json FROM {table} WHERE pk LIKE $1 ESCAPE '\\' ORDER BY pk ASC"
            );
            let rows = client
                .query(&sql, &[&pattern])
                .map_err(|e| StorageError::Io(format!("postgres select prefix {table}: {e}")))?;
            Ok(rows
                .into_iter()
                .map(|r| (r.get::<_, String>(0), r.get::<_, String>(1)))
                .collect())
        })
    }
}

/// Redact credentials from a database URL before logging or printing.
pub fn redact_database_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest = &url[scheme_end + 3..];
    let Some(at_idx) = rest.find('@') else {
        return url.to_string();
    };
    format!("{}://***@{}", &url[..scheme_end], &rest[at_idx + 1..])
}

/// Open a [`MetadataStore`] from a `--database-url` specification:
/// - `sqlite://:memory:` or `sqlite::memory:` -> in-memory SQLite
/// - `sqlite:///abs/path.db` or `sqlite://rel/path.db` -> WAL-mode SQLite file
/// - `postgres://...` or `postgresql://...` -> PostgreSQL backend
pub fn open_metadata_store_from_url(
    database_url: &str,
) -> Result<Arc<dyn MetadataStore>, StorageError> {
    let trimmed = database_url.trim();
    if trimmed == "sqlite::memory:" || trimmed == "sqlite://:memory:" {
        let backend = SqliteSqlBackend::open_in_memory()?;
        return Ok(Arc::new(StructuredSqlMetadataStore::new(backend)));
    }
    if let Some(rest) = trimmed.strip_prefix("sqlite://") {
        let path = if rest.is_empty() {
            return Err(StorageError::InvalidIdentifier(
                "sqlite:// URL must include a database file path".into(),
            ));
        } else {
            PathBuf::from(rest)
        };
        let backend = SqliteSqlBackend::open(path)?;
        return Ok(Arc::new(StructuredSqlMetadataStore::new(backend)));
    }
    if let Some(rest) = trimmed.strip_prefix("sqlite:") {
        if rest.is_empty() {
            return Err(StorageError::InvalidIdentifier(
                "sqlite: URL must include a database file path".into(),
            ));
        }
        let backend = SqliteSqlBackend::open(PathBuf::from(rest))?;
        return Ok(Arc::new(StructuredSqlMetadataStore::new(backend)));
    }
    if trimmed.starts_with("postgres://") || trimmed.starts_with("postgresql://") {
        let backend = PostgresSqlBackend::connect(trimmed)?;
        return Ok(Arc::new(StructuredSqlMetadataStore::new(backend)));
    }
    Err(StorageError::InvalidIdentifier(format!(
        "Unsupported database URL scheme '{}'; expected sqlite:// or postgres://",
        redact_database_url(trimmed)
    )))
}

/// Summary report returned by [`migrate_metadata_store`] and [`migrate_json_dir_to_metadata_store`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MetadataMigrationReport {
    pub orgs: usize,
    pub repos: usize,
    pub audit_entries: usize,
    pub tenant_tokens: usize,
    pub delegated_certs: usize,
    pub crl_migrated: bool,
}

/// Idempotently copy all organizations, repositories, audit indices, tenant tokens,
/// delegated certificates, and latest CRL from `source` into `target`.
pub fn migrate_metadata_store(
    source: &dyn MetadataStore,
    target: &dyn MetadataStore,
) -> Result<MetadataMigrationReport, StorageError> {
    let mut report = MetadataMigrationReport::default();

    let orgs = source.list_orgs()?;
    for org in &orgs {
        target.upsert_org(org.clone())?;
        report.orgs += 1;
        let repos = source.list_repos(&org.org_id)?;
        for repo in repos {
            let repo_name = repo.repo.clone();
            if target.get_repo(&org.org_id, &repo_name)?.is_none() {
                target.create_repo_if_absent(repo)?;
            } else {
                target.upsert_repo(repo)?;
            }
            report.repos += 1;

            let audits = source.list_audit_entries(&org.org_id, &repo_name)?;
            if !audits.is_empty() {
                report.audit_entries += audits.len();
                target.append_audit_entries(audits)?;
            }

            let tokens = source.list_tenant_tokens(&org.org_id, &repo_name)?;
            for tok in tokens {
                target.register_tenant_token(tok)?;
                report.tenant_tokens += 1;
            }
        }
    }

    for cert in source.load_delegated_certs()? {
        target.save_delegated_cert(cert)?;
        report.delegated_certs += 1;
    }

    if let Some(crl) = source.load_crl()? {
        target.save_crl(crl)?;
        report.crl_migrated = true;
    }

    Ok(report)
}

/// Migrate an existing sharded/legacy [`LocalJsonMetadataStore`] directory into `target`.
pub fn migrate_json_dir_to_metadata_store(
    json_meta_dir: impl AsRef<Path>,
    target: &dyn MetadataStore,
) -> Result<MetadataMigrationReport, StorageError> {
    let source = LocalJsonMetadataStore::open(json_meta_dir)?;
    migrate_metadata_store(&source, target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{AuditIndexEntry, OrgRecord, RepoRecord, SyncCommit, TenantTokenRecord};
    use ket_core::{SemanticGraph, TrackManager};
    use ket_crypto::{CapabilityPolicy, OrgCapabilityPolicy, RepoCapabilityOverride};
    use tempfile::tempdir;

    fn sample_repo(org: &str, repo: &str) -> RepoRecord {
        let track_state = TrackManager::new(SemanticGraph::default()).export_persisted_state();
        serde_json::from_value(serde_json::json!({
            "org": org,
            "repo": repo,
            "version": 0,
            "repoOverride": RepoCapabilityOverride::default(),
            "latestFrontier": "F0",
            "auditEntryCount": 0,
            "trackState": track_state,
            "createdAt": 1_700_000_000u64,
        }))
        .unwrap()
    }

    #[test]
    fn sqlite_wal_backend_enforces_migrations_like_escaping_and_atomic_cas() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("meta.sqlite");
        let backend = SqliteSqlBackend::open(&db_path).unwrap();
        assert_eq!(backend.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
        let store = StructuredSqlMetadataStore::new(backend);

        let org_a = OrgRecord {
            org_id: "acme_prod".to_string(),
            display_name: "Acme Underscore".to_string(),
            policy: OrgCapabilityPolicy::new("acme_prod", CapabilityPolicy::default()),
            retention_policy: crate::storage::RetentionQuotaPolicy::default(),
            created_at: 100,
        };
        let org_b = OrgRecord {
            org_id: "acmexprod".to_string(),
            display_name: "Acme X".to_string(),
            policy: OrgCapabilityPolicy::new("acmexprod", CapabilityPolicy::default()),
            retention_policy: crate::storage::RetentionQuotaPolicy::default(),
            created_at: 101,
        };
        store.upsert_org(org_a).unwrap();
        store.upsert_org(org_b).unwrap();
        assert!(store.create_repo_if_absent(sample_repo("acme_prod", "app")).unwrap());
        assert!(!store.create_repo_if_absent(sample_repo("acme_prod", "app")).unwrap());
        assert!(store.create_repo_if_absent(sample_repo("acmexprod", "app")).unwrap());
        assert_eq!(store.list_repos("acme_prod").unwrap().len(), 1);
        assert_eq!(store.list_repos("acmexprod").unwrap().len(), 1);

        let mut r1 = store.get_repo("acme_prod", "app").unwrap().unwrap();
        r1.latest_frontier = Some("F1".to_string());
        let committed = store
            .commit_sync_atomic(SyncCommit {
                expected_version: 0,
                expected_head_manifest: None,
                updated_repo: r1.clone(),
                new_audit_entries: vec![AuditIndexEntry {
                    org: "acme_prod".to_string(),
                    repo: "app".to_string(),
                    index: 0,
                    patch_id: "p_1".to_string(),
                    author: "alice".to_string(),
                    entry_hash: "h1".to_string(),
                    recorded_at: 200,
                }],
            })
            .unwrap();
        assert_eq!(committed.version, 1);

        let err = store
            .commit_sync_atomic(SyncCommit {
                expected_version: 0,
                expected_head_manifest: None,
                updated_repo: r1,
                new_audit_entries: vec![AuditIndexEntry {
                    org: "acme_prod".to_string(),
                    repo: "app".to_string(),
                    index: 1,
                    patch_id: "p_2".to_string(),
                    author: "bob".to_string(),
                    entry_hash: "h2".to_string(),
                    recorded_at: 201,
                }],
            })
            .unwrap_err();
        assert!(matches!(err, StorageError::Conflict(_)));
        assert_eq!(store.list_audit_entries("acme_prod", "app").unwrap().len(), 1);

        drop(store);
        let reopened = open_metadata_store_from_url(&format!("sqlite://{}", db_path.display())).unwrap();
        let loaded = reopened.get_repo("acme_prod", "app").unwrap().unwrap();
        assert_eq!(loaded.version, 1);
        assert_eq!(loaded.latest_frontier.as_deref(), Some("F1"));
        assert_eq!(reopened.list_audit_entries("acme_prod", "app").unwrap().len(), 1);
    }

    #[test]
    fn json_metadata_store_migrates_cleanly_to_sqlite_sql_backend() {
        let dir = tempdir().unwrap();
        let json_dir = dir.path().join("meta");
        let json_store = LocalJsonMetadataStore::open(&json_dir).unwrap();
        json_store
            .upsert_org(OrgRecord {
                org_id: "acme".to_string(),
                display_name: "Acme".to_string(),
                policy: OrgCapabilityPolicy::new("acme", CapabilityPolicy::default()),
                retention_policy: crate::storage::RetentionQuotaPolicy::default(),
                created_at: 100,
            })
            .unwrap();
        json_store
            .create_repo_if_absent(sample_repo("acme", "core"))
            .unwrap();
        json_store
            .append_audit_entries(vec![AuditIndexEntry {
                org: "acme".to_string(),
                repo: "core".to_string(),
                index: 0,
                patch_id: "p_1".to_string(),
                author: "alice".to_string(),
                entry_hash: "e1".to_string(),
                recorded_at: 120,
            }])
            .unwrap();
        let tok_digest = crate::storage::hash_bearer_token("ket-test-secret-token");
        json_store
            .register_tenant_token(TenantTokenRecord {
                token_sha256: tok_digest.clone(),
                token_id: "tid-1".to_string(),
                org: "acme".to_string(),
                repo: "core".to_string(),
                actor_id: "alice".to_string(),
                can_write: true,
                can_manage_policy: false,
                created_at: 120,
                expires_at: None,
                revoked: false,
                revoked_at: None,
            })
            .unwrap();

        let sql_store = open_metadata_store_from_url("sqlite://:memory:").unwrap();
        let report = migrate_json_dir_to_metadata_store(&json_dir, sql_store.as_ref()).unwrap();
        assert_eq!(report.orgs, 1);
        assert_eq!(report.repos, 1);
        assert_eq!(report.audit_entries, 1);
        assert_eq!(report.tenant_tokens, 1);

        assert!(sql_store.get_org("acme").unwrap().is_some());
        assert!(sql_store.get_repo("acme", "core").unwrap().is_some());
        assert_eq!(sql_store.list_audit_entries("acme", "core").unwrap().len(), 1);
        assert!(sql_store.find_tenant_token(&tok_digest).unwrap().is_some());
    }

    #[test]
    fn redact_database_url_hides_credentials() {
        assert_eq!(
            redact_database_url("postgres://ket:supersecret@db.internal:5432/ket"),
            "postgres://***@db.internal:5432/ket"
        );
        assert_eq!(
            redact_database_url("sqlite:///var/lib/ket/meta.db"),
            "sqlite:///var/lib/ket/meta.db"
        );
    }
}
