use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use thiserror::Error;
use tokio_postgres::NoTls;
use tokio_postgres_rustls::MakeRustlsConnect;
use untethered_protocol::{parse_u64_decimal, Voucher};
use url::Url;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Postgres error: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    #[error("Postgres pool error: {0}")]
    PostgresPool(String),
    #[error("invalid database configuration: {0}")]
    InvalidConfig(String),
    #[error("invalid stored voucher amount: {0}")]
    InvalidAmount(String),
    #[error("voucher store lock poisoned")]
    Poisoned,
    #[error("background task failed: {0}")]
    Join(String),
}

/// Async storage boundary for the payment voucher journal.
///
/// Supports both single-node SQLite ([`VoucherStore`]) for standalone / Nitro-host providers
/// and shared Postgres ([`PostgresVoucherStore`]) for horizontally-scaled multi-replica
/// providers without changing the payment authorizer or provider API.
pub trait VoucherJournal: Send + Sync {
    fn accept<'a>(
        &'a self,
        network: &'a str,
        program: &'a str,
        channel: &'a str,
        voucher: &'a Voucher,
        settled: u64,
        increment: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>>;

    fn latest<'a>(
        &'a self,
        network: &'a str,
        program: &'a str,
        channel: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Voucher>, StoreError>> + Send + 'a>>;
}

/// Returns true when `target` is a Postgres connection URL (`postgres://` or `postgresql://`).
pub fn is_postgres_url(target: &str) -> bool {
    target.starts_with("postgres://") || target.starts_with("postgresql://")
}

/// Opens either a [`PostgresVoucherStore`] (when `target` starts with `postgres://` or
/// `postgresql://`) or a local [`VoucherStore`] SQLite file otherwise.
pub async fn open_voucher_journal(target: &str) -> Result<Arc<dyn VoucherJournal>, StoreError> {
    if is_postgres_url(target) {
        let store = PostgresVoucherStore::connect(target).await?;
        Ok(Arc::new(store))
    } else {
        let path = target.to_string();
        let store = tokio::task::spawn_blocking(move || VoucherStore::open(path))
            .await
            .map_err(|e| StoreError::Join(e.to_string()))??;
        Ok(Arc::new(store))
    }
}

/// Persistent SQLite voucher journal with the exact schema used by `offchain/authorizer.mjs`,
/// so `npm run market -- settle` can settle vouchers recorded by the Rust payment service.
#[derive(Clone)]
pub struct VoucherStore {
    conn: Arc<Mutex<Connection>>,
}

impl VoucherStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_FULL_MUTEX;
        let conn = Connection::open_with_flags(path, flags)?;
        Self::init(conn)
    }

    pub fn open_in_memory() -> Result<Self, StoreError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_FULL_MUTEX;
        let conn = Connection::open_in_memory_with_flags(flags)?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Self, StoreError> {
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS voucher (
              network TEXT NOT NULL,
              program TEXT NOT NULL,
              channel TEXT NOT NULL,
              cumulativeUnits TEXT NOT NULL,
              signature TEXT NOT NULL,
              PRIMARY KEY (network, program, channel)
            ) STRICT;
            ",
        )?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Atomically verifies `voucher.cumulativeUnits == max(recorded, settled) + increment`
    /// inside a `BEGIN IMMEDIATE` SQLite transaction and persists the voucher.
    pub fn accept(
        &self,
        network: &str,
        program: &str,
        channel: &str,
        voucher: &Voucher,
        settled: u64,
        increment: u64,
    ) -> Result<bool, StoreError> {
        if increment == 0 {
            return Ok(false);
        }
        let target = parse_u64_decimal(&voucher.cumulative_units)
            .map_err(|e| StoreError::InvalidAmount(e.to_string()))?;
        let mut conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT cumulativeUnits FROM voucher WHERE network = ?1 AND program = ?2 AND channel = ?3",
                params![network, program, channel],
                |row| row.get(0),
            )
            .optional()?;
        let recorded = match previous {
            Some(units) => {
                parse_u64_decimal(&units).map_err(|e| StoreError::InvalidAmount(e.to_string()))?
            }
            None => 0,
        };
        let paid = settled.max(recorded);
        if paid.checked_add(increment) != Some(target) {
            return Ok(false);
        }
        tx.execute(
            "INSERT INTO voucher (network, program, channel, cumulativeUnits, signature)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT (network, program, channel)
             DO UPDATE SET cumulativeUnits = excluded.cumulativeUnits, signature = excluded.signature",
            params![
                network,
                program,
                channel,
                voucher.cumulative_units,
                voucher.signature
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn latest(
        &self,
        network: &str,
        program: &str,
        channel: &str,
    ) -> Result<Option<Voucher>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let row = conn
            .query_row(
                "SELECT cumulativeUnits, signature FROM voucher WHERE network = ?1 AND program = ?2 AND channel = ?3",
                params![network, program, channel],
                |row| {
                    Ok(Voucher {
                        cumulative_units: row.get(0)?,
                        signature: row.get(1)?,
                        pq_signature: None,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }
}

impl VoucherJournal for VoucherStore {
    fn accept<'a>(
        &'a self,
        network: &'a str,
        program: &'a str,
        channel: &'a str,
        voucher: &'a Voucher,
        settled: u64,
        increment: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>> {
        let store = self.clone();
        let network = network.to_string();
        let program = program.to_string();
        let channel = channel.to_string();
        let voucher = voucher.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                store.accept(&network, &program, &channel, &voucher, settled, increment)
            })
            .await
            .map_err(|e| StoreError::Join(e.to_string()))?
        })
    }

    fn latest<'a>(
        &'a self,
        network: &'a str,
        program: &'a str,
        channel: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Voucher>, StoreError>> + Send + 'a>> {
        let store = self.clone();
        let network = network.to_string();
        let program = program.to_string();
        let channel = channel.to_string();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || store.latest(&network, &program, &channel))
                .await
                .map_err(|e| StoreError::Join(e.to_string()))?
        })
    }
}

/// Determines whether TLS should be enabled for a Postgres connection string.
/// Matches `apps/dashboard/src/lib/db.ts`: disables TLS only when `sslmode=disable`
/// or when connecting over loopback or Fly private networking (`.internal` / `.flycast`).
pub fn should_use_postgres_tls(connection_url: &str) -> Result<bool, StoreError> {
    let parsed = Url::parse(connection_url)
        .map_err(|e| StoreError::InvalidConfig(format!("invalid Postgres URL: {e}")))?;
    if parsed.scheme() != "postgres" && parsed.scheme() != "postgresql" {
        return Err(StoreError::InvalidConfig(
            "Postgres URL must use postgres:// or postgresql://".into(),
        ));
    }
    if let Some((_, sslmode)) = parsed
        .query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case("sslmode"))
    {
        let mode = sslmode.to_ascii_lowercase();
        if mode == "disable" {
            return Ok(false);
        }
        if matches!(mode.as_str(), "require" | "verify-ca" | "verify-full") {
            return Ok(true);
        }
    }
    let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
    if matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1" | "[::1]")
        || host.ends_with(".internal")
        || host.ends_with(".flycast")
    {
        return Ok(false);
    }
    Ok(true)
}

fn build_postgres_rustls_connector(strict: bool) -> Result<MakeRustlsConnect, StoreError> {
    let config = crate::tls_pq::build_pq_client_tls_config(false, strict)
        .map_err(StoreError::InvalidConfig)?;
    Ok(MakeRustlsConnect::new(config))
}

/// Strongly-consistent PostgreSQL voucher journal safe for multi-replica provider deployments.
///
/// Uses a per-channel transaction-scoped advisory lock (`pg_advisory_xact_lock`) plus
/// `SELECT ... FOR UPDATE` inside a transaction so concurrent first-voucher inserts and
/// increments for the same channel are strictly serialized across replicas while distinct
/// channels proceed in parallel.
#[derive(Clone)]
pub struct PostgresVoucherStore {
    pool: Pool,
}

impl PostgresVoucherStore {
    pub async fn connect(connection_url: &str) -> Result<Self, StoreError> {
        let use_tls = should_use_postgres_tls(connection_url)?;
        let mut pg_config: tokio_postgres::Config = connection_url
            .parse()
            .map_err(|e| StoreError::InvalidConfig(format!("invalid Postgres config: {e}")))?;
        let strict = untethered_nitro::pq::required_from_env("DATABASE_TLS_REQUIRE_PQ")
            .map_err(StoreError::InvalidConfig)?;
        if strict {
            if !use_tls {
                return Err(StoreError::InvalidConfig(
                    "Strict database TLS requires sslmode=require".into(),
                ));
            }
            pg_config.ssl_mode(tokio_postgres::config::SslMode::Require);
        }
        let mgr_config = ManagerConfig {
            recycling_method: RecyclingMethod::Fast,
        };
        let pool = if use_tls {
            let tls = build_postgres_rustls_connector(strict)?;
            let mgr = Manager::from_config(pg_config, tls, mgr_config);
            Pool::builder(mgr)
                .max_size(16)
                .build()
                .map_err(|e| StoreError::PostgresPool(e.to_string()))?
        } else {
            let mgr = Manager::from_config(pg_config, NoTls, mgr_config);
            Pool::builder(mgr)
                .max_size(16)
                .build()
                .map_err(|e| StoreError::PostgresPool(e.to_string()))?
        };

        let store = Self { pool };
        store.ensure_schema().await?;
        Ok(store)
    }

    async fn ensure_schema(&self) -> Result<(), StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::PostgresPool(e.to_string()))?;
        client
            .batch_execute(
                "
                CREATE TABLE IF NOT EXISTS voucher (
                  network TEXT NOT NULL,
                  program TEXT NOT NULL,
                  channel TEXT NOT NULL,
                  cumulative_units TEXT NOT NULL,
                  signature TEXT NOT NULL,
                  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                  PRIMARY KEY (network, program, channel)
                );
                ",
            )
            .await?;
        Ok(())
    }

    pub async fn accept_async(
        &self,
        network: &str,
        program: &str,
        channel: &str,
        voucher: &Voucher,
        settled: u64,
        increment: u64,
    ) -> Result<bool, StoreError> {
        if increment == 0 {
            return Ok(false);
        }
        let target = parse_u64_decimal(&voucher.cumulative_units)
            .map_err(|e| StoreError::InvalidAmount(e.to_string()))?;

        let mut client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::PostgresPool(e.to_string()))?;
        let tx = client.transaction().await?;

        // Serialize concurrent calls for the same channel (including the initial insert).
        let lock_key = format!("{network}\0{program}\0{channel}");
        tx.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))",
            &[&lock_key],
        )
        .await?;

        let row = tx
            .query_opt(
                "SELECT cumulative_units FROM voucher WHERE network = $1 AND program = $2 AND channel = $3 FOR UPDATE",
                &[&network, &program, &channel],
            )
            .await?;

        let recorded = match row {
            Some(r) => {
                let units: String = r.get(0);
                parse_u64_decimal(&units).map_err(|e| StoreError::InvalidAmount(e.to_string()))?
            }
            None => 0,
        };

        let paid = settled.max(recorded);
        if paid.checked_add(increment) != Some(target) {
            return Ok(false);
        }

        tx.execute(
            "INSERT INTO voucher (network, program, channel, cumulative_units, signature, updated_at)
             VALUES ($1, $2, $3, $4, $5, NOW())
             ON CONFLICT (network, program, channel)
             DO UPDATE SET
               cumulative_units = EXCLUDED.cumulative_units,
               signature = EXCLUDED.signature,
               updated_at = NOW()",
            &[
                &network,
                &program,
                &channel,
                &voucher.cumulative_units,
                &voucher.signature,
            ],
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn latest_async(
        &self,
        network: &str,
        program: &str,
        channel: &str,
    ) -> Result<Option<Voucher>, StoreError> {
        let client = self
            .pool
            .get()
            .await
            .map_err(|e| StoreError::PostgresPool(e.to_string()))?;
        let row = client
            .query_opt(
                "SELECT cumulative_units, signature FROM voucher WHERE network = $1 AND program = $2 AND channel = $3",
                &[&network, &program, &channel],
            )
            .await?;
        Ok(row.map(|r| Voucher {
            cumulative_units: r.get(0),
            signature: r.get(1),
            pq_signature: None,
        }))
    }
}

impl VoucherJournal for PostgresVoucherStore {
    fn accept<'a>(
        &'a self,
        network: &'a str,
        program: &'a str,
        channel: &'a str,
        voucher: &'a Voucher,
        settled: u64,
        increment: u64,
    ) -> Pin<Box<dyn Future<Output = Result<bool, StoreError>> + Send + 'a>> {
        Box::pin(self.accept_async(network, program, channel, voucher, settled, increment))
    }

    fn latest<'a>(
        &'a self,
        network: &'a str,
        program: &'a str,
        channel: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Voucher>, StoreError>> + Send + 'a>> {
        Box::pin(self.latest_async(network, program, channel))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn atomic_compare_and_advance_enforces_exact_increment() {
        let store = VoucherStore::open_in_memory().unwrap();
        let v1 = Voucher {
            cumulative_units: "5".into(),
            signature: "sig1".into(),
            pq_signature: None,
        };
        assert!(store.accept("net", "prog", "chan", &v1, 0, 5).unwrap());
        // Replay rejected
        assert!(!store.accept("net", "prog", "chan", &v1, 0, 5).unwrap());
        let v2 = Voucher {
            cumulative_units: "8".into(),
            signature: "sig2".into(),
            pq_signature: None,
        };
        assert!(store.accept("net", "prog", "chan", &v2, 0, 3).unwrap());
        let latest = store.latest("net", "prog", "chan").unwrap().unwrap();
        assert_eq!(latest, v2);

        // If on-chain settled moved ahead to 20, next increment of 5 must be 25.
        let v3 = Voucher {
            cumulative_units: "25".into(),
            signature: "sig3".into(),
            pq_signature: None,
        };
        assert!(store.accept("net", "prog", "chan", &v3, 20, 5).unwrap());
    }

    #[tokio::test]
    async fn async_voucher_journal_trait_works_with_sqlite() {
        let journal: Arc<dyn VoucherJournal> = Arc::new(VoucherStore::open_in_memory().unwrap());
        let v1 = Voucher {
            cumulative_units: "100".into(),
            signature: "sig-a".into(),
            pq_signature: None,
        };
        assert!(journal
            .accept("net", "prog", "chan", &v1, 0, 100)
            .await
            .unwrap());
        assert!(!journal
            .accept("net", "prog", "chan", &v1, 0, 100)
            .await
            .unwrap());
        assert_eq!(
            journal.latest("net", "prog", "chan").await.unwrap(),
            Some(v1)
        );
    }

    #[test]
    fn postgres_url_detection_and_tls_policy_match_dashboard() {
        assert!(is_postgres_url(
            "postgres://user:pass@db.internal:5432/vouchers"
        ));
        assert!(is_postgres_url(
            "postgresql://user:pass@db.example.com:5432/vouchers"
        ));
        assert!(!is_postgres_url("/data/vouchers.sqlite"));

        assert!(!should_use_postgres_tls("postgres://u:p@127.0.0.1:5432/db").unwrap());
        assert!(!should_use_postgres_tls("postgres://u:p@localhost:5432/db").unwrap());
        assert!(
            !should_use_postgres_tls("postgres://u:p@untethered-router-db.internal:5432/db")
                .unwrap()
        );
        assert!(
            !should_use_postgres_tls("postgres://u:p@untethered-router-db.flycast:5432/db")
                .unwrap()
        );
        assert!(!should_use_postgres_tls(
            "postgres://u:p@public.example.com:5432/db?sslmode=disable"
        )
        .unwrap());
        assert!(should_use_postgres_tls("postgres://u:p@public.example.com:5432/db").unwrap());
        assert!(
            should_use_postgres_tls("postgres://u:p@127.0.0.1:5432/db?sslmode=require").unwrap()
        );
    }
}
