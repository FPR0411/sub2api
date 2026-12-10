use crate::{
    Error, Limits, Migration, Report, checksum, compatible, go_trim, strip_comment, validate_mode,
};
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio_postgres::{Client, Config, NoTls};
pub(crate) const LOCK: i64 = 694208311321144027;
const META: &str = "CREATE TABLE IF NOT EXISTS schema_migrations(filename TEXT PRIMARY KEY,checksum TEXT NOT NULL,applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())";
const ATLAS: &str = "CREATE TABLE IF NOT EXISTS atlas_schema_revisions(version TEXT PRIMARY KEY,description TEXT NOT NULL,type INTEGER NOT NULL,applied INTEGER NOT NULL DEFAULT 0,total INTEGER NOT NULL DEFAULT 0,executed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),execution_time BIGINT NOT NULL DEFAULT 0,error TEXT NULL,error_stmt TEXT NULL,hash TEXT NOT NULL DEFAULT '',partial_hashes TEXT[] NULL,operator_version TEXT NULL)";
fn db(e: tokio_postgres::Error) -> Error {
    Error::Database(e.code().map_or("connection", |c| c.code()).into())
}
struct Driver {
    task: Option<JoinHandle<()>>,
    cancel: tokio_postgres::CancelToken,
    slot: Option<tokio::sync::OwnedSemaphorePermit>,
}
impl Driver {
    async fn close(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        self.slot.take();
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        let Some(task) = self.task.take() else { return };
        let cancel = self.cancel.clone();
        let slot = self.slot.take();
        // Keep the established driver and admission slot alive until the
        // out-of-band PG CancelRequest was attempted. Closing TCP alone does
        // not reliably interrupt a server currently executing SQL.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ =
                    tokio::time::timeout(Duration::from_secs(1), cancel.cancel_query(NoTls)).await;
                task.abort();
                let _ = task.await;
                drop(slot);
            });
        } else {
            task.abort();
        }
    }
}
pub(crate) async fn apply(
    mut pg: Config,
    limits: Limits,
    catalog: &[Migration],
    slot: tokio::sync::OwnedSemaphorePermit,
) -> Result<Report, Error> {
    // Reject excessive/ambiguous catalogs before opening any connection.
    if catalog.len() > 1024 {
        return Err(Error::InvalidInput);
    };
    let mut size = 0usize;
    let mut files: Vec<_> = catalog.iter().collect();
    for m in &files {
        size = size.checked_add(m.sql.len()).ok_or(Error::InvalidInput)?;
        if size > 16 * 1024 * 1024
            || m.name.len() > 255
            || !m.name.ends_with(".sql")
            || m.name.contains(['/', '\\', '\0'])
            || m.sql.contains('\0')
        {
            return Err(Error::InvalidInput);
        }
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    if files.windows(2).any(|w| w[0].name == w[1].name) {
        return Err(Error::InvalidInput);
    };
    pg.connect_timeout(limits.connect);
    let (mut client, connection) = tokio::time::timeout(limits.connect, pg.connect(NoTls))
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(db)?;
    let mut driver = Driver {
        task: Some(tokio::spawn(async move {
            let _ = connection.await;
        })),
        cancel: client.cancel_token(),
        slot: Some(slot),
    };
    let result = tokio::time::timeout(limits.total, async {
        // Session lock is acquired BEFORE schema metadata/Atlas side effects.
        tokio::time::timeout(limits.lock, async {
            loop {
                let locked: bool = client
                    .query_one("SELECT pg_try_advisory_lock($1)", &[&LOCK])
                    .await
                    .map_err(db)?
                    .get(0);
                if locked {
                    return Ok::<(), Error>(());
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
        .await
        .map_err(|_| Error::Timeout)??;
        client
            .batch_execute(&format!(
                "SET statement_timeout={}",
                limits.statement.as_millis()
            ))
            .await
            .map_err(db)?;
        run(&mut client, &files).await
    })
    .await
    .map_err(|_| Error::Timeout)
    .and_then(|r| r);
    // A timed-out query may still be active on the server. Do not enqueue an
    // unlock behind it: Drop sends bounded out-of-band cancellation instead.
    if !matches!(result, Err(Error::Timeout))
        && matches!(
            tokio::time::timeout(
                Duration::from_secs(1),
                client.query_one("SELECT pg_advisory_unlock($1)", &[&LOCK])
            )
            .await,
            Ok(Ok(_))
        )
    {
        driver.close().await;
    }
    result
}
async fn run(client: &mut Client, files: &[&Migration]) -> Result<Report, Error> {
    client.batch_execute(META).await.map_err(db)?;
    align_atlas(client, files).await?;
    let mut report = Report::default();
    for m in files {
        let content = go_trim(&m.sql);
        if content.is_empty() {
            report.empty += 1;
            continue;
        }
        let hash = checksum(content);
        if let Some(row) = client
            .query_opt(
                "SELECT checksum FROM schema_migrations WHERE filename=$1",
                &[&m.name],
            )
            .await
            .map_err(db)?
        {
            let stored: String = row.try_get(0).map_err(db)?;
            if stored != hash && !compatible(&m.name, &stored, &hash) {
                return Err(Error::Checksum(m.name.clone()));
            }
            report.skipped += 1;
            continue;
        }
        if validate_mode(&m.name, content)? {
            prepare(client, &m.name).await?;
            for s in content.split(';') {
                let s = go_trim(s);
                if s.is_empty() || strip_comment(s).is_empty() {
                    continue;
                }
                client.batch_execute(s).await.map_err(db)?;
            }
            client
                .execute(
                    "INSERT INTO schema_migrations(filename,checksum) VALUES($1,$2)",
                    &[&m.name, &hash],
                )
                .await
                .map_err(db)?;
        } else {
            let tx = client.transaction().await.map_err(db)?;
            if let Err(e) = tx.batch_execute(content).await {
                let _ = tx.rollback().await;
                return Err(db(e));
            }
            if let Err(e) = tx
                .execute(
                    "INSERT INTO schema_migrations(filename,checksum) VALUES($1,$2)",
                    &[&m.name, &hash],
                )
                .await
            {
                let _ = tx.rollback().await;
                return Err(db(e));
            }
            tx.commit().await.map_err(db)?;
        }
        report.applied += 1;
    }
    Ok(report)
}

async fn prepare(client: &Client, name: &str) -> Result<(), Error> {
    let indexes: &[&str] = match name {
        "120_enforce_payment_orders_out_trade_no_unique_notx.sql" => {
            let rows=client.query("SELECT out_trade_no,COUNT(*) AS duplicate_count FROM payment_orders WHERE out_trade_no<>'' GROUP BY out_trade_no HAVING COUNT(*)>1 ORDER BY duplicate_count DESC,out_trade_no LIMIT 5",&[]).await.map_err(db)?;
            if !rows.is_empty() {
                return Err(Error::DuplicatePayments);
            };
            &["paymentorder_out_trade_no_unique"]
        }
        "153_scheduler_outbox_pending_dedup_key_index_notx.sql" => {
            &["idx_scheduler_outbox_pending_dedup_key"]
        }
        "174_add_usage_logs_api_key_latest_ip_index_notx.sql" => {
            &["idx_usage_logs_api_key_latest_ip"]
        }
        "195_add_usage_log_upstream_model_mismatch_index_notx.sql" => {
            &["idx_usage_logs_upstream_model_mismatch_created_at"]
        }
        "226_add_usage_log_effective_model_indexes_notx.sql" => &[
            "idx_usage_logs_effective_requested_model_created",
            "idx_usage_logs_effective_upstream_model_created",
        ],
        "233_add_usage_log_upstream_request_id_index_notx.sql" => {
            &["idx_usage_logs_upstream_request_id"]
        }
        "249_add_usage_logs_api_key_cost_index_notx.sql" => {
            &["idx_usage_logs_api_key_created_cost"]
        }
        _ => &[],
    };
    for index in indexes {
        let invalid:bool=client.query_one("SELECT EXISTS(SELECT 1 FROM pg_class idx JOIN pg_namespace ns ON ns.oid=idx.relnamespace JOIN pg_index i ON i.indexrelid=idx.oid WHERE ns.nspname='public' AND idx.relname=$1 AND NOT i.indisvalid)",&[index]).await.map_err(db)?.get(0);
        // Index is a source-defined constant, never a request/metadata identifier.
        if invalid {
            client
                .batch_execute(&format!("DROP INDEX CONCURRENTLY IF EXISTS {index}"))
                .await
                .map_err(db)?;
        }
    }
    Ok(())
}

async fn public_table_exists(client: &Client, name: &str) -> Result<bool, Error> {
    client.query_one("SELECT EXISTS(SELECT 1 FROM information_schema.tables WHERE table_schema='public' AND table_name=$1)",&[&name]).await.map_err(db)?.try_get(0).map_err(db)
}
async fn align_atlas(client: &Client, files: &[&Migration]) -> Result<(), Error> {
    if !public_table_exists(client, "schema_migrations").await? {
        return Ok(());
    }
    if !public_table_exists(client, "atlas_schema_revisions").await? {
        client.batch_execute(ATLAS).await.map_err(db)?;
    }
    let count: i64 = client
        .query_one("SELECT count(*) FROM atlas_schema_revisions", &[])
        .await
        .map_err(db)?
        .try_get(0)
        .map_err(db)?;
    if count > 0 {
        return Ok(());
    }
    let (version, hash) = files.last().map_or_else(
        || ("baseline".to_owned(), String::new()),
        |m| {
            (
                m.name.strip_suffix(".sql").unwrap_or(&m.name).to_owned(),
                checksum(&m.sql),
            )
        },
    );
    client.execute("INSERT INTO atlas_schema_revisions(version,description,type,applied,total,executed_at,execution_time,hash) VALUES($1,$1,1,0,0,NOW(),0,$2)",&[&version,&hash]).await.map_err(db)?;
    Ok(())
}
