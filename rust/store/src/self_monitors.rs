//! Read-only monitor views. Runtime gates, viewer scope, watermarks and rollups
//! share a snapshot. Nothing here schedules probes or accesses probe credentials.
use crate::{LocalStore, QuarantinedClient, StoreError, database_error};
use deadpool_postgres::Transaction;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use tokio_postgres::{IsolationLevel, types::ToSql};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum View {
    List,
    Status(Option<i64>),
    Dimensions,
    Snapshot,
    Models,
    Matrix,
    Errors,
    Users,
}

#[derive(Default)]
pub struct Filter {
    pub range: String,
    pub platforms: Vec<String>,
    pub groups: Vec<i64>,
    pub models: Vec<String>,
    pub group_by: String,
}

#[derive(Debug)]
pub enum MonitorError {
    BadRequest(String),
    InvalidId,
    NotFound,
    Disabled,
    ModeMismatch,
    Limit,
    Store(StoreError),
}
impl From<tokio_postgres::Error> for MonitorError {
    fn from(err: tokio_postgres::Error) -> Self {
        Self::Store(database_error(err))
    }
}
type Result<T> = std::result::Result<T, MonitorError>;
const MAX_BYTES: usize = 2 * 1024 * 1024;
const MAX_SERIES: usize = 1024;
const MAX_POINTS: usize = 2048;
const ZERO_TIME: &str = "0001-01-01T00:00:00Z";

impl LocalStore {
    pub async fn read_monitor(
        &self,
        user: i64,
        admin: bool,
        view: View,
        filter: Result<Filter>,
    ) -> Result<Value> {
        let _permit = self
            .admission
            .clone()
            .try_acquire_owned()
            .map_err(|_| MonitorError::Store(StoreError::Busy))?;
        let object = tokio::time::timeout(self.limits.acquire_timeout, self.pool.get())
            .await
            .map_err(|_| MonitorError::Store(StoreError::AcquireTimeout))?
            .map_err(|_| MonitorError::Store(StoreError::Unavailable))?;
        let mut lease = QuarantinedClient {
            object: Some(object),
            clean: false,
        };
        tokio::time::timeout(self.limits.operation_timeout, async {
            let tx = lease.object.as_mut().expect("owned until drop").build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead).read_only(true).start().await?;
            tx.batch_execute(&format!("SET LOCAL search_path=pg_catalog, public; SET LOCAL TIME ZONE 'UTC'; SET LOCAL statement_timeout={};", self.limits.statement_timeout.as_millis())).await?;
            let result = read(&tx, user, admin, view, filter).await;
            tx.commit().await?;
            lease.clean = true;
            result
        }).await.map_err(|_| MonitorError::Limit)?
    }
}

// Reject oversized results rather than truncating a denominator or emitting a
// partially authorized catalog. SQL checks the byte budget before transfer.
async fn rows(
    tx: &Transaction<'_>,
    sql: &str,
    args: &[&(dyn ToSql + Sync)],
    limit: usize,
) -> Result<Vec<Value>> {
    let query = format!("WITH bounded AS MATERIALIZED (SELECT row_to_json(q)::text AS data FROM ({sql}) q LIMIT {})
        SELECT CASE WHEN count(*) OVER () <= {limit} AND sum(octet_length(data)) OVER () <= {MAX_BYTES} THEN data END FROM bounded", limit+1);
    tx.query(&query, args)
        .await?
        .into_iter()
        .map(|r| {
            let data = r
                .try_get::<_, Option<&str>>(0)?
                .ok_or(MonitorError::Limit)?;
            serde_json::from_str(data).map_err(|_| MonitorError::Limit)
        })
        .collect()
}

async fn read(
    tx: &Transaction<'_>,
    user: i64,
    admin: bool,
    view: View,
    filter: Result<Filter>,
) -> Result<Value> {
    let settings = tx.query_one("SELECT
        coalesce(bool_or(lower(trim(value)) IN ('false','0','off','disabled')) FILTER (WHERE key='channel_monitor_enabled'),false),
        coalesce(bool_or(lower(trim(value))='v2') FILTER (WHERE key='channel_monitor_mode'),false),
        coalesce(bool_or(value='true') FILTER (WHERE key='channel_monitor_show_quota'),false),
        coalesce(bool_or(lower(trim(value)) IN ('false','0','off','disabled')) FILTER (WHERE key='channel_monitor_hide_throughput'),false),
        coalesce(bool_or(lower(trim(value)) IN ('true','1','on','enabled')) FILTER (WHERE key='channel_monitor_hide_user_ranking'),false)
        FROM public.settings WHERE key IN ('channel_monitor_enabled','channel_monitor_mode','channel_monitor_show_quota','channel_monitor_hide_throughput','channel_monitor_hide_user_ranking')", &[]).await?;
    let disabled: bool = settings.try_get(0)?;
    let v2: bool = settings.try_get(1)?;
    if matches!(view, View::List | View::Status(_)) {
        if disabled || v2 {
            return if view == View::List {
                Ok(json!({"items":[]}))
            } else {
                Err(MonitorError::NotFound)
            };
        }
        let id = match view {
            View::Status(Some(n)) if n > 0 => Some(n),
            View::Status(_) => return Err(MonitorError::InvalidId),
            _ => None,
        };
        return legacy(tx, id, settings.try_get(2)?).await;
    }
    if disabled {
        return Err(MonitorError::Disabled);
    }
    if !v2 {
        return Err(MonitorError::ModeMismatch);
    }
    let mut filter = filter?;
    let (seconds, bucket): (i32, i32) = match filter.range.trim() {
        "" | "90m" => (5400, 300),
        "24h" => (86400, 3600),
        "7d" => (604800, 43200),
        "30d" => (2592000, 86400),
        _ => {
            return Err(MonitorError::BadRequest(format!(
                "invalid channel monitor v2 range: {}",
                filter.range
            )));
        }
    };
    filter.group_by = match filter.group_by.trim() {
        "" => "platform_group".into(),
        s @ ("platform" | "platform_group" | "platform_model" | "platform_group_model") => s.into(),
        _ => {
            return Err(MonitorError::BadRequest(format!(
                "invalid channel monitor v2 group_by: {}",
                filter.group_by
            )));
        }
    };
    let mut cfg = rows(tx, "SELECT version, enabled, refresh_interval_seconds, platforms, group_ids,
        ignored_error_categories,health_thresholds,updated_at FROM public.channel_monitor_v2_config WHERE id=1 AND enabled", &[],1).await?.pop().ok_or(MonitorError::Disabled)?;
    if view == View::Users && settings.try_get::<_, bool>(4)? {
        return Ok(json!({"items":[],"coverage":empty_coverage()}));
    }
    // Go shares just these two handlers with the admin routes. All other
    // views, including an admin visiting the user dashboard, are scoped.
    let shared_admin = admin && matches!(view, View::Dimensions | View::Errors);
    let mut groups = rows(tx, GROUPS, &[&user, &shared_admin], MAX_SERIES).await?;
    let permitted =
        |g: &Value| filter.groups.is_empty() || filter.groups.contains(&number(g, "id"));
    if !shared_admin
        && !groups.iter().any(permitted)
        && matches!(
            view,
            View::Dimensions | View::Models | View::Matrix | View::Snapshot
        )
    {
        return Ok(empty_scope(view, &filter.group_by));
    }
    if view == View::Dimensions {
        filter.platforms.clear();
        filter.groups.clear();
        filter.models.clear();
    } else {
        groups.retain(permitted);
    }
    let coverage = rows(tx, COVERAGE, &[&seconds, &bucket], 1)
        .await?
        .pop()
        .ok_or(MonitorError::Limit)?;
    let mut scope = Scope::new(
        view,
        filter,
        groups,
        &mut cfg,
        coverage,
        settings.try_get(3)?,
        shared_admin,
    )?;
    scope.load(tx, user).await?;
    scope.output(cfg, user)
}

const GROUPS: &str = "SELECT g.id,g.name,lower(coalesce(nullif(trim(g.platform),''),'unknown')) AS platform
    FROM public.groups g JOIN public.channel_monitor_v2_config c ON c.id=1
    JOIN public.users u ON u.id=$1 AND u.deleted_at IS NULL
    WHERE (cardinality(c.group_ids)=0 OR g.id=ANY(c.group_ids)) AND g.status='active' AND g.deleted_at IS NULL
      AND ($2::boolean OR (CASE WHEN g.subscription_type='subscription' THEN EXISTS (
        SELECT 1 FROM public.user_subscriptions s WHERE s.user_id=u.id AND s.group_id=g.id
        AND s.status='active' AND s.deleted_at IS NULL AND s.expires_at>statement_timestamp())
        ELSE (NOT u.restrict_public_groups AND NOT g.is_exclusive) OR EXISTS (
          SELECT 1 FROM public.user_allowed_groups a WHERE a.user_id=u.id AND a.group_id=g.id)
        END)) ORDER BY g.id";

// The list's primary timeline and both views' per-model latest values use
// the same descending order. No endpoint, key, request template or message.
const LEGACY: &str = r#"SELECT m.id,m.name,m.group_name,m.provider,m.primary_model,
    x.model,x.pos,coalesce(h.status,'') AS status,h.latency_ms,h.ping_latency_ms,h.quota,
    a.availability_7d,a.availability_15d,a.availability_30d,a.avg_latency_7d_ms,
    CASE WHEN x.pos=1 AND $1::bigint IS NULL THEN (SELECT json_agg(t) FROM (
        SELECT status,latency_ms,ping_latency_ms,to_char(checked_at,'YYYY-MM-DD"T"HH24:MI:SS"Z"') AS checked_at
        FROM public.channel_monitor_histories WHERE monitor_id=m.id AND model=x.model
        ORDER BY checked_at DESC,id DESC LIMIT 60) t) END AS timeline
    FROM public.channel_monitors m
    CROSS JOIN LATERAL jsonb_array_elements_text(jsonb_build_array(m.primary_model)||m.extra_models) WITH ORDINALITY x(model,pos)
    LEFT JOIN LATERAL (SELECT status,latency_ms,ping_latency_ms,
        CASE WHEN $2::boolean AND x.pos=1 AND $1::bigint IS NULL THEN quota END AS quota
        FROM public.channel_monitor_histories WHERE monitor_id=m.id AND model=x.model
        ORDER BY checked_at DESC,id DESC LIMIT 1) h ON true
    CROSS JOIN LATERAL (SELECT
        coalesce(100*avg((status IN ('operational','degraded'))::int) FILTER (WHERE checked_at>=now()-interval '7 days'),0) AS availability_7d,
        coalesce(100*avg((status IN ('operational','degraded'))::int) FILTER (WHERE checked_at>=now()-interval '15 days'),0) AS availability_15d,
        coalesce(100*avg((status IN ('operational','degraded'))::int),0) AS availability_30d,
        trunc(avg(latency_ms) FILTER (WHERE checked_at>=now()-interval '7 days'))::bigint AS avg_latency_7d_ms
        FROM public.channel_monitor_histories WHERE monitor_id=m.id AND model=x.model
        AND checked_at>=now()-interval '30 days') a
    WHERE m.enabled AND ($1::bigint IS NULL OR m.id=$1) ORDER BY m.id,x.pos"#;

async fn legacy(tx: &Transaction<'_>, id: Option<i64>, quota: bool) -> Result<Value> {
    let mut items = BTreeMap::new();
    let mut data = rows(tx, LEGACY, &[&id, &quota], MAX_POINTS).await?;
    data.sort_by_key(|r| (number(r, "id"), number(r, "pos")));
    for mut r in data {
        let item = items.entry(number(&r,"id")).or_insert_with(|| json!({"id":r["id"],"name":r["name"],"provider":r["provider"],"group_name":r["group_name"]}));
        if id.is_some() {
            if item["models"].is_null() {
                item["models"] = json!([]);
            }
            item["models"].as_array_mut().ok_or(MonitorError::Limit)?.push(json!({
                "model":r["model"],"latest_status":r["status"],"latest_latency_ms":r["latency_ms"],
                "availability_7d":r["availability_7d"],"availability_15d":r["availability_15d"],
                "availability_30d":r["availability_30d"],"avg_latency_7d_ms":r["avg_latency_7d_ms"]}));
        } else if r["pos"] == 1 {
            item["primary_model"] = r["primary_model"].take();
            item["primary_status"] = r["status"].take();
            item["primary_latency_ms"] = r["latency_ms"].take();
            item["primary_ping_latency_ms"] = r["ping_latency_ms"].take();
            item["availability_7d"] = r["availability_7d"].take();
            item["timeline"] = if r["timeline"].is_array() {
                r["timeline"].take()
            } else {
                json!([])
            };
            item["extra_models"] = json!([]);
            if quota && let Some(snapshot) = public_quota(&r["quota"]) {
                item["latest_quota"] = snapshot;
            }
        } else {
            item["extra_models"]
                .as_array_mut()
                .ok_or(MonitorError::Limit)?
                .push(
                    json!({"model":r["model"],"status":r["status"],"latency_ms":r["latency_ms"]}),
                );
        }
    }
    if id.is_some() {
        return items.into_values().next().ok_or(MonitorError::NotFound);
    }
    Ok(json!({"items":items.into_values().collect::<Vec<_>>()}))
}

fn public_quota(raw: &Value) -> Option<Value> {
    fn scalar_fields(raw: &Value, keys: &[&str]) -> Value {
        let mut out = json!({});
        for key in keys {
            let value = &raw[*key];
            if value.is_string() || value.is_boolean() || value.is_number() {
                out[*key] = value.clone();
            }
        }
        out
    }
    raw.as_object()?;
    let mut out = scalar_fields(
        raw,
        &[
            "source",
            "success",
            "balance",
            "currency",
            "plan_level",
            "balance_low",
            "credential_invalid",
            "error",
            "fetched_at",
        ],
    );
    for (field, keys) in [
        (
            "tiers",
            &[
                "window",
                "label",
                "used_percent",
                "used",
                "limit",
                "reset_at",
            ][..],
        ),
        ("balances", &["currency", "balance"][..]),
    ] {
        if let Some(entries) = raw[field].as_array().filter(|a| !a.is_empty()) {
            out[field] = Value::Array(entries.iter().map(|v| scalar_fields(v, keys)).collect());
        }
    }
    Some(out)
}

fn number(row: &Value, key: &str) -> i64 {
    row[key].as_i64().unwrap_or_default()
}
fn text<'a>(row: &'a Value, key: &str) -> &'a str {
    row[key].as_str().unwrap_or_default()
}

// Align to the next full fixed bucket. Only the overlap of both sources is
// eligible for health and throughput, even during a partial bootstrap.
const COVERAGE: &str = r#"WITH bounds AS (
 SELECT to_timestamp((floor(extract(epoch FROM now())/$2::int)+1)*$2) AS stop,
 date_trunc('minute',now()) AS minute_now
), windowed AS (
 SELECT b.*,stop-$1::int*interval '1 second' AS start_at,
 w.usage_coverage_start,w.error_coverage_start,w.last_successful_at,w.data_through,
 CASE WHEN w.data_through IS NOT NULL THEN date_trunc('minute',w.backfill_cursor) END AS cursor_at,
 data_through IS NOT NULL AND last_successful_at IS NOT NULL AS ready
 FROM bounds b LEFT JOIN public.channel_monitor_v2_watermarks w ON w.id=1
), covered AS (
 SELECT *,CASE WHEN ready THEN greatest(start_at,usage_coverage_start,error_coverage_start) ELSE stop END AS since,
 CASE WHEN ready THEN least(stop,data_through) ELSE start_at END AS until_at,
 minute_now-interval '30 days' AS target FROM windowed
)
SELECT start_at AS requested_start,stop AS requested_end,since AS coverage_start,until_at AS data_through,
 coalesce(CASE WHEN ready THEN last_successful_at END,'0001-01-01 UTC'::timestamptz) AS computed_at,
 CASE WHEN ready THEN greatest(0,floor(extract(epoch FROM now()-until_at))) ELSE 0 END::bigint AS aggregation_lag_seconds,
 since<=start_at AS coverage_complete,$2::int AS bucket_seconds,
 extract(epoch FROM until_at-since)/60 AS minutes,
 CASE WHEN cursor_at IS NULL OR cursor_at>target THEN json_build_object('active',true,
 'target_start',target,'covered_from',coalesce(cursor_at,'0001-01-01 UTC'::timestamptz),
 'progress_percent',CASE WHEN cursor_at<minute_now THEN greatest(1,least(99,round(extract(epoch FROM minute_now-cursor_at)/25920))) ELSE 0 END) END AS bootstrap
FROM covered"#;

fn empty_coverage() -> Value {
    json!({"requested_start":ZERO_TIME,"requested_end":ZERO_TIME,"coverage_start":ZERO_TIME,
        "data_through":ZERO_TIME,"computed_at":ZERO_TIME,"aggregation_lag_seconds":0,"coverage_complete":false,"bucket_seconds":0})
}
fn empty_scope(view: View, grouping: &str) -> Value {
    match view {
        View::Dimensions => json!({"platforms":[],"models":[],"groups":[]}),
        View::Matrix => json!({"group_by":grouping,"items":[],"coverage":empty_coverage()}),
        View::Snapshot => {
            let mut thresholds = thresholds(&Value::Null);
            for v in thresholds
                .as_object_mut()
                .expect("threshold object")
                .values_mut()
            {
                *v = json!(0);
            }
            json!({"trend":[],"coverage":empty_coverage(),"metrics":Metrics::default().public(1.,false),
             "health":{"overall":"","error_rate":"","ttft":"","cache":"","minimum_sample":0,"thresholds":thresholds},
             "config":{"enabled":false,"version":0,"refresh_interval_seconds":0,"platforms":null,"group_ids":null,
                "ignored_error_categories":null,"updated_at":ZERO_TIME,"health_thresholds":thresholds}})
        }
        _ => json!({"items":[],"coverage":empty_coverage()}),
    }
}

#[derive(Default, PartialOrd, Ord, PartialEq, Eq)]
struct Key {
    platform: String,
    group_name: String,
    group: i64,
    model: String,
    user: i64,
}
#[derive(Default)]
struct Series {
    total: Metrics,
    buckets: BTreeMap<String, Metrics>,
}
struct Scope {
    view: View,
    filter: Filter,
    groups: BTreeMap<i64, Value>,
    platforms: BTreeMap<String, Vec<String>>,
    ignored: Vec<String>,
    series: BTreeMap<Key, Series>,
    errors: BTreeMap<String, i64>,
    coverage: Value,
    minutes: f64,
    throughput: bool,
    admin: bool,
    points: usize,
}
fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(String::from)
        .collect()
}
impl Scope {
    fn new(
        view: View,
        filter: Filter,
        groups: Vec<Value>,
        cfg: &mut Value,
        mut coverage: Value,
        throughput: bool,
        admin: bool,
    ) -> Result<Self> {
        let mut platforms = BTreeMap::new();
        for p in cfg["platforms"].as_array_mut().ok_or(MonitorError::Limit)? {
            let name = text(p, "platform").to_owned();
            let enabled = p["enabled"] == true;
            if enabled && (filter.platforms.is_empty() || filter.platforms.contains(&name)) {
                let models = strings(&p["models"]);
                if name.len() > 128
                    || models.len() > MAX_SERIES
                    || models.iter().any(|m| m.len() > 512)
                {
                    return Err(MonitorError::Limit);
                }
                platforms.insert(name.clone(), models);
            }
            *p = json!({"platform":name,"enabled":enabled,"models":null});
        }
        let ignored = strings(&cfg["ignored_error_categories"]);
        cfg["group_ids"] = Value::Null;
        cfg["ignored_error_categories"] = Value::Null;
        cfg["health_thresholds"] = thresholds(&cfg["health_thresholds"]);
        let minutes = coverage["minutes"]
            .as_f64()
            .filter(|m| *m > 0.)
            .unwrap_or(1.);
        let obj = coverage.as_object_mut().ok_or(MonitorError::Limit)?;
        obj.remove("minutes");
        if obj.get("bootstrap").is_some_and(Value::is_null) {
            obj.remove("bootstrap");
        }
        let mut scope = Self {
            view,
            filter,
            groups: groups.into_iter().map(|g| (number(&g, "id"), g)).collect(),
            platforms,
            ignored,
            series: BTreeMap::new(),
            errors: BTreeMap::new(),
            coverage,
            minutes,
            throughput,
            admin,
            points: 0,
        };
        scope.seed()?;
        Ok(scope)
    }
    fn by_group(&self) -> bool {
        self.view == View::Matrix && self.filter.group_by.contains("group")
    }
    fn by_model(&self) -> bool {
        matches!(self.view, View::Dimensions | View::Models)
            || (self.view == View::Matrix && self.filter.group_by.ends_with("model"))
    }
    fn key(&self, platform: &str, group: i64, model: &str, user: i64) -> Key {
        match self.view {
            View::Users => Key {
                user,
                ..Default::default()
            },
            View::Snapshot => Key::default(),
            _ => {
                let g = if self.by_group() || self.view == View::Dimensions {
                    group
                } else {
                    0
                };
                Key {
                    platform: platform.into(),
                    group: g,
                    group_name: self
                        .groups
                        .get(&g)
                        .map(|v| text(v, "name").to_owned())
                        .unwrap_or_default(),
                    model: if self.by_model() {
                        model.into()
                    } else {
                        String::new()
                    },
                    user: 0,
                }
            }
        }
    }
    fn seed(&mut self) -> Result<()> {
        if self.view == View::Snapshot {
            self.series.insert(Key::default(), Series::default());
        }
        if !matches!(self.view, View::Dimensions | View::Matrix | View::Models) {
            return Ok(());
        }
        for (platform, configured) in &self.platforms {
            let mut models: Vec<&str> = if self.by_model() {
                let source = if configured.is_empty() {
                    &self.filter.models
                } else {
                    configured
                };
                source
                    .iter()
                    .filter(|m| self.filter.models.is_empty() || self.filter.models.contains(m))
                    .map(String::as_str)
                    .collect()
            } else {
                vec![""]
            };
            if models.is_empty() && self.view == View::Matrix {
                models.push("");
            }
            let groups: Vec<i64> = if self.by_group() {
                self.groups
                    .iter()
                    .filter(|(_, g)| text(g, "platform") == platform)
                    .map(|(id, _)| *id)
                    .collect()
            } else {
                vec![0]
            };
            for group in groups {
                for model in &models {
                    let key = self.key(platform, group, model, 0);
                    self.series.entry(key).or_default();
                    if self.series.len() > MAX_SERIES {
                        return Err(MonitorError::Limit);
                    }
                }
            }
        }
        Ok(())
    }
    fn display<'a>(&self, platform: &str, raw: &'a str) -> Option<&'a str> {
        let selected = self.platforms.get(platform)?;
        let model = raw.trim();
        let display =
            if model.is_empty() || (!selected.is_empty() && !selected.iter().any(|m| m == model)) {
                "__other__"
            } else {
                model
            };
        (self.filter.models.is_empty() || self.filter.models.iter().any(|m| m == display))
            .then_some(display)
    }
    async fn load(&mut self, tx: &Transaction<'_>, viewer: i64) -> Result<()> {
        let ids: Vec<_> = self.groups.keys().copied().collect();
        let platforms: Vec<_> = self.platforms.keys().cloned().collect();
        let bucket = number(&self.coverage, "bucket_seconds") as i32;
        let start = text(&self.coverage, "coverage_start").to_owned();
        let end = text(&self.coverage, "data_through").to_owned();
        let args: &[&(dyn ToSql + Sync)] = &[&ids, &platforms, &bucket, &start, &end];
        // All table/column choices below are constants. The same predicates
        // are mandatory for facts, latency histograms and error totals.
        let guard =
            "WHERE group_id=ANY($1::bigint[]) AND platform=ANY($2::text[]) AND bucket_seconds=$3
            AND bucket_start >= $4::text::timestamptz AND bucket_start < $5::text::timestamptz";
        let by_bucket = matches!(self.view, View::Matrix | View::Snapshot);
        let time = if by_bucket {
            "bucket_start"
        } else {
            "NULL::timestamptz"
        };
        let users = self.view == View::Users;
        let mut ignored_total = 0i64;
        for kind in [Kind::Fact, Kind::Histogram, Kind::Error] {
            if (self.view == View::Errors && kind != Kind::Error)
                || (self.view == View::Dimensions && kind != Kind::Fact)
                || (kind == Kind::Error && self.view != View::Errors && self.ignored.is_empty())
            {
                continue;
            }
            let query=match kind {
                Kind::Fact=>{
                    let (table,uid)=if users {("user_metrics","user_id")}else{("metrics","0::bigint")};
                    format!("SELECT platform,group_id,model,{time} AS at_time,{uid} AS uid,
                        sum(success_requests)::bigint AS success,sum(error_requests)::bigint AS errors,
                        sum(input_tokens)::bigint AS input,sum(output_tokens)::bigint AS output,
                        sum(cache_creation_tokens)::bigint AS creation,sum(cache_read_tokens)::bigint AS reads,
                        sum(ttft_sum_ms)::bigint AS ttft_sum,sum(ttft_count)::bigint AS ttft_count,
                        sum(duration_sum_ms)::bigint AS duration_sum,sum(duration_count)::bigint AS duration_count
                        FROM public.channel_monitor_v2_{table}_rollup {guard} GROUP BY 1,2,3,4,5")
                }
                Kind::Histogram=>{
                    let user_test=if users {"user_id>0"}else{"user_id=0"};
                    format!("SELECT platform,group_id,model,{time} AS at_time,user_id AS uid,metric,upper_bound_ms,
                        sum(sample_count)::bigint AS samples FROM public.channel_monitor_v2_latency_histograms_rollup
                        {guard} AND {user_test} GROUP BY 1,2,3,4,5,6,7")
                }
                Kind::Error=>format!("SELECT platform,group_id,model,{time} AS at_time,coalesce(nullif(error_category,''),'other') AS category,
                    sum(error_requests)::bigint AS errors FROM public.channel_monitor_v2_error_metrics_rollup
                    {guard} AND taxonomy_version=1 GROUP BY 1,2,3,4,5"),
            };
            for r in rows(tx, &query, args, 16384).await? {
                let platform = text(&r, "platform");
                let Some(model) = self.display(platform, text(&r, "model")) else {
                    continue;
                };
                if kind == Kind::Error {
                    let cat = text(&r, "category");
                    let count = number(&r, "errors");
                    if self.view == View::Errors {
                        let n = self.errors.entry(cat.into()).or_default();
                        *n = n.checked_add(count).ok_or(MonitorError::Limit)?;
                        continue;
                    }
                    if !self.ignored.iter().any(|c| c == cat) {
                        continue;
                    }
                    if users {
                        ignored_total = ignored_total
                            .checked_add(count)
                            .ok_or(MonitorError::Limit)?;
                        continue;
                    }
                }
                let key = self.key(platform, number(&r, "group_id"), model, number(&r, "uid"));
                if kind != Kind::Fact && !self.series.contains_key(&key) {
                    continue;
                }
                let s = self.series.entry(key).or_default();
                s.total.add(&r, kind)?;
                if by_bucket {
                    let at = text(&r, "at_time");
                    if !s.buckets.contains_key(at) {
                        if kind != Kind::Fact {
                            continue;
                        }
                        self.points += 1;
                        if self.points > MAX_POINTS {
                            return Err(MonitorError::Limit);
                        }
                    }
                    s.buckets.entry(at.into()).or_default().add(&r, kind)?;
                }
                if self.series.len() > MAX_SERIES {
                    return Err(MonitorError::Limit);
                }
            }
        }
        if users {
            let errors: f64 = self.series.values().map(|s| s.total.errors as f64).sum();
            if errors > 0. && ignored_total > 0 {
                let ratio = (ignored_total as f64 / errors).min(1.);
                for s in self.series.values_mut() {
                    s.total.ignored = (s.total.errors as f64 * ratio).round() as i64;
                }
            }
            self.series
                .entry(Key {
                    user: viewer,
                    ..Default::default()
                })
                .or_default();
        }
        Ok(())
    }
    fn dimensions(self) -> Value {
        let mut platforms: BTreeMap<_, f64> =
            self.platforms.keys().map(|p| (p.clone(), 0.)).collect();
        let mut models = BTreeMap::new();
        let mut groups = BTreeMap::new();
        for (key, s) in self.series {
            let count = s.total.requests();
            *platforms.entry(key.platform.clone()).or_default() += count;
            *models.entry((key.platform, key.model)).or_insert(0.) += count;
            *groups.entry(key.group).or_insert(0.) += count;
        }
        let sort = |mut rows: Vec<(f64, Value)>| {
            rows.sort_by(|a, b| b.0.total_cmp(&a.0));
            Value::Array(
                rows.into_iter()
                    .map(|(n, mut v)| {
                        v["request_count"] = json!(if self.admin { n as i64 } else { 0 });
                        v
                    })
                    .collect(),
            )
        };
        let p = sort(
            platforms
                .into_iter()
                .map(|(p, n)| (n, json!({"value":p,"label":p})))
                .collect(),
        );
        let g = sort(
            self.groups
                .into_iter()
                .map(|(id, g)| (groups.get(&id).copied().unwrap_or_default(), g))
                .collect(),
        );
        // Go uses platform + NUL + display model as the dimension chip key.
        let m = sort(
            models
                .into_iter()
                .map(|((p, m), n)| {
                    let key = format!("{p}\0{m}");
                    (n, json!({"platform":p,"value":key,"label":key}))
                })
                .collect(),
        );
        json!({"platforms":p,"groups":g,"models":m})
    }
    fn output(mut self, cfg: Value, viewer: i64) -> Result<Value> {
        if self.view == View::Dimensions {
            return Ok(self.dimensions());
        }
        let thresholds = &cfg["health_thresholds"];
        let bucket_minutes = number(&self.coverage, "bucket_seconds") as f64 / 60.;
        let mut data = json!({"coverage":self.coverage});
        if self.view == View::Errors {
            let total: f64 = self.errors.values().map(|n| *n as f64).sum();
            let mut cats: Vec<_> = self
                .errors
                .into_iter()
                .map(|(cat, n)| (self.ignored.contains(&cat), n, cat))
                .collect();
            cats.sort_by_key(|(ignored, n, _)| (*ignored, std::cmp::Reverse(*n)));
            data["items"] = Value::Array(
                cats.into_iter()
                    .map(|(ignored, n, cat)| {
                        json!({"category":cat,"ignored":ignored,
                "count":if self.admin {n}else{0},"rate":ratio(n as f64,total)})
                    })
                    .collect(),
            );
            return Ok(data);
        }
        if self.view == View::Matrix {
            data["group_by"] = json!(self.filter.group_by);
        }
        if self.view == View::Snapshot {
            data["config"] = cfg.clone();
        }
        let mut all: Vec<_> = std::mem::take(&mut self.series).into_iter().collect();
        if matches!(self.view, View::Models | View::Users) {
            all.sort_by(|a, b| {
                b.1.total
                    .requests()
                    .total_cmp(&a.1.total.requests())
                    .then_with(|| b.1.total.has_data.cmp(&a.1.total.has_data))
            });
        }
        let mut items = Vec::new();
        let mut bytes = 0;
        for (i, (key, s)) in all.into_iter().enumerate() {
            let me = key.user == viewer;
            if self.view == View::Users && i >= 10 && !me {
                continue;
            }
            let mut row = json!({"metrics":s.total.public(self.minutes,self.throughput)});
            if self.view == View::Users {
                row["rank"] = json!(if s.total.has_data { i + 1 } else { 0 });
                row["is_self"] = json!(me);
                row["can_drilldown"] = json!(me);
                if me {
                    row["user_id"] = json!(viewer);
                    row["display_label"] = json!("Me");
                } else {
                    row["display_label"] = json!(format!("Other user #{}", i + 1));
                }
            } else {
                row["health"] = s.total.health(&row["metrics"], thresholds);
                if self.view != View::Snapshot {
                    row["platform"] = json!(key.platform);
                }
                if !key.model.is_empty() || self.view == View::Models {
                    row["model"] = json!(key.model);
                }
                if key.group > 0 {
                    row["group_id"] = json!(key.group);
                    if !key.group_name.is_empty() {
                        row["group_name"] = json!(key.group_name);
                    }
                }
                if matches!(self.view, View::Snapshot | View::Matrix) {
                    let points=Value::Array(s.buckets.into_iter().map(|(at,m)|{
                        let metrics=m.public(bucket_minutes,self.throughput);
                        json!({"bucket_start":at,"metrics":metrics,"health":m.health(&metrics,thresholds)})
                    }).collect());
                    if self.view == View::Snapshot {
                        data["trend"] = points;
                        data["metrics"] = row["metrics"].take();
                        data["health"] = row["health"].take();
                        return Ok(data);
                    }
                    row["buckets"] = points;
                }
            }
            bytes += row.to_string().len();
            if bytes > MAX_BYTES {
                return Err(MonitorError::Limit);
            }
            items.push(row);
        }
        data["items"] = Value::Array(items);
        Ok(data)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Fact,
    Histogram,
    Error,
}
#[derive(Default)]
struct Latency {
    count: i64,
    sum: i64,
    histogram: BTreeMap<i64, i64>,
}
impl Latency {
    fn percentile(&self, p: i128) -> Option<i64> {
        let total: i128 = self.histogram.values().map(|n| i128::from(*n)).sum();
        if total <= 0 {
            return None;
        }
        let mut cumulative = 0i128;
        for (bound, n) in &self.histogram {
            cumulative += i128::from(*n);
            if cumulative * 100 >= total * p {
                return Some(*bound);
            }
        }
        None
    }
    fn public(&self) -> Value {
        json!({"sample_count":0,"p50_ms":self.percentile(50),"p90_ms":self.percentile(90),"p95_ms":self.percentile(95),
            "avg_ms":(self.count>0).then(||self.sum as f64/self.count as f64)})
    }
}
#[derive(Default)]
struct Metrics {
    has_data: bool,
    success: i64,
    errors: i64,
    ignored: i64,
    input: i64,
    output: i64,
    creation: i64,
    reads: i64,
    ttft: Latency,
    duration: Latency,
}
fn ratio(n: f64, d: f64) -> f64 {
    if d > 0. { n / d } else { 0. }
}
impl Metrics {
    fn add(&mut self, r: &Value, kind: Kind) -> Result<()> {
        let add = |dest: &mut i64, k: &str| -> Result<()> {
            let n = r[k]
                .as_i64()
                .filter(|v| *v >= 0)
                .ok_or(MonitorError::Limit)?;
            *dest = dest.checked_add(n).ok_or(MonitorError::Limit)?;
            Ok(())
        };
        match kind {
            Kind::Fact => {
                self.has_data = true;
                add(&mut self.success, "success")?;
                add(&mut self.errors, "errors")?;
                add(&mut self.input, "input")?;
                add(&mut self.output, "output")?;
                add(&mut self.creation, "creation")?;
                add(&mut self.reads, "reads")?;
                add(&mut self.ttft.sum, "ttft_sum")?;
                add(&mut self.ttft.count, "ttft_count")?;
                add(&mut self.duration.sum, "duration_sum")?;
                add(&mut self.duration.count, "duration_count")?;
            }
            Kind::Histogram => {
                let latency = if r["metric"] == "ttft" {
                    &mut self.ttft
                } else {
                    &mut self.duration
                };
                add(
                    latency
                        .histogram
                        .entry(number(r, "upper_bound_ms"))
                        .or_default(),
                    "samples",
                )?;
            }
            Kind::Error => add(&mut self.ignored, "errors")?,
        }
        Ok(())
    }
    fn requests(&self) -> f64 {
        self.success as f64 + self.errors as f64
    }
    fn denominator(&self) -> f64 {
        self.input as f64 + self.creation as f64 + self.reads as f64
    }
    fn public(&self, minutes: f64, throughput: bool) -> Value {
        let n = self.requests();
        let denominator = self.denominator();
        json!({"success_requests":0,"error_requests":0,"request_count":0,"input_tokens":0,"output_tokens":0,
            "cache_creation_tokens":0,"cache_read_tokens":0,"token_count":0,"cache_rate_numerator":0,"cache_rate_denominator":0,
            "rpm":if throughput {ratio(n,minutes)}else{0.},"tpm":if throughput {ratio(denominator+self.output as f64,minutes)}else{0.},
            "error_rate":ratio((self.errors-self.ignored.min(self.errors)) as f64,n),"success_rate":ratio(self.success as f64,n),
            "cache_rate":ratio(self.reads as f64,denominator),"ttft":self.ttft.public(),"duration":self.duration.public()})
    }
    fn health(&self, m: &Value, t: &Value) -> Value {
        let mut out = json!({"overall":"unknown","error_rate":"unknown","cache":"unknown","ttft":"unknown",
            "minimum_sample":t["minimum_sample"],"thresholds":t});
        let minimum = number(t, "minimum_sample");
        if self.requests() < minimum as f64 {
            return out;
        }
        let threshold = |k: &str| t[k].as_f64().unwrap_or_default();
        let band = |n: f64, w: f64, c: f64| {
            if n >= c {
                "critical"
            } else if n >= w {
                "warning"
            } else {
                "healthy"
            }
        };
        let err = m["error_rate"].as_f64().unwrap_or_default();
        let critical = threshold("critical_error_rate");
        let score = 100. * (1. - err / critical).clamp(0., 1.);
        out["error_rate"] = json!(band(err, threshold("warning_error_rate"), critical));
        out["error_rate_score"] = json!(score);
        let mut weight = threshold("error_weight");
        let mut total = weight * score;
        if self.ttft.count >= minimum
            && let Some(ms) = m["ttft"]["p50_ms"]
                .as_f64()
                .or_else(|| m["ttft"]["p95_ms"].as_f64())
        {
            let target = threshold("target_ttft_ms");
            let critical = threshold("critical_ttft_ms");
            let ceiling = if critical <= target {
                target * 2.4
            } else {
                critical
            };
            let score = 100. * (1. - (ms - target) / (ceiling - target)).clamp(0., 1.);
            out["ttft"] = json!(band(ms, threshold("warning_ttft_ms"), critical));
            out["ttft_score"] = json!(score);
            weight += threshold("ttft_weight");
            total += score * threshold("ttft_weight");
        }
        if self.denominator() >= minimum as f64 {
            let rate = m["cache_rate"].as_f64().unwrap_or_default();
            let warning = threshold("warning_cache_rate");
            let critical = threshold("critical_cache_rate");
            let score = if warning <= 0. && critical <= 0. {
                100.
            } else {
                100. * rate.clamp(0., 1.)
            };
            out["cache"] = json!(if rate < critical {
                "critical"
            } else if rate < warning {
                "warning"
            } else {
                "healthy"
            });
            out["cache_score"] = json!(score);
            weight += threshold("cache_weight");
            total += score * threshold("cache_weight");
        }
        if weight > 0. {
            let score = total / weight;
            out["score"] = json!(score);
            out["overall"] = json!(if score >= 80. {
                "healthy"
            } else if score >= 50. {
                "warning"
            } else {
                "critical"
            });
        }
        out
    }
}

fn thresholds(raw: &Value) -> Value {
    let positive =
        |key: &str, default: i64| raw[key].as_i64().filter(|n| *n > 0).unwrap_or(default);
    let real = |key: &str, default: f64| raw[key].as_f64().unwrap_or(default);
    let target = positive("target_ttft_ms", 3000);
    let mut warning = positive("warning_ttft_ms", 3000);
    if warning < target {
        warning = target.saturating_add(1);
    }
    let error = real("warning_error_rate", 0.05);
    let error = if error <= 0. { 0.05 } else { error };
    let critical = real("critical_error_rate", 0.2);
    let critical = if critical <= 0. { 0.2 } else { critical };
    let cache = real("warning_cache_rate", 0.).clamp(0., 1.);
    let mut weights = [
        real("error_weight", 0.6),
        real("ttft_weight", 0.2),
        real("cache_weight", 0.2),
    ];
    if weights.iter().all(|v| *v <= 0.) {
        weights = [0.6, 0.2, 0.2];
    }
    json!({"minimum_sample":positive("minimum_sample",50).min(10000),
        "warning_error_rate":error,"critical_error_rate":critical.max(error),
        "target_ttft_ms":target,"warning_ttft_ms":warning,"critical_ttft_ms":positive("critical_ttft_ms",10000).max(warning),
        "warning_cache_rate":cache,"critical_cache_rate":real("critical_cache_rate",0.).clamp(0.,cache),
        "error_weight":weights[0],"ttft_weight":weights[1],"cache_weight":weights[2]})
}
