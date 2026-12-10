# Rust 持久化数据兼容契约（固定上游 v0.2.28）

## 0. 范围、证据与验收状态

基线为 `aa5d53fe81509314f371d53e3b3aa6495ac88b00`（v0.2.28）。初稿只读核对本地 `backend/`；执行 `git diff --quiet aa5d53fe81509314f371d53e3b3aa6495ac88b00 -- backend` 返回 0，`git status --short -- backend` 无输出。以下路径与行号均针对这份基线，不是网上其他版本。

本文件覆盖 API-key 鉴权、账户候选、usage 扣费/日志和历史迁移器的首条 PostgreSQL 接入契约，不是完整功能等价声明。初稿是只读源代码审计。2026-12-10 已在 PostgreSQL 16.16 的全量 306 迁移合成库上实现局部 Rust 账务边界，并实际通过 15 项数据库测试；细节及真实 RED/GREEN 见 `RUST_DB_VALIDATION.md`。这里其余 SQL/鉴权/迁移部分仍是设计契约，不得据此声称已通过全库、生产迁移器或 HTTP 整栈验收。

证据优先级：实际 repository SQL/服务分支 + 已排序迁移链，高于初始化 DDL 注释或单份 Ent schema。特别注意：

- `001_init.sql` 的 `api_keys.key VARCHAR(64)` 已被 `005_schema_parity.sql:9-10` 改为 `VARCHAR(128)`。
- `users.allowed_groups BIGINT[]` 已迁移到 join table，随后删除旧列；见 `backend/migrations/007_add_user_allowed_groups.sql:4-20`、`backend/migrations/014_drop_legacy_allowed_groups.sql:9-15`。
- `usage_logs.request_id` 的 Ent 定义为 NotEmpty，但实际 SQL 接受 NULL、空串归一化成 NULL；见 `backend/ent/schema/usage_log.go:38-40`、`backend/internal/repository/usage_log_repo_insert.go:1276-1277,1315-1329`。不能据 Ent 单独给存量库加 NOT NULL。
- `016_soft_delete_partial_unique_indexes.sql:49-50` 的“不应复用 key”注释不是当前删除行为；repository 当前会改写 tombstone 释放原值，见下文。

## 1. 核心表与 PostgreSQL 类型

以下是本链路需要的真实列；没有列出的管理、渠道、支付、多媒体配置不表示不存在。

| 表 | 本链路列与存储类型 | 关系/约束与来源 |
|---|---|---|
| `users` | `id BIGSERIAL`；`email VARCHAR(255)`；`role/status VARCHAR(20)`；`balance NUMERIC(20,8)`（允许负值）；`concurrency INT`；`created_at/updated_at TIMESTAMPTZ`；`deleted_at TIMESTAMPTZ NULL` | 初始化见 `backend/migrations/001_init.sql:40-57`。邮箱改为仅未删除行唯一见 `backend/migrations/016_soft_delete_partial_unique_indexes.sql:10-18`。 |
| `users` 扩展 | `frozen_balance NUMERIC(20,8) NOT NULL DEFAULT 0`；`restrict_public_groups BOOLEAN NOT NULL DEFAULT false` | 分别见 `backend/migrations/160_add_user_frozen_balance.sql:1-2`、`backend/migrations/231_user_restrict_public_groups.sql:7`。冻结余额用于异步图片 hold/capture/release，不是普通余额链路自动加回的余额。 |
| `api_keys` | `id BIGSERIAL`；`user_id BIGINT NOT NULL`；`key VARCHAR(128) NOT NULL UNIQUE`；`name VARCHAR(100)`；`group_id BIGINT NULL`；`status VARCHAR(20)`；`deleted_at`、时间戳；`ip_whitelist/ip_blacklist` JSON 列 | `user_id -> users(id) ON DELETE CASCADE`；`group_id -> groups(id) ON DELETE SET NULL`。DDL：`backend/migrations/001_init.sql:86-103`、`backend/migrations/005_schema_parity.sql:9-10`；IP 结构：`backend/ent/schema/api_key.go:54-59`。鉴权按 key 精确匹配，不能把 DB 列自行改成 key hash。 |
| `api_keys` 配额 | `quota/quota_used NUMERIC(20,8) NOT NULL DEFAULT 0`；`expires_at TIMESTAMPTZ NULL` | `quota <= 0` 服务视为无限；`expires_at NULL` 不过期。见 `backend/migrations/045_add_api_key_quota.sql:4-20`、`backend/internal/service/api_key.go:76-90`。 |
| `api_keys` 窗口 | `rate_limit_5h/rate_limit_1d/rate_limit_7d`、`usage_5h/usage_1d/usage_7d` 均 `NUMERIC(20,8)`；三个 `window_*_start TIMESTAMPTZ NULL` | 见 `backend/migrations/064_add_api_key_rate_limits.sql:3-15`；这些是 USD 消耗窗口，不是请求次数限速。 |
| `groups` | `id BIGSERIAL`；`name VARCHAR(100)`；`rate_multiplier NUMERIC(10,4)`；`is_exclusive BOOLEAN`；`status VARCHAR(20)`；`platform VARCHAR(50)`；`subscription_type VARCHAR(20)`；`daily_limit_usd/weekly_limit_usd/monthly_limit_usd NUMERIC(20,8) NULL`；`deleted_at` | 见 `backend/migrations/001_init.sql:22-38`、`backend/migrations/003_subscription.sql:4-14`。未删除 name 部分唯一见 `backend/migrations/016_soft_delete_partial_unique_indexes.sql:24-32`。 |
| `user_allowed_groups` | `user_id/group_id BIGINT`，复合 PK，`created_at TIMESTAMPTZ` | 两个实体 FK 都 ON DELETE CASCADE；见 `backend/migrations/007_add_user_allowed_groups.sql:4-11`。join 自身没有 `deleted_at`，要检查关联实体。 |
| `accounts` | `id BIGSERIAL`；`name VARCHAR(100)`；`platform VARCHAR(50)`；`type VARCHAR(20)`；`credentials/extra JSONB`；`proxy_id BIGINT NULL`；`concurrency/priority INT`；`status VARCHAR(20)`；`last_used_at`、`created_at/updated_at/deleted_at TIMESTAMPTZ` | FK proxy ON DELETE SET NULL；初始化见 `backend/migrations/001_init.sql:59-84`。凭证是按 type 区分结构的 JSONB，不要根据旧 DDL 的“加密存储”注释假定自动加解密；当前读实体直接复制 map：`backend/internal/repository/account_repo.go:3794-3795`。禁止把其内容写进日志/文档。 |
| `accounts` 调度扩展 | `schedulable BOOLEAN`；`rate_limited_at/rate_limit_reset_at/overload_until`；`temp_unschedulable_until`、`temp_unschedulable_reason TEXT`；`expires_at`、`auto_pause_on_expired BOOLEAN`；`session_window_start/end/status`；`load_factor INT NULL`；`rate_multiplier NUMERIC(10,4)` | 类型/默认值见 `backend/ent/schema/account.go:98-198`；调度新增 DDL 见 `backend/migrations/005_schema_parity.sql:12-24`。注意账号倍率允许 0，仅影响账号维度，不是用户分组倍率（schema 同文件 110-114）。 |
| `account_groups` | `account_id/group_id BIGINT` 复合 PK；`priority INT DEFAULT 50`；`created_at TIMESTAMPTZ` | 两 FK ON DELETE CASCADE；见 `backend/migrations/001_init.sql:105-115`。有分组内 priority 与账号自身 priority 两层。 |
| `user_subscriptions` | `id BIGSERIAL`；`user_id/group_id BIGINT`；`starts_at/expires_at TIMESTAMPTZ NOT NULL`；`status VARCHAR(20)`；`daily/weekly/monthly_window_start TIMESTAMPTZ NULL`；三个 `*_usage_usd NUMERIC(20,10)`；`assigned_by BIGINT NULL`；`assigned_at`、`created_at/updated_at`、`deleted_at` | 初始关系/列见 `backend/migrations/003_subscription.sql:16-54`；软删列见 `backend/migrations/012_add_user_subscription_soft_delete.sql:1-7`；当前 `(user_id,group_id) WHERE deleted_at IS NULL` 唯一，见 `backend/migrations/016_soft_delete_partial_unique_indexes.sql:35-46`。 |
| `usage_logs` | `id BIGSERIAL`；`user_id/api_key_id/account_id BIGINT NOT NULL`；`group_id/subscription_id BIGINT NULL`；`request_id VARCHAR(64) NULL`；`model VARCHAR(100)`；token 计数 `INT`；各成本 `NUMERIC(20,10)`；`rate_multiplier NUMERIC(10,4)`；`account_rate_multiplier NUMERIC(10,4) NULL`；`billing_type SMALLINT`；`request_type SMALLINT`；`stream/openai_ws_mode BOOLEAN`；`created_at TIMESTAMPTZ` | 基础 FK/成本见 `backend/migrations/001_init.sql:133-172`；组/订阅/倍率见 `backend/migrations/003_subscription.sql:56-65`；账号倍率见 `backend/ent/schema/usage_log.go:122-126`。日志没有 soft-delete mixin。实际 insert 类型序列见 `backend/internal/repository/usage_log_repo_insert.go:19-91`。 |
| `usage_billing_dedup` | `id BIGSERIAL PK`；`request_id VARCHAR(255)`、`api_key_id BIGINT`、`request_fingerprint VARCHAR(64)` 均 NOT NULL；`created_at TIMESTAMPTZ` | 唯一 `(request_id,api_key_id)`；这里没有 api key FK、没有金额和完整 payload，不能从它重算账务。见 `backend/migrations/071_add_usage_billing_dedup.sql:4-13`。 |
| `usage_billing_dedup_archive` | 同样的 request/key/fingerprint，`created_at TIMESTAMPTZ NOT NULL`，`archived_at TIMESTAMPTZ DEFAULT NOW()` | `(request_id,api_key_id)` PK，无 `id`；用于长期去重，不得只查热表。见 `backend/migrations/073_add_usage_billing_dedup_archive.sql:1-10`。 |
| `scheduler_outbox` | `id BIGSERIAL`；`event_type TEXT`；`account_id/group_id BIGINT NULL`；`payload JSONB NULL`；`created_at TIMESTAMPTZ`；扩展 `dedup_key` | 基础见 `backend/migrations/036_scheduler_outbox.sql:1-10`；待消费 `dedup_key IS NOT NULL` 部分唯一见 `backend/migrations/153_scheduler_outbox_pending_dedup_key_index_notx.sql:1-3`。 |

### 1.1 不要混用三种“幂等/账本”表

- `usage_billing_dedup` + archive：当前请求扣费事务的准入键。
- `usage_logs`：独立的展示/统计记录，唯一索引 `(request_id,api_key_id)`，历史空串/重复键被归一化为 NULL；见 `backend/migrations/027_usage_billing_consistency.sql:5-33`。
- `billing_usage_entries`：027 建立了以 `usage_log_id` 唯一的历史对账基础表（`delta_usd NUMERIC(20,10)`、`billing_type`、`applied`）；见同文件 `36-57`。本次 `grep billing_usage_entries backend/internal --include *.go` 无匹配，不能把“建过表”写成当前统一扣费一定会落账本。
- `idempotency_records` 是关键写接口的 scope/key-hash、状态、结果重放记录，带 `locked_until/expires_at`；不是账务 dedup 替代物，见 `backend/migrations/057_add_idempotency_records.sql:4-26`。

## 2. 鉴权契约：存在、状态、额度分层

### 2.1 查找与 soft-delete

`GetByKeyForAuth` 对 key 精确比较，加载 user、其 allowed groups 和 group 的鉴权/定价投影；实际需要字段不止 key/status/balance。见 `backend/internal/repository/api_key_repo.go:130-239`。认证字段含 key 配额/IP、用户角色并发和 group 订阅/倍率/路由/利润/隐私等配置。首阶段若不能解释配置，应明确拒绝该场景，不能因少 SELECT 字段而默认放行。

Ent 的 soft-delete 查询 interceptor 自动加 `deleted_at IS NULL`，原生 SQL 没有这个保护，必须在 `api_keys/users/groups/accounts/user_subscriptions` 的相应 alias 上手写；见 `backend/ent/schema/mixins/soft_delete.go:19-28,79-93`。软删除不触发数据库 FK 的物理 DELETE CASCADE；不可把这两种语义等同。

key 的当前删除同时写 `key=__deleted__<id>__<nonce>` 与 `deleted_at`，`DeleteWithAudit` 已只保留历史方法名，不保存旧 credential。重复删除已存在行成功、无此 ID 才 NotFound；见 `backend/internal/repository/api_key_repo.go:351-378,381-436`。仍保留普通 key UNIQUE 约束，但 tombstone 允许原字符串复用。

### 2.2 状态与门禁

- API key：`active / disabled / quota_exhausted / expired`，见 `backend/internal/service/api_key.go:9-15`。未知状态视为禁用；expired/quota_exhausted 先通过基础鉴权，留给计费阶段处理。
- 用户/分组：仅精确 `active` 为 active，未知值不能默认可用；见 `backend/internal/service/user.go:78-80`、`backend/internal/service/group.go:153-170`。
- 有 `group_id` 但 group 因 soft-delete 加载不到，返回 GROUP_DELETED；group 停用返回 GROUP_DISABLED（403）；无 group_id 不等同已删除。见 `backend/internal/server/middleware/api_key_auth.go:447-458`。
- 非订阅组：专属组或 `users.restrict_public_groups=true` 的用户必须在 `user_allowed_groups`；普通公开组默认允许。订阅组跳过该 allowed-group 门，交由订阅存在性验证。见 `backend/internal/server/middleware/api_key_auth.go:436-445`、`backend/internal/service/user.go:82-99`。
- IP ACL、用户 active、group 可用/权限是基础鉴权，始终做；过期、配额、订阅、余额是计费门。见 `backend/internal/server/middleware/api_key_auth.go:129-182,224-278`。
- 普通计费端点：显式 expired/quota_exhausted 和运行时额度/时间都要检查。key `IsExpired` 使用 `now.After(expires_at)`（严格大于），quota 在 `quota>0 && used>=quota` 耗尽；见 `backend/internal/service/api_key.go:76-90`。不要悄悄将其时间边界改成其他实体的规则。
- `/v1/usage`、`/v1/sub2api/billing`、异步生图任务查询只跳过计费门，不跳过 key/user/group/IP 基础鉴权；见 middleware `30-38,178-182`。simple mode 也不等于跳过基础鉴权（`184-199`）。
- 标准余额鉴权门是 `balance <= 0` 拒绝，不是配置 MinimumBalanceReserve；见 middleware `404-408`。额度预检/并发执行并不保证响应后绝不负余额。

## 3. 账户调度：数据库候选不等于已拿执行许可

落库 type 的真值是 `oauth / setup-token / apikey / upstream / bedrock / service_account`，不能用 schema 注释中的 `api_key` 替代 `apikey`。platform 也应保留既有字符串，不把历史 anthropic、后来添加的平台归一成自造枚举；见 `backend/internal/domain/constants.go:19-44,71-79`。

数据库候选至少满足：未删除、status=active、schedulable=true、临时停调/过载/rate-limit 的 until 为 NULL 或 <= 当前时间、expires_at 为 NULL 或 > 当前时间或 auto_pause_on_expired=false。分组候选通过 `account_groups`，按组内 priority、账号 priority（容量 SQL 再按 id）排序。真实 SQL 见 `backend/internal/repository/account_repo.go:2160-2180`；实体查询见同文件 `3472-3508,3595-3610`。

还有不能省略的应用层契约：

1. `Account.IsSchedulable` 额外检查账号 JSON 配额；见 `backend/internal/service/account.go:214-234`。
2. 账号配额适用类型为 apikey/bedrock/service_account；见同文件 `1554-1566`。`accounts.extra` 才存放 `quota_limit/quota_used`、`quota_daily_limit/quota_daily_used/quota_daily_start`、weekly 对应键与 reset 配置；不是 `accounts.quota_used` 列。
3. 总/日/周任一有效额度耗尽即停调；日/周过期视为不耗尽，下一次 increment 重置；fixed 与 rolling 分支不能都简化成 NOW()-24h。见同文件 `3231-3263`；写 SQL 见 `backend/internal/repository/usage_billing_repo.go:473-511,553-611`。
4. `concurrency` 是限制，`load_factor` 是调度负载因子，不能把 PostgreSQL 查询结果当成获得跨进程并发槽；load_factor 回退见 `backend/internal/service/account.go:203-211`。
5. 原生候选 SQL 没覆盖模型路由、隐私/利润/平台特定窗口、粘性会话、代理、OAuth shadow 等策略。shadow 的 `parent_account_id/quota_dimension` 见 `backend/ent/schema/account.go:200-203,220-227`。首个普通 API-key 账户链路应明确拒绝这些未实现组合，不能宣称完整选号等价。

账号状态/额度改变要让调度缓存看到：额度跨越阈值会在同一扣费事务写 outbox；写失败会使事务失败，见 `backend/internal/repository/usage_billing_repo.go:597-609`。outbox 插入带特定事件去重（含 event/account/group/payload 的 SHA256），消费时释放 dedup_key；见 `backend/internal/repository/scheduler_outbox_repo.go:30-54,181-226`。不能只 UPDATE JSON 后永远留着旧缓存。

## 4. 余额、订阅、数值与 usage 结算

### 4.1 两种计费目标与窗口

`groups.subscription_type` 为 `standard` 或 `subscription`，订阅状态 `active/expired/suspended`；见 `backend/internal/domain/constants.go:101-112`。订阅查找条件为 user_id、group_id、active、expires_at > now，并受 soft-delete 过滤；查询本身没有 starts_at <= now 条件，不要把推测写成上游现状。见 `backend/internal/repository/user_subscription_repo.go:117-131`。

订阅使用 `ActualCost`（应用用户/组倍率后的费用），不是旧 migration 注释所说的 total_cost；标准余额也是 ActualCost。账号 quota 采用 `TotalCost * AccountRateMultiplier`；key quota/rate 窗口按 ActualCost，且按配置是否启用决定更新。见 `backend/internal/service/gateway_usage_billing.go:137-147,295-359`。因此不能拿一个金额无条件更新所有维度。

订阅的日窗口按**配置时区日历日**零点对齐；<=1 天的一次性日配额不自动刷新；周/月为 7 天/30 天的期限对齐滚动窗口，不是 ISO 周/自然月，且不能在到期尾段重复发额度。见 `backend/internal/service/user_subscription.go:66-75,113-175`。正数限额启用，NULL/<=0 无限；预检允许 `usage + additional <= limit`；见 `backend/internal/service/group.go:161-170`、`backend/internal/service/user_subscription.go:207-225`。

放行前如果窗口需要维护，必须同步维护、回读、重验，不可只把内存 usage 清零后异步写库。见 `backend/internal/service/subscription_service.go:1002-1047`、`backend/internal/server/middleware/api_key_auth.go:247-258`。并发 reset 用 expectedWindowStart 条件更新，见 `backend/internal/repository/user_subscription_repo.go:371-445`。

### 4.2 数值不是一律 double，也不是一律 8 位

- DB balance/key quota/window 金额为 NUMERIC(20,8)；usage 明细/订阅累计为 NUMERIC(20,10)；倍率为 NUMERIC(10,4)。ID 用有符号 64 位；token/耗时列为 PostgreSQL INT，不能直接写入超范围的 Rust usize/u64。
- Go 服务金额承载为 float64，但 `UsageBillingCommand.Normalize` 把五种扣费金额用 decimal 最短十进制转换、half-away-from-zero 舍入到 8 位，防止 balance 减法与 quota 加法在第 9 位独立舍入造成反向误差。见 `backend/internal/service/usage_billing.go:52-107`。
- **先生成 fingerprint，再做金额量化**，顺序是历史幂等兼容的一部分（同文件 `56-62`）。Rust 宜用精确 decimal/定标数操作 SQL 参数，但若重放 Go 命令，不能改变 Go 原始金额 `%0.10f` 的指纹字节。
- fingerprint 为 SHA256 hex：按固定顺序拼接 user/account/key、trim 后 account_type/model/service_tier/reasoning_effort、billing_type、token/image 数、media_type、subscription_id（NULL=0）和五种原始金额（各固定 10 位），非空 payload hash 再 `|hash`；见同文件 `110-150`。不要改成 JSON hash，不能先 round 再 hash。
- usage log 写入的 ActualCost 来自 cost 原值，写入路径并没有自动调用上述命令量化；见 `backend/internal/service/gateway_usage_billing.go:1528-1536`、`backend/internal/repository/usage_log_repo_insert.go:1347-1355`。不能声称所有日志都已严格等于 8 位实际扣款；要在 golden 数据中同时核对 10 位明细和 8 位扣账，不擅改存量类型。

### 4.3 当前原子边界与失败语义

`usage_billing_repo.Apply`：Normalize → 必须有非空 request_id → BeginTx → claim dedup → 更新订阅/余额/key/账户额度 → Commit。任一步失败 rollback；重复键不更新任何金额，返回 Applied=false。见 `backend/internal/repository/usage_billing_repo.go:22-63,174-215`。

仓储对同时非零的 SubscriptionCost 与 BalanceCost 会同时应用，并不互斥；通常由上层构造命令选择其中一种。不能在 Rust 仓储中擅自丢掉一个维度。

claim 的细节不能合并掉（同文件 `69-109`）：

1. INSERT 热 dedup `ON CONFLICT (request_id,api_key_id) DO NOTHING RETURNING id`。
2. 无返回行：读热表 fingerprint；trim 后相同为重放，不同为 ErrUsageBillingRequestConflict。
3. 热表插入成功仍须查 archive；同指纹是历史重放，不同是冲突。该分支不提交，让本次热插入 rollback。
4. 不要只靠 usage_log 唯一索引去重扣费，也不要删除 archive 后宣称长期幂等。

余额先尝试 `WHERE balance >= amount` 扣款；若没有行，再对未删除 user 无余额门槛扣款并标记 overdrafted；用户不存在才报错。**调用已发生的成本仍记债**，不是额度不够就忽略扣费。见同文件 `245-275`。key/账户已删除时跳过它们自身的配额计数，不阻止其余账务；user 或订阅缺失则出错 rollback；见同文件 `174-215,217-242`。

key quota 累加只有 active 且本次从 quota 以下跨到 >=quota 才改 status 为 quota_exhausted，不覆盖 disabled/expired；见同文件 `418-445`。key 窗口写法：5h/24h/7d 过期重计，5h 起点 NOW()，1d/7d 起点 date_trunc('day',NOW())；NULL 起点在这段 SQL 中保留旧 usage 后加本次，再初始化起点，而服务读 NULL 起点视为过期。见同文件 `448-459`、`backend/internal/service/api_key.go:24-28,116-137`。这是必须用边界测试显式确认的现状，不可静默“修正”。

**usage log 不在上述扣费事务里**：正常先 apply billing，再单独 best-effort 写 usage；billing 出错时写 ActualCost=0 的 usage 并返回错误，见 `backend/internal/service/gateway_usage_billing.go:897-925`。日志写入 ON CONFLICT DO NOTHING，见 `backend/internal/repository/usage_log_repo_insert.go:228-302`。队列满会受 ctx 约束阻塞，不是立即丢弃（同文件 `202-216`）。因此存在已扣账但日志未落的崩溃窗口；`billing_usage_entries` 的存在不能证明消除了窗口。

request ID 选择为强制 money-event ID 优先，然后 `client:<id>`、`local:<id>`、upstream、生成值；见 `backend/internal/service/gateway_usage_billing.go:223-252`。日志 request_id 64 与 dedup 255 的容量不同，不得通过静默截断来“修好”——可能合并无关账务。模型 requested/upstream/display 字段也不可混为一列（写入回退见 `backend/internal/repository/usage_log_repo_insert.go:1307-1334`）。

## 5. 历史迁移器必须保留的规则

来源：`backend/internal/repository/migrations_runner.go`。

1. 迁移记录表不是 `_sqlx_migrations`：`schema_migrations(filename TEXT PRIMARY KEY, checksum TEXT NOT NULL, applied_at TIMESTAMPTZ DEFAULT NOW())`（18-29）。filename 是完整文件名，包括同数字前缀和字母后缀，不能只取整数版本。
2. 拿专用连接做 session advisory lock，ID **694208311321144027**；`pg_try_advisory_lock` 每 500ms 重试并响应取消；释放使用独立 5 秒 context，同一连接 unlock，再归还连接。不能使用只活到某次事务结束的 xact lock，也不能把锁连接提前还池。见 `48-53,146-163,577-605`。
3. `*.sql` 按完整文件名字典序执行；Go `strings.TrimSpace` 后空文件跳过；checksum 是 **trim 后文本字节的 SHA256 小写 hex**，不是原文件 SHA256，也不做内部 CRLF→LF 规范化。见 `176-199`。Rust 若实现 trim，需要与 Go Unicode TrimSpace 语义对齐。
4. 已记录文件：checksum 相同跳过，不同默认启动失败；不自动更新历史 checksum。例外只允许文件名和 DB/file 两个 checksum 都在该文件的已知集合内；是双向已知版本集合比较，不是“旧值任意可用”。完整白名单见 `76-101`；判定见 `482-500`。移植时按原表逐条复制，并用 golden fixtures 验证，不能省略成全局 ignore。
5. 普通 migration：同一事务执行内容并 INSERT schema_migrations，任一步失败 rollback（`260-282`）。
6. `*_notx.sql`：仅支持独立执行 CREATE/DROP INDEX CONCURRENTLY，CREATE 要 IF NOT EXISTS，DROP 要 IF EXISTS；禁止 BEGIN/COMMIT/ROLLBACK、禁止混入普通 SQL；普通文件出现 CONCURRENTLY 也拒绝。见 `503-545`。一个文件的全部语句执行成功后才单独记录该文件迁移；中途崩溃须可重跑，见 `229-257`。其 splitter 只是按分号分割（`547-556`），不要假装它支持任意 procedural SQL。
7. 某些 notx migration 重试前要删除 invalid index；支付 out_trade_no 唯一索引还做重复检查。已知迁移分支见 `295-318`，invalid 判定必须 `NOT pg_index.indisvalid`（`384-397`）。不要无条件重建所有索引。
8. 创建/对齐 `atlas_schema_revisions` 是独立历史兼容行为：检测 legacy 记录表后，Atlas 表不存在则创建，表空才插一条 baseline；baseline 来自文件名排序最后一份 migration 及其 trim 后 checksum，type=1、applied=total=0；不是每个文件各建一条 Atlas revision。见 `31-46,165-174,400-438,453-471`。
9. `035_usage_logs_partitioning.sql:1-4,13-28` 不自动把普通 usage_logs 转分区表；只在本来已分区时补月份。Rust 启动不能自行转换或假设所有安装都分区。

**首期策略建议（不是已实现事实）：**连接已由固定上游迁移链初始化的库，只做 schema/version/约束能力检查，不抢着创建另一套迁移元数据。新库初始化或自动迁移功能必须先单独移植并测试以上规则；未知 schema、checksum 异常 fail closed，不能临时根据 Ent 重新建库。

## 6. 首个 Rust 持久化链路：最小兼容 SQL 设计

### 6.1 明确首个支持边界

建议第一条受控验证链路为：**已迁移的本地测试库 → DB key 鉴权 → 明确 standard 分组 → 普通 apikey 账户候选 → 非流式 token 文本调用 → 已验证定价 → 幂等余额/key 配额结算 → usage 查询可见**。以下 SQL 的参数均绑定，任何 credential、原 key、IP、原请求体不得打印。

账户模型/代理/平台/组定价必须由应用层验证。首期未实现订阅、窗口限速、账号 JSON 配额、平台额度、特殊倍率/渠道/高峰定价、shadow、复合路由等时，要明确报告 unsupported 并拒绝对应配置；不能无条件回退 standard、给空价格、当免费请求。下面的 SQL 片段只展示已核验列，不是可绕过这些门的完整业务实现。

### 6.2 只读鉴权投影

下例是最小投影，不做硬编码 SQL 状态过滤，以便应用保持 USER_NOT_FOUND、GROUP_DELETED、KEY_DISABLED 等区别。`$1` 是已按 ingress 规则提取的 key：

```sql
SELECT k.id AS api_key_id, k.user_id, k.group_id, k.status AS key_status,
       k.quota, k.quota_used, k.expires_at,
       k.ip_whitelist, k.ip_blacklist,
       k.rate_limit_5h, k.rate_limit_1d, k.rate_limit_7d,
       k.usage_5h, k.usage_1d, k.usage_7d,
       k.window_5h_start, k.window_1d_start, k.window_7d_start,
       u.id AS live_user_id, u.status AS user_status,
       u.balance, u.concurrency, u.role, u.restrict_public_groups,
       g.id AS live_group_id, g.status AS group_status,
       g.platform, g.subscription_type, g.is_exclusive, g.rate_multiplier,
       g.daily_limit_usd, g.weekly_limit_usd, g.monthly_limit_usd,
       EXISTS (SELECT 1 FROM user_allowed_groups ug
               WHERE ug.user_id = u.id AND ug.group_id = g.id) AS explicitly_allowed
FROM api_keys k
LEFT JOIN users u ON u.id = k.user_id AND u.deleted_at IS NULL
LEFT JOIN groups g ON g.id = k.group_id AND g.deleted_at IS NULL
WHERE k.key = $1 AND k.deleted_at IS NULL;
```

应用按第 2 节验证。生产兼容投影还须补齐 `GetByKeyForAuth` 的配置字段；不是从这个简化投影看不到值就视为功能未启用。不要 SELECT * 取 password_hash；鉴权 key 只作查询参数，不回传。

### 6.3 只读账户候选

下例 `$1=group_id, $2=platform, $3=同一次选择的时间快照`。排序与 repository 容量 SQL 一致；真正执行前仍需应用层 quota/特性检查和并发槽：

```sql
SELECT a.id, a.platform, a.type, a.credentials, a.extra, a.proxy_id,
       a.concurrency, a.load_factor, a.rate_multiplier,
       a.parent_account_id, a.quota_dimension,
       ag.priority AS group_priority, a.priority AS account_priority
FROM account_groups ag
JOIN accounts a ON a.id = ag.account_id
WHERE ag.group_id = $1 AND a.platform = $2
  AND a.deleted_at IS NULL AND a.status = 'active' AND a.schedulable = TRUE
  AND (a.temp_unschedulable_until IS NULL OR a.temp_unschedulable_until <= $3)
  AND (a.expires_at IS NULL OR a.expires_at > $3 OR a.auto_pause_on_expired = FALSE)
  AND (a.overload_until IS NULL OR a.overload_until <= $3)
  AND (a.rate_limit_reset_at IS NULL OR a.rate_limit_reset_at <= $3)
ORDER BY ag.priority ASC, a.priority ASC, a.id ASC;
```

不要在上游 HTTP 调用整个时长持有数据库事务或 FOR UPDATE 锁。数据库连接池、并发槽、受保护内存预算是不同资源限额。

### 6.4 扣费事务模板（分支由 Rust 控制）

所有片段必须在**同一连接同一事务**内按分支执行。参数编号在每个片段内独立：

```sql
BEGIN;
-- $1=request_id, $2=api_key_id, $3=按上游规则得到的 fingerprint
INSERT INTO usage_billing_dedup (request_id, api_key_id, request_fingerprint)
VALUES ($1, $2, $3)
ON CONFLICT (request_id, api_key_id) DO NOTHING
RETURNING id;
```

无返回行时执行下句，trim 后比较 fingerprint：相同 ROLLBACK 返回 Applied=false，不同 ROLLBACK 返回冲突，绝不继续扣费。

```sql
SELECT request_fingerprint FROM usage_billing_dedup
WHERE request_id = $1 AND api_key_id = $2;
```

INSERT 有返回行时仍执行 archive 查询；存在时按相同/不同指纹返回重放/冲突并 ROLLBACK，不存在才继续：

```sql
SELECT request_fingerprint FROM usage_billing_dedup_archive
WHERE request_id = $1 AND api_key_id = $2;
```

标准余额：`$1` 为按第 4.2 节量化过的 positive balance_cost，`$2=user_id`。首先：

```sql
UPDATE users SET balance = balance - $1, updated_at = NOW()
WHERE id = $2 AND deleted_at IS NULL AND balance >= $1
RETURNING balance;
```

若没有返回行，再执行（保留上游透支记债语义）；仍无行则 rollback/UserNotFound：

```sql
UPDATE users SET balance = balance - $1, updated_at = NOW()
WHERE id = $2 AND deleted_at IS NULL
RETURNING balance;
```

仅当命令启用 key quota 且费用 >0 执行（`$1=key_quota_cost, $2=api_key_id`；不假定它永远等于其他维度）：

```sql
UPDATE api_keys
SET quota_used = quota_used + $1,
    status = CASE WHEN quota > 0 AND status = 'active'
                       AND quota_used < quota AND quota_used + $1 >= quota
                  THEN 'quota_exhausted' ELSE status END,
    updated_at = NOW()
WHERE id = $2 AND deleted_at IS NULL
RETURNING quota > 0 AND quota_used >= quota AND quota_used - $1 < quota AS crossed_quota;
```

key 行已删除时跳过本项而非回滚整个已发生调用的账务；不能因此跳过用户扣款。若支持 key rate 窗口，应逐字兼容 `usage_billing_repo.go:448-459`；首期若不支持则必须在调用前拒绝配置，不可以只略过写入。

订阅分支未来加入时**替代** balance_cost，不默认同时扣两次；`$1=subscription_cost, $2=subscription_id`：

```sql
UPDATE user_subscriptions us
SET daily_usage_usd = us.daily_usage_usd + $1,
    weekly_usage_usd = us.weekly_usage_usd + $1,
    monthly_usage_usd = us.monthly_usage_usd + $1, updated_at = NOW()
FROM groups g
WHERE us.id = $2 AND us.deleted_at IS NULL
  AND us.group_id = g.id AND g.deleted_at IS NULL;
```

订阅写入 0 行是 SubscriptionNotFound/rollback；不要在结算时额外要求 status active/expires_at > NOW()，已完成调用可能跨过订阅过期瞬间。账号 quota JSON 与阈值跨越 outbox 也必须在本事务内；未支持该功能的首阶段不能选用这类账号。全部效果成功才 `COMMIT`。提交响应丢失属于**结果未知**，以原 request ID/fingerprint 重试；不能换 ID 再扣一次。

### 6.5 usage 明细追加与恢复边界

对普通非流式 token 请求的最小明细示例（`$1..$6=user,key,account,request_id,model,requested_model`；`$7=group_id`；其余为对应计量/成本快照）：

```sql
INSERT INTO usage_logs
    (user_id, api_key_id, account_id, request_id, model, requested_model,
     group_id, input_tokens, output_tokens, cache_creation_tokens, cache_read_tokens,
     input_cost, output_cost, cache_creation_cost, cache_read_cost, total_cost,
     actual_cost, rate_multiplier, account_rate_multiplier,
     billing_type, request_type, stream, openai_ws_mode, created_at)
VALUES
    ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
     $12, $13, $14, $15, $16, $17, $18, $19, 0, 1, FALSE, FALSE, $20)
ON CONFLICT (request_id, api_key_id) DO NOTHING
RETURNING id, created_at;
```

这里 billing_type=0 为余额、request_type=1 为同步；订阅为 billing_type=1，request_type 为 0 unknown/1 sync/2 stream/3 WSv2/4 cyber-blocked/5 live（见 `backend/internal/service/usage_log.go:8-22`；DB 最新检查见 `backend/migrations/188_allow_live_usage_request_type.sql:1-6`）。映射/流式/缓存细分请求必须扩充真实字段，不伪装成上例。实际 writer 所有列/type 对齐清单见 `backend/internal/repository/usage_log_repo_insert.go:19-91`。

首期可只用本地生成且能同时装入 VARCHAR(64)/VARCHAR(255) 的稳定 request ID；若接入客户端/上游 ID，必须先核对长度契约，不能截断。不要用 `ON CONFLICT` 成功证明扣费成功，二者幂等边界不同。

与上游完全同序时该 INSERT 在扣费 COMMIT 之后独立执行，因而需要日志失败的可观测告警和受界重试。若 Rust 决定把 usage INSERT 放进同一事务以消除崩溃窗口，这是**有意加强原子边界的设计变更**，需测试 FK/日志字段失败是否阻断已发生调用的记债，不能悄悄宣称与上游一模一样。首条链路发布前必须明确选择和验证持久重试方案；仅内存队列不能提供进程崩溃后的账务恢复保证。

## 7. 原始本地验收清单（当前执行证据见 RUST_DB_VALIDATION.md）

所有测试使用一次性本地 PostgreSQL 和匿名合成 fixture；不访问生产库，不下载镜像/安装组件。已有可用环境才能运行。测试数据库应由基线完整 migration 链初始化，fixture 不得重造一个与真实表不同的“简易 schema”。

| 测试 | 必须观察的结果 |
|---|---|
| key 状态矩阵 | active/disabled/unknown/expired/quota_exhausted；基础鉴权 vs usage/billing skipBilling 的差异保持，缺 user/停用 user/删 group/停用 group 不误放行。 |
| soft-delete 与重用 | raw SQL 每个 alias 过滤 deleted_at；soft-delete 不物理级联；删除 key tombstone 后同值新 key 不关联旧 ID/历史账；邮箱/组名/订阅的 active 部分唯一仍生效。 |
| allowed-group | 普通公开组、专属组、restricted public 用户、订阅组分别验证；旧 allowed_groups 数组列不存在也能工作。 |
| key 过期/额度 | quota=0、接近限额、恰到限额、超额、NULL expiry、时间等于 expiry（key 严格大于才过期）；disabled/expired 不能被结算跨阈值改回其他状态。 |
| 账户候选 | 两层 priority、未删除、paused、temp/overload/rate reset 等于 now、expiry 等于 now、auto_pause=false；SQL 候选通过但 JSON quota 耗尽仍不可选；首阶段特殊配置显式 unsupported。 |
| 余额和订阅路由 | 同一个请求仅扣实际选择目标；余额不足仍记债且返回 overdrafted；订阅用 ActualCost 而非 TotalCost；免费倍率 0 不发生虚假消费。 |
| 精度 | `0.000078125` 量化为 `0.00007813`，balance 与 key quota 的 delta 同为 8 位；usage 10 位原值单独验证；0、半边界、最大 NUMERIC 范围、非有限/溢出输入应有显式处理。 |
| 指纹黄金向量 | 按 Go 字段顺序/trim/十位格式/sha256 逐字对照；量化前后生成顺序、NULL subscription=0、payload hash 有无；同 request/key 不同 token/amount/payload 必须冲突。 |
| 并发幂等 | 多连接同 request/key/fingerprint 并发只有一次 effects；同 key 不同 fingerprint 冲突；相同 request_id 换 api_key_id 可独立结算。 |
| 冷热去重 | 热重复、仅 archive 相同指纹、archive 冲突、两个表都有记录；archive 命中不遗留本次新增热行，不重复扣费。 |
| 事务回滚与未知提交 | dedup 后、balance 后、key quota 后、outbox 写入故障均全回滚；提交已发出时断链后以原 ID 重试不双扣；不能把 unknown 当 definite failure 换 ID。 |
| 消失实体 | user/订阅缺失使事务回滚；key/账户 soft-delete 后自身 quota 写入跳过但其他账务继续；usage FK/硬删除情况单独观察，不猜测成功。 |
| 三种窗口 | 订阅日历日/一次性日/7日与30日尾段/CAS reset 竞争；key 5h/1d/7d NULL 起点、恰好过期、DB session 时区的 date_trunc；账号 quota fixed/rolling。 |
| 账务与明细分离 | billing 成功后日志写失败/进程终止；再次处理不会重复扣，但能观察/恢复日志缺口；usage INSERT 重复不增加明细；request ID 64/255 边界不截断。 |
| schema/checksum | 两实例并发迁移同锁序列化；取消及时返回且解锁；普通 migration 失败不留记录；同名同 checksum 跳过；未知 checksum 拒绝；白名单双向组合只允许已知集合。 |
| notx/Atlas | 并发建索引中断后的 invalid index 清理；禁止 notx 混普通 SQL；成功后才记 filename；空 Atlas 表 baseline 一次写入，已有 baseline 不重写；同数前缀/字母后缀文件严格字典序。 |
| PostgreSQL 类型/约束 | 用 information_schema/pg_catalog 对比上述真实列类型、nullable、unique/partial index、FK 和 request_type CHECK；同样验证普通表/手工分区安装，不由 Ent schema 反推线上类型。 |

上游已有测试可作定位入口而非本轮运行证据：`backend/internal/repository/usage_billing_repo_integration_test.go`、`backend/internal/repository/migrations_schema_integration_test.go`、`backend/internal/repository/migrations_runner_notx_test.go`。Rust 实现各行为时仍要按 TDD 真运行行为失败 RED → GREEN；这份只读设计文档不代替那些测试。
