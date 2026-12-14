# Sub2API Rust 重构

开发分支：[`rust-rewrite`](https://github.com/FPR0411/sub2api/tree/rust-rewrite)。上游兼容基线：官方 `v0.2.28`（`aa5d53fe81509314f371d53e3b3aa6495ac88b00`）。

**仍是基础层开发阶段，不是可替换生产环境的网关，还没有对外测试 Release。** 目标是完整替换 Go 后端，保留现有前端与业务兼容性；不会把“Rust 转发壳 + Go 后台”作为完成状态。

## 当前范围

- 独立 Rust HTTP 程序，默认只监听 `127.0.0.1:8080`，不启动 Go 后端。
- `/health` 返回 `{"status":"ok"}`；`/readyz` 明确返回未就绪，不将基础健康冒充业务就绪。
- 配置文件限 1 MiB，拒绝未知字段、非法预算/超时、过短密钥和非本机明文 HTTP 上游；错误不回显密钥，兼容 Windows UTF-8 BOM。
- 静态开发密钥先做 SHA-256，再做常量时间比较。缺失或错误密钥在读取请求体和联系上游前拒绝。**这不是原版数据库鉴权的替代品。**
- `rust/resource`：共享字节预留、溢出检查与 RAII 归还；`rust/protocol`：有界 LF/CRLF SSE 增量解析及 OpenAI Chat/Responses usage 只读提取，不估算缺失用量或价格。
- `rust/server`：真实 HTTP JSON/SSE 传输测试，保留正文原始字节，限制请求/非流式响应/上游数据块，预算耗尽立即拒绝，不建无界等待队列。下游取消会关闭上游，网络帧仍持有字节时不会提前归还预算。共享连接池、禁用重试/重定向、隔离入站凭据，提供请求体、上游头部和流式读取超时。

### 面板分组接口

显式配置本机 PostgreSQL 面板后，`GET /api/v1/groups/rates` 返回当前用户的专属倍率，`GET /api/v1/groups/available` 按普通分组授权或有效订阅列出可绑定的活跃分组。两者都要求认证，复用有界连接池；超限返回错误，不返回截断结果。可用分组只投影用户侧字段，按请求语言选择名称和描述，不返回翻译表或管理字段。

已在专用测试库先复现两个路由均返回 `404`，实现后通过真实 PostgreSQL HTTP 回归：

```powershell
$env:SUB2API_LOCAL_DB_TESTS='1'
cargo test -p sub2api-server --test panel_postgres --offline --locked -- --ignored --test-threads=1
```

新增的 `PUT /api/v1/user` 支持当前用户修改用户名、余额通知开关、余额阈值和头像。空白头像会清除，非正数阈值恢复系统默认，省略或为 `null` 的字段保留原值。头像支持 HTTP(S) 地址和内嵌图片，超过 20 KiB 的内嵌图片会尝试压缩为 JPEG。单次正文上限 256 KiB，压缩图片的宽高各限 1024 像素。资料、头像、邮箱身份补写和成功审计一起提交。

`PUT /api/v1/user/password` 验证当前密码后替换 bcrypt 哈希，旧密码与已签发的访问、刷新令牌随即失效。相同旧哈希上的并发更新只允许一次提交，成功审计不包含密码或令牌。

`GET /api/v1/user/platform-quotas` 读取当前用户的平台配额。日、周窗口按服务器时区计算，月窗口滚动 720 小时。过期用量只在响应中归零，无配额时返回空数组。Rust 单次最多返回 1,000 条，超限返回错误。

`GET /api/v1/user/totp/status` 返回个人启用状态、可选的启用时间和全局开关。`GET /api/v1/user/totp/verification-method` 返回当前设置对应的校验方式，管理员始终使用密码。

本地实验配置的 `panel.totp_encryption_key` 使用与 Go 相同的加密密钥，由 64 个十六进制字符组成。全局和个人均启用 TOTP 时，密码登录返回五分钟有效的挑战，`POST /api/v1/auth/login/2fa` 校验通过后签发令牌。挑战与错误次数保存在当前进程中，重启会清空。

密码登录完成后（启用 TOTP 时须先通过动态码），Rust 会检查当前账号原有的邮箱身份。只有来源为 `auth_service_dual_write`、开启 `auth_source_default_email_grant_on_first_bind=true` 且尚未领取时，才会补发首次绑定奖励。登录时新补建的邮箱身份不参与。余额、并发数、订阅和领取记录一起提交，不增加累计充值。发放失败不阻断登录；修正设置后，下一次登录会重新检查。登录响应保留发放前的用户快照，刷新个人资料可查看新余额。这不包括新绑、换绑邮箱或第三方登录。

已登录用户可通过 `POST /api/v1/user/account-bindings/email/send-code` 向目标邮箱申请验证码。即使公开注册已关闭，仍可发码。绑定必须符合邮箱黑名单和域名白名单，不适用注册时的域名配额例外。可以使用自己的邮箱别名，但不能使用其他账号占用的地址或收件箱。验证码只发往提交的具体地址，和公开注册共用该地址的 60 秒冷却时间。实验版仅支持本地回环 SMTP，验证码保存在当前进程中。发码不预留地址，也不会更改邮箱或密码。

收到验证码后，通过 `POST /api/v1/user/account-bindings/email` 提交 `email`、`verify_code` 和 `password`。从第三方占位邮箱首次绑定真实邮箱时设置密码；已有真实邮箱时，换绑必须提供当前密码。验证码校验通过即消耗，之后若密码不正确或邮箱策略不允许，需要重新申请。邮箱、密码哈希、身份记录、适用的首次绑定奖励和成功审计一起提交。换绑不会重复发放奖励。成功后接口返回新资料，旧访问令牌失效，当前进程会清除该用户的刷新会话，请用新邮箱重新登录。

`POST /api/v1/user/auth-identities/bind/start` 仅生成第三方绑定地址。登录后提交 `provider`（`linuxdo`、`oidc`、`wechat` 或 `dingtalk`）和可选的 `redirect_to`，默认返回路径为 `/settings/profile`。接口不会写入身份、设置 Cookie 或访问第三方。原 Vue 页面自行拼接地址。

Vue 实际调用的 `POST /api/v1/auth/oauth/bind-token` 已接入。通过鉴权后返回空的 204 响应，并设置仅限 `/api/v1/auth/oauth` 路径的 HttpOnly Cookie，有效期 10 分钟。

`GET` 和 `POST /api/v1/auth/oauth/linuxdo/start` 已支持发起 LinuxDo 登录。GET 返回 302，POST 返回 Vue 所需的 `data.authorize_url`，后端不跟随跳转。POST 按直连 IP 在单进程内每分钟最多 20 次，请求体上限 16 KiB，读取超时 2 秒。仅开启 Turnstile 不影响该入口；启用腾讯或阿里云验证码时返回 `501 CAPTCHA_UNSUPPORTED`，多个验证码服务同时启用时返回 `503 CAPTCHA_PROVIDER_CONFLICT`。登录会清除旧绑定目标。普通 JSON 配置下，通过校验的登录回调仍返回 `501 LINUXDO_LOGIN_UNSUPPORTED`，不创建账号或签发登录令牌。显式传入 `intent=bind` 或 `intent=bind_current_user` 时还需校验绑定 Cookie。

`GET /api/v1/auth/oauth/linuxdo/bind/start` 已支持发起 LinuxDo 绑定。它会重新校验 Cookie 对应的用户，清除交接 Cookie，并返回 302 授权地址。开关、客户端 ID、密钥和回调地址读取现有 PostgreSQL 设置。可在 Rust 的 `linuxdo_connect` 中配置 `use_pkce`（默认关闭）、`scopes`（默认 `user`），或用数字回环地址覆盖 `authorize_url` 做本地测试。后端不会跟随跳转。

`GET /api/v1/auth/oauth/linuxdo/callback` 已接入回调校验。授权被拒绝、缺少参数或状态不匹配时，会跳转到原 Vue 回调页显示错误。默认配置下，绑定校验通过后仍返回 `501 LINUXDO_EXCHANGE_UNSUPPORTED`，不会请求服务商、创建待授权会话或更改账号绑定。

仅在隔离测试中，可通过 `linuxdo_connect.local_token_mock` 指定 `client_secret_post`、`client_secret_basic` 或 `none`。模拟交换只接受约定的合成凭据和 `mock-` 前缀授权码，请求发到本机模拟授权端点同源的 `/oauth2/token`。不要修改现有部署的密钥来运行测试。只开启令牌模拟时，交换成功后返回 `501 LINUXDO_USERINFO_UNSUPPORTED`。

绑定流程同时设置 `linuxdo_connect.local_userinfo_mock: true` 后，后端会向同一本机模拟服务发送 `GET /api/user`。令牌交换和资料请求共用 2 秒超时，每个响应体上限 64 KiB。账号邮箱由 LinuxDo 用户标识生成，不使用服务商返回的邮箱匹配本地账号。资料校验成功后返回 `501 LINUXDO_PENDING_UNSUPPORTED`，不创建待授权会话或写入账号绑定。

隔离测试已验证待授权会话写入：仅 Rust 测试程序可在进程内为指定测试库的合成用户开启，普通 JSON 配置不能开启。会话有效期 15 分钟，事务提交成功后才发送 10 分钟有效的 Cookie。这不代表已完成身份绑定或登录。

隔离测试中，已绑定 LinuxDo 的合成账号可通过登录回调创建 `intent=login` 的待授权会话。后端按 `provider_type`、`provider_key` 和 `provider_subject` 精确匹配，锁定用户后再次核对归属。`resolved_email` 取自本地账号，不按第三方邮箱认定身份。登录会话不能用于确认绑定。回调本身不发放首次绑定权益或登录令牌。

`POST /api/v1/auth/oauth/pending/exchange` 默认只校验会话，不写入数据库。每个直连 IP 在单进程内每分钟最多请求 20 次。会话不存在、已使用、已过期或浏览器不匹配时，仅清除两枚待授权 Cookie。符合条件的 LinuxDo 当前用户绑定会话在尚未做出选择时，可返回 `200` 和 Vue 所需的昵称或头像建议，不会修改账号。普通配置下，提交采纳或拒绝的选择、登录等尚未实现的流程仍返回 `501 PENDING_AUTH_COMPLETION_UNSUPPORTED`，保留会话和 Cookie。

隔离测试中，未绑定的 LinuxDo 账号如果匹配到唯一的合成测试邮箱，交换接口返回 `choose_account_action_required`；如果没有匹配且要求验证或补填邮箱，则返回 `create_account_required`。同一邮箱匹配多个账号时报冲突。这两个步骤只提示前端显示哪个页面，不证明账号归属。即使提交了昵称和头像选择，也不会注册、绑定、签发令牌或消费会话。

`POST /api/v1/auth/oauth/pending/send-verify-code` 在单进程内每个直连 IP 每分钟最多请求 5 次。在隔离测试中，邮箱匹配唯一活跃测试账号时，接口直接返回 `auth_result: pending_session` 和账号选择状态，不发邮件。

只有测试代码显式指定本机 SMTP 收件器后，才能向新的 `@example.invalid` 测试邮箱发码。常规 JSON 配置不能开启此功能。接口会检查邮箱黑名单、域名白名单和配额，收件器接受邮件后才返回 `data.countdown: 60`。发码不代表邮箱已验证，也不会创建账号或消费会话。

`POST /api/v1/auth/oauth/pending/bind-login` 默认只检查请求和浏览器会话，每个直连 IP 在单进程内每分钟最多请求 10 次。请求体中的令牌不能替代两枚临时 Cookie。会话无效时清除这两枚 Cookie；检查通过时保留会话并返回 `501`。只有隔离测试中签发回执的 LinuxDo 模拟程序可以另行启用合成账号的密码、目标账号和后台模式检查，运行时 JSON 不能开启。即使密码正确也不会提交绑定、发起二次验证或签发令牌。隔离测试还会在数据库事务内锁定待处理会话、用户和登录设置，等待结束后重新核对身份归属和邮箱唯一性。未启用 TOTP 的合成账号通过检查后，会在同一事务内依次预演新增身份、采纳昵称、发放首绑奖励（余额、并发额度和订阅）和采纳头像，复核配置及身份归属后回滚。这些记录不会保留，但 PostgreSQL 序列号可能递增。

存储层另有一个仅限隔离库的提交方法，用于验证身份绑定、首绑奖励和待处理会话消费能否一起提交或回滚。HTTP 入口未调用该方法，不签发登录凭据。

`POST /api/v1/auth/oauth/pending/create-account` 已接入请求校验和已有账号分流，每个直连 IP 在单进程内每分钟最多请求 10 次。隔离测试中，邮箱匹配已有账号时只返回账号选择状态，不会登录或绑定。新邮箱先检查后端模式和人机验证配置。指定本机测试收件器后，还会检查注册开关、保留域名和邮箱验证码。验证码只对实际收件地址有效，并发请求共用 5 次错误尝试额度。

验证码正确后，接口会依次检查邀请码、邮箱别名冲突和域名配额。如果此时已有人注册了完全匹配的邮箱，接口会返回账号选择状态；仅别名冲突不会提示关联账号。预检结束前会重新核对原浏览器会话、第三方身份归属和注册策略，邮箱验证不会延长授权会话。默认情况下，预检通过仍返回 `501`，不消费邀请码或邮箱验证码。

只有隔离测试代码同时开启 `local_signup_fixture`、`local_login_fixture` 和 `local_pending_fixture`，并指定本机测试收件器，才能为 `rust-panel-<数字>-<数字>-<数字>@example.invalid` 创建测试账号。成功时清除两枚临时 Cookie，直接返回 `access_token`、`refresh_token`、`expires_in` 和 `token_type`，不包装 `data`。JSON 配置不能开启此功能，不支持真实 LinuxDo 注册。

对于同一模拟实例为已绑定账号签发的 LinuxDo 登录会话，交换时会只读复查浏览器、有效期、账号状态、后端模式和绑定归属。账号状态必须严格为 `active`，后端模式仅允许 `admin`。登录回执与数据库记录不一致时拒绝继续，不会转入绑定流程。仅开启待授权会话测试时，复查通过仍返回 `501`。

测试代码另行开启 `local_login_fixture` 后，已绑定的合成账号可在登录时分别选择是否采纳昵称和头像。新登录选择中，未传或为 `null` 的项目保留原资料。后端只从加锁复查后的会话取值，不接受请求中自定义的昵称或头像地址。资料更新、选择记录和一次性会话消费在同一事务中提交，不发放 LinuxDo 首次绑定奖励。只有确认提交后才返回访问令牌和刷新令牌。开启 TOTP 的账号不走这条路径。此开关不能通过 JSON 启用，不支持真实 LinuxDo 登录。

仅隔离测试支持确认绑定：同一个模拟回调实例签发会话后，必须明确提交 `adopt_display_name` 和 `adopt_avatar` 两个布尔值。可以只换昵称、只换头像、两者都换或都保留。新昵称取自会话，去除首尾空白后最多保留 100 个 Unicode 码点。新头像仅保存会话中经校验的 LinuxDo HTTPS 地址，后端不下载图片。选择换头像但没有合格的建议地址时返回 501，不清除原头像。身份绑定、资料更新、选择记录、首次绑定奖励和会话消费在同一事务中提交，不签发登录令牌。真实服务商绑定仍未开放。

`POST /api/v1/auth/logout` 会撤销提交的本地刷新令牌，并按 Go 原路径清除 23 个 Cookie。仅当请求同时携带匹配的待授权会话和浏览器凭据时，才会尝试将有效记录标记为已使用，并清除暂存的登录令牌。退出成功不代表数据库中的待授权记录一定已更新。若携带 Go 清理清单外的钉钉、邮箱 OAuth 或优惠码 Cookie，本地清理后仍返回 501。

已登录用户可通过 `DELETE /api/v1/user/account-bindings/{provider}` 解绑 LinuxDo、OIDC、微信或钉钉。不能通过该接口删除邮箱，也不能移除最后一种登录方式。第三方注册账号显示了邮箱，不代表一定能用邮箱登录。重复解绑已不存在的身份只返回当前资料，不会撤销新会话。

实际解绑时，Rust 在同一事务中移除该账号在指定平台的全部身份和关联渠道、保留历史资料采纳决定，并撤销该账号的 MCP 授权。提交成功后清除当前进程的刷新会话，正在轮换的刷新令牌也不能重新签发。**解绑不会更改邮箱或密码，所以已签发的访问令牌不会仅因解绑而立即失效。** 这不代表已实现分布式注销或第三方 OAuth 登录。

主动撤销全部会话时，使用当前账号的访问令牌调用 `POST /api/v1/auth/revoke-all-sessions`，无需请求体。接口先清除该账号在当前进程的刷新会话，再撤销数据库中的 MCP 授权。若第二步失败，接口返回 500，已清除的刷新会话不会恢复，可重试撤销。该操作不解绑身份、不修改密码，也不会让已有访问令牌立即失效；客户端应清除本地登录凭据并重新登录。

开启 `session_binding_enabled` 后，面板会核对已绑定访问令牌的连接 IP 和 User-Agent。指纹不符时返回 `401 SESSION_BINDING_MISMATCH`，只撤销本进程中该次登录及其轮换产生的刷新令牌，不影响其他登录和 MCP 授权。接口会尝试记录 `auth.session_binding.mismatch` 安全事件；审计写入失败不会放行请求。没有绑定指纹的旧令牌仍按原规则校验。目前只使用直接连接地址，不信任客户端提供的转发头，尚未实现完整的可信代理配置。

`POST /api/v1/user/totp/setup` 校验身份后返回五分钟有效的设置会话和验证器链接。`POST /api/v1/user/totp/enable` 验证动态码后，在同一事务保存加密密钥、启用状态和成功审计。`POST /api/v1/user/totp/disable` 校验身份后清除加密密钥和启用时间，并记录成功审计，账号随后可用密码登录。

启用邮箱验证时，普通账号通过 `POST /api/v1/user/totp/send-code` 向当前邮箱申请验证码，用于设置或停用 TOTP。验证码在当前进程中保存 15 分钟，60 秒内不能重复发送，第五次错误后需重新申请。管理员设置和停用 TOTP 时使用密码。实验版读取 PostgreSQL 的 `smtp_*` 设置，仅支持无认证、无 TLS 的数字回环地址，用于本地 SMTP 测试。

`POST /api/v1/user/totp/step-up` 为当前会话授予 15 分钟二次验证权限。旧管理员 API Key 撤销接口读取已有的管理员合规确认，并在 `step_up_enabled=true` 时要求当前会话已经验证。授权保存在当前进程，未带会话 ID 的旧令牌按 Go 的规则使用用户级授权。

`POST /api/v1/auth/register` 在现有 PostgreSQL 表创建普通用户，写入默认余额、并发数和 RPM，并返回访问与刷新令牌。同一收件箱的不同别名并发注册时，只创建一个账号。开启注册邮箱验证时，先调用 `POST /api/v1/auth/send-verify-code`，再用邮件中的一次性验证码注册。验证码按发信地址绑定，有效期 15 分钟，重发间隔 60 秒，最多尝试五次。邮件使用本地回环 SMTP，接口在 SMTP 接收邮件后返回，验证码随进程重启清空。

`POST /api/v1/auth/validate-invitation-code` 按 Go 的规则预检邀请码类型和状态，不占用邀请码。即使预检通过，注册时仍会检查有效期。邀请码无效时不会消耗邮箱验证码。账号创建和邀请码核销共用一个 PostgreSQL 事务，两个实例同时使用同一个码也只能创建一个账号。如果在等待邀请码行锁期间关闭注册，密码注册接口会返回 `503`，撤销新账号和邀请码核销，不签发登录凭据。预检限流按进程计算，每个来源 IP 每分钟最多 10 次。

配置了非空邮箱后缀白名单时，`registration_email_domain_quota_enabled=true` 允许白名单外的每个可注册主域保留一个未删除账号。例如 `a.example.co.uk` 与 `b.example.co.uk` 共用名额。发送验证码前先检查额度，创建账号时在 PostgreSQL 事务内加锁复查，超额会返回 `EMAIL_DOMAIN_REGISTRATION_LIMIT`，邀请码仍可用。

新账号提交后，系统按 `default_platform_quotas` 写入平台额度。启用 `auth_source_default_email_grant_on_signup` 时，邮箱来源逐项覆盖日、周、月上限。缺失值和 `null` 沿用全局值，`0` 表示禁用。修改默认值不会追溯修改已有账号。和 Go 一样，整批额度写入失败会记录警告，账号仍可使用，可能没有平台限额。

账号创建后，系统先发放默认订阅，再写入平台额度。启用邮箱来源发放且 `auth_source_default_email_subscriptions` 有有效条目时，这份列表会替换 `default_subscriptions`。普通分组、已删除分组和不存在的分组会跳过。重复分组按服务器时区的日历日续期。单项失败不影响已提交的订阅，整批超时会停止剩余发放并继续尝试写入平台额度。

`POST /api/v1/auth/validate-promo-code` 可在注册前查询优惠码，预检不占名额。`promo_code_enabled` 只有设为 `false` 才关闭。注册成功后，系统锁定优惠码并复查有效期和剩余次数。奖励、正数奖励对应的累计充值、领取记录和使用次数在同一事务中更新。领取失败不影响账号和已核销的邀请码。预检限流按进程计算，每个来源 IP 每分钟最多 10 次。

密码注册会尝试创建独立的推广档案，随机推广码为 12 位。只有明确设置 `affiliate_enabled=true` 且 `aff_code` 有效时，才会绑定邀请人。已有绑定不会被覆盖。邀请关系和邀请人数在同一事务中更新，更新失败不影响账号、已建的推广档案和后续优惠码领取。注册本身不产生返利。付款返利、提现和转入余额仍待迁移。

`GET /api/v1/keys/{id}` 只读取登录用户自己的未删除 API Key，保留原有配额、有效限速窗口和关联分组响应；凭据响应禁止缓存。对不存在、已删除和不属于当前用户的 ID 返回相同的 `404`，避免暴露归属。当前构建不提供共享实时并发计数（该字段为 0）。同一 PostgreSQL 测试套件验证了权限和响应。

`GET /api/v1/keys` 提供当前用户未删除密钥的分页、搜索、状态和分组筛选，以及原有排序。列表使用同一读快照返回总数与明细；最近使用 IP 读取已有用量记录，不影响计费。单页数据库投影超过 1 MiB 时拒绝返回部分结果。当前构建没有共享并发数据，按并发排序时同值按 ID 排序。

`PUT /api/v1/keys/{id}` 实验性支持修改本人密钥的名称、状态、配额、到期时间、IP 白名单/黑名单和三个限速配置值；限速值可设为零代表不限额，省略字段则保留原值。`reset_rate_limit_usage: true` 会把三个窗口用量置零并清除起点，与配置编辑、审计及缓存失效事件同事务提交；普通修改不覆盖已有配额或窗口用量。**当前认证门禁只比较数据库里当期窗口的已用值，忽略未初始化/过期窗口；待结算成本和真实请求用量尚未接入。**支持改绑至有权限的普通分组；与 Go 基线一致，`group_id: null` 不改变绑定。暂不支持订阅分组改绑。

`DELETE /api/v1/keys/{id}` 只允许撤销本人密钥，并在同一 PostgreSQL 事务内替换密钥值、软删除、写入不含凭据或请求体的成功审计；原有迁移触发器同时入队旧密钥哈希的缓存失效事件。审计写入失败时不提交撤销。未实现通用审计中间件或跨进程缓存失效消费，不能用于生产混跑。

`POST /api/v1/keys` 实验性支持自动生成密钥（`sk-` 加 32 字节随机数的十六进制）、普通分组绑定、配额、UTC 到期时间、三个限速配置值，以及经过 IPv4/IPv6/CIDR 校验的 IP 白名单/黑名单。按用户在数据库内串行检查上限：200 条未删除记录、滚动一小时 60 条创建记录（含软删除）。这不是 Go/Redis 固定窗口的等价替代，也不适用于混跑；认证门禁会把当期已达限额的存量用量映射为 Go 兼容的 `429 rate_limit_exceeded`，忽略未初始化或已过期窗口。但还不会估算请求待结算成本或在真实转发后更新用量，因此不能视作完整消费限流。自定义密钥和订阅分组绑定明确返回未实现。创建和脱敏审计、失效事件一起提交。

`GET /api/v1/usage` 新增了只读列表能力：JWT 用户只能读到自己的记录，按 `created_at DESC, id DESC` 分页（默认 20 条，最多 1000 条），时间戳使用 UTC RFC3339Nano 兼容格式；总数与明细使用同一只读快照。支持精确 `model` 筛选（按请求模型匹配，优先 `requested_model`，空值回退到 `model`）和 `api_key_id` 筛选；API key ID 会按 Go 语义校验，缺失/软删除返回 `404`，他人 key 返回 `403`，无效 ID 返回 `400`，且 key 归属校验与用量读取使用同一数据库快照。`group_id` 按用量记录保存的分组筛选，可与模型、API key 一起使用。同时支持 `request_type`（优先于 `stream`）、`stream`、`native_compaction_v2`、`billing_type` 和 `billing_mode`；历史数据按 Go 规则回退匹配请求类型和计费模式。`start_date`/`end_date` 按指定 IANA 时区作左闭右开日历区间筛选；省略或无效时区回退服务端配置的 `timezone`，默认 `Asia/Shanghai`。`sort_by` 的 `created_at`、`model` 及未知值回退 `id`，`sort_order` 仅 `asc` 生效、其他值回退 `desc`，同键按 ID 稳定排序。服务端 `timezone` 采用顶层 JSON 字段，影响用量窗口、趋势分桶和公开设置的 UTC 偏移。PostgreSQL 在首次相关查询时校验时区名称。当前已补齐普通用户 usage 的扁平字段与 Go 的可空/省略语义，包括图像/缓存计量、请求类型兼容、服务层级、推理强度、端点和请求元数据；上游模型、账号倍率/成本和其他管理字段仍不返回。用量列表还返回浅层用户、所属 API key 和订阅，以及按 `Accept-Language` 本地化的历史分组。只有记录对应的渠道开启 `expose_response_model` 且最终模型不同于展示的请求模型时，响应才包含 `response_model`。`GET /api/v1/usage/:id` 返回本人的单条用量记录，沿用字段投影和渠道开关。无效 ID 返回 `400`，记录不存在返回 `404`，他人的记录返回 `403`。`GET /api/v1/usage/stats` 使用同一套用户筛选条件，返回请求数、令牌数、费用、平均耗时及入口端点汇总。支持指定日期范围及 `today`、`week`、`month` 周期。`GET /api/v1/usage/dashboard/trend` 使用请求时区解析筛选范围和显示日期，按默认服务端时区 `Asia/Shanghai` 汇总小时、日、ISO 周或月。`GET /api/v1/usage/dashboard/models` 按请求模型汇总，旧记录缺少请求模型时回退到存储模型。响应按令牌数降序排列。`GET /api/v1/usage/dashboard/snapshot-v2` 在同一个只读快照中返回趋势和模型统计，可按参数附带历史分组统计。`POST /api/v1/usage/dashboard/api-keys-usage` 批量返回本人有效密钥的今日和最近 30 天实扣费用，每次最多提交 100 个 ID。`GET /api/v1/usage/dashboard/stats` 返回有效密钥数、累计和今日用量、5 分钟 RPM／TPM 和平台用量。`GET /api/v1/usage/errors/:id` 受 `allow_user_view_error_requests` 开关控制。开启后可读取自己的错误详情，响应按 Go 的用户字段白名单构建。`GET /api/v1/usage/errors` 沿用同一开关和字段白名单，支持分页、日期、模型、分类和状态筛选。

本地面板按 `panel_rate_limit_settings` 对认证用户限流。所有已挂载的认证面板路由共享全局额度，用量路由还共享重查询额度。计数保存在当前进程中，窗口为 60 秒，超限返回 `429` 和 `Retry-After`。

`GET /api/v1/user/api-keys/:id/usage/daily` 支持查询自己 API Key 的每日用量。默认最近 30 天含当天，支持 1–90 天和 IANA 时区。它只读已有 `usage_logs`，不代表转发后会自动写入或结算用量。真实 PostgreSQL HTTP 回归在 `panel_postgres`。

实验性 `/v1/chat/completions` 会执行数据库中已有密钥的 IP 白名单和黑名单（IPv4、IPv6、CIDR；黑名单优先）。目前只信任 TCP 对端，不采信转发头，不能在反向代理后按终端用户 IP 使用；配置了规则时，没有可信地址或存量规则非法则拒绝请求。创建、编辑与网关路径的 PostgreSQL 回归覆盖了规则持久化和执行。

仍不包含分组与订阅管理，也不提供计费联动或生产环境保证。

### 未计费传输只允许本机模拟上游

`relay_mode` 默认 `disabled`：鉴权通过后，没有上游返回 `503`，即使配置了真实上游也返回明确的 `501`，不会暗中发起付费请求。

测试使用显式 `local_mock` 模式：必须绑定本机回环地址，设置开发密钥，并且上游必须是**数字形式的回环 IP**。不能以此模式连接远程付费供应商或向公网提供未计费转发。可重复的真实网络测试在 `rust/server/src/gateway_tests.rs`，通过下方 Cargo 命令运行。

预算按每个请求的最大正文容量保守预留，字节凭证跟随请求及响应 `Bytes` 的所有权，而不只跟随 handler。默认请求/非流式响应上限各 8 MiB、共享预算各 32 MiB，实际接纳量还受这些预算约束；`max_concurrent_requests=16` 不表示保证接纳 16 路最大容量请求。**预留值不是 RSS，也不是预先分配的内存。**

尚未完成连接总数/慢速读取者的全服务保护；流式 deadline 在响应被轮询读取时生效，不能将它宣传成已解决所有未读取响应的连接生命周期问题。协议 usage 解析也还没有接到持久化结算链路。

数据库鉴权、账户调度、可靠结算、用户/管理接口、支付、备份和插件仍在迁移。不要接入生产数据库或付费上游凭据。已核对的固定版本数据契约见 [RUST_DATA_COMPATIBILITY.md](RUST_DATA_COMPATIBILITY.md)，其中 SQL 是待数据库验收的设计模板，不是已运行结果。完整门槛见 [RUST_REWRITE.md](RUST_REWRITE.md)。

## 本地构建与测试

已验证工具链为 Rust `1.100.1`（MSVC），CI 使用相同编译器。Windows 需 Visual Studio C++ Build Tools；Linux 需常规 C 编译工具。尚未验证声明的最低 Rust 版本。

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
cargo build --release --locked -p sub2api-server
```

运行默认基础层（不是正式转发服务）：

```sh
cargo run --release -p sub2api-server -- --version
cargo run --release -p sub2api-server -- --config rust/config.example.json --check-config
cargo run --release -p sub2api-server -- --config rust/config.example.json
```

示例没有可用密钥且传输默认关闭。个人配置放到根目录 `rust-config.json`，该文件已被 Git 忽略。不要提交真实凭据、数据库备份、用户日志或带凭据 URL。

## 已执行的验证

2026-12-10，本机 Windows 原生环境：

- 当前 `cargo test --workspace --locked`：资源 13 项、协议 18 项、服务 36 项单元测试及 2 项文档测试通过。这是测试项数，不是覆盖率或功能兼容比例。
- `cargo clippy --workspace --all-targets --locked -- -D warnings`、格式检查、优化构建通过；已去除当前不使用的 WebSocket 等依赖特性。
- 本机真实 HTTP 上游测试覆盖 JSON/SSE 正文字节、凭据隔离、未知长度的大小限制、三类接纳预算的拒绝/恢复、持有网络帧时不可提前归还预算、真实断开向上游传播、请求体/上游头部/流式超时、禁用重试和重定向。
- 实际观察的 RED→GREEN 包括：最初 7 项转发断言因 `501` 占位失败后通过；额外复现了“Body 已丢弃、HTTP 字节帧仍被持有却提前接纳新请求”的失败，改为字节所有权绑定后通过。
- 优化二进制已在本机启动完成基础 HTTP 冒烟：health `200`、ready `503`、无密钥 gateway `401`；测试进程已关闭。第一批基础提交的 Windows/Ubuntu CI [已通过](https://github.com/FPR0411/sub2api/actions/runs/48483308857)，当前新增传输的远端检查另行记录。

**还没有整栈资源数据，也没有“比 Go 节省多少内存”的数字。** CI 编译不是 Linux 运行占用验证；模拟上游不是模拟数据库，也不能代替真实 PostgreSQL/Redis。后续分别记录应用与整栈，功能、数据、实际接纳负载和失败率对齐后再比较原版 Sub2API、调优 Go 与 New API。

## 发布约定

先完成有鉴权、有预算、有可靠用量处理的实际请求链路，再制作外部预发行包。每次列出支持范围、未支持项、已执行测试、运行方法和校验和。标签使用 `rust-v...`，与原仓库 Go 版 `v...` 区分。达到完整兼容与迁移门槛前不发稳定版。

保留上游 LGPL v3 或更高版本许可证及版权声明。原始 Go 源码和原版 README 用于行为对照，不是 Rust 运行依赖或安装入口。
