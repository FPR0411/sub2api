# Sub2API Rust 重构

开发分支：[`rust-rewrite`](https://github.com/FPR0411/sub2api/tree/rust-rewrite)。上游兼容基线：官方 `v0.2.28`（`aa5d53fe81509314f371d53e3b3aa6495ac88b00`）。

**现在是基础层开发阶段，不是可替换生产环境的网关，也还没有对外测试 Release。** 目标是完整替换 Go 后端，保留现有前端与业务兼容性；不会把“Rust 转发壳 + Go 后台”作为完成状态。

## 当前能验证什么

- 独立的 Rust HTTP 程序；默认仅监听 `127.0.0.1:8080`。
- `/health` 返回原版的 `{"status":"ok"}`；`/readyz` 明确返回未就绪，不将基础健康冒充业务就绪。
- 配置文件限制为 1 MiB，拒绝未知字段、非法限额、过短密钥以及非本机明文 HTTP 上游地址；错误不回显密钥，兼容 Windows UTF-8 BOM。
- API Key 使用 SHA-256 后的固定长度值做常量时间比较。缺失或错误密钥在读取请求体和联系上游之前拒绝。**这还不是原版数据库鉴权的替代品。**
- `rust/resource` 提供跨线程共享的字节预留与 RAII 归还，覆盖超额、溢出、异常展开和并发竞争。**预留值不等于应用 RSS，模块通过不代表整个进程已受同一预算约束。**

当前转发、原版数据库接入、账户调度、用量结算、用户/管理接口、支付、备份和插件仍在迁移。已鉴权请求在没有上游时返回 `503`，配置了上游时仍返回明确的 `501`；不偷偷转发给 Go，也不把未计费转发冒充完整链路。不要接入生产数据库或付费上游凭据。

完整验收清单见 [RUST_REWRITE.md](RUST_REWRITE.md)。

## 本地构建

已验证工具链是 Rust `1.100.1`（MSVC），CI 使用相同编译器。Windows 需 Visual Studio C++ Build Tools；Linux 需常规 C 编译工具。尚未验证声明的最低 Rust 版本。

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all --check
cargo build --release --locked -p sub2api-server
```

运行基础层（不是正式转发服务）：

```sh
cargo run --release -p sub2api-server -- --version
cargo run --release -p sub2api-server -- --config rust/config.example.json --check-config
cargo run --release -p sub2api-server -- --config rust/config.example.json
```

示例配置没有任何可用密钥。个人配置放到根目录 `rust-config.json`，该文件已被 Git 忽略。不要提交真实密钥、数据库备份、用户日志或带凭据的 URL。

## 已执行的验证

2026-12-10，本机 Windows 原生环境：

- `cargo test --workspace --locked`：资源模块 13 项、服务模块 18 项、不可复制预留凭证的编译失败文档测试 1 项通过；这些是测试项数，不是覆盖率或功能兼容比例。
- `cargo clippy --workspace --all-targets --locked -- -D warnings`：通过。协议模块还未接入时，Cargo 有 `bytes` workspace 依赖暂未使用的 manifest 提示，不是 RSS 或运行时分配。
- `cargo build --release --locked -p sub2api-server`：通过；优化二进制的 `--version`、`--check-config` 已运行。
- 真正启动 Windows 优化二进制的本机临时端口冒烟通过：`GET /health` → `200`、`GET /readyz` → `503`、无密钥 `POST /v1/chat/completions` → `401`；测试进程已关闭。跨平台 CI 已核实通过：Windows 2025 与 Ubuntu 24.04 的格式、Clippy、单元/文档测试和优化构建均通过（[运行记录](https://github.com/FPR0411/sub2api/actions/runs/48483308857)）。这不是 Linux 运行占用或整栈性能验证。

还没有本机 Linux/容器全栈数据，也没有发布任何“比 Go 节省多少内存”的数字。后续测试会分别记录应用、PostgreSQL、Redis及整栈，并对齐功能、数据和负载后再和原版 Sub2API、调优 Go、New API 做比较。

## 发布约定

先完成有鉴权、有资源预算、有可靠用量处理的实际请求链路，再制作可供外部测试的预发行包。每次预发行必须列出支持范围、未支持项、已执行测试、运行方法和校验和。标签使用 `rust-v...`，与原仓库 Go 版的 `v...` 区分。达到兼容与迁移门槛前不发稳定版。

保留上游的 LGPL v3 或更高版本许可证和版权声明。下方的原始 Go 源码及原版 README 用于行为对照，不是 Rust 版的运行依赖或安装入口。
