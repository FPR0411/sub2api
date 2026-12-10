# sub2api-resource

无外部依赖的共享字节预算，使用标准库 `Arc` / `AtomicUsize` 做并发准入计数。

```rust
use sub2api_resource::{BudgetError, ByteBudget};

let budget = ByteBudget::new(1024)?;
let other = budget.clone(); // 共用同一限额和用量
let held = budget.try_reserve(768).expect("budget available");
assert_eq!(held.bytes(), 768);
assert_eq!(other.used(), 768);
assert!(other.try_reserve(257).is_none());
drop(held); // 同步归还，不依赖后台清理
assert_eq!(budget.used(), 0);
# Ok::<(), BudgetError>(())
```

## 契约

- `ByteBudget::new(0)` 返回 `BudgetError::ZeroLimit`；独立创建的预算互不影响。
- `try_reserve(bytes)` 在不超额时返回不可克隆的 `Reservation`；超额或 `usize` 加法溢出时返回 `None`，不扣账。
- `try_reserve(0)` 即使预算已满也成功，零占用 guard 的释放不改变用量。
- guard 可跨线程移动并独立于原 handle 存活；正常释放及 panic unwind 都立即归还它持有的字节。
- `limit()` 是固定上限；`used()` 是并发用量快照，不是可用于先检查再分配的许可。应直接调用 `try_reserve`，并持有返回的 guard。
- `Debug` 输出固定不透明类型名，不输出容量、用量、地址或调用方数据。

## 内存边界

这里只追踪**显式使用 guard 保护的内存**，不分配或释放业务缓冲区，也不测量或限制整个进程 RSS。连接池、线程栈、分配器开销、未接入本预算的内存均不在统计中。调用方须先预留再分配，并让 guard 至少与受保护内存同寿命；内存释放后再 drop guard。分配失败时也应及时 drop guard。

和所有 RAII guard 一样，`mem::forget`、进程中止或 `panic=abort` 不执行析构；泄漏 guard 会保留其记账额度。该预算不保护数据访问，也不建立业务数据的线程间发布关系。

## 本地验证

从仓库根目录（先按 `AGENTS.md` 设置 Cargo/Rustup 环境）：

```text
cargo test --locked --offline --manifest-path rust/resource/Cargo.toml
cargo clippy --locked --offline --manifest-path rust/resource/Cargo.toml --all-targets -- -D warnings
cargo fmt --manifest-path rust/resource/Cargo.toml -- --check
```

单元测试覆盖零限额、零占用、精确上限、超额拒绝、`usize::MAX` 溢出边界、克隆共享、跨线程/异常归还、并发饱和峰值与竞争中的用量检查。测试里的峰值是通过公开 `used()` 采样得到的预算用量，不是 RSS 或性能基准。文档编译失败测试禁止 `Reservation::clone()`。
