# sub2api-protocol

A small local protocol crate for incremental SSE decoding and read-only OpenAI token-usage extraction. It is not a complete gateway, a billing implementation, or a claim of upstream production parity.

## Public API

```rust
use sub2api_protocol::{from_sse_json, SseDecoder, Usage};

let mut decoder = SseDecoder::new(64 * 1024)?;
let events = decoder.push(b"data: {\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":1,\"total_tokens\":3}}\n\n")?;
assert_eq!(from_sse_json(&events[0].data)?, Some(Usage {
    input_tokens: 2,
    output_tokens: 1,
    total_tokens: 3,
}));
let remaining = decoder.finish()?;
assert!(remaining.is_empty());
# Ok::<(), sub2api_protocol::ProtocolError>(())
```

- `SseDecoder::new(max_event_bytes: usize) -> Result<SseDecoder, ProtocolError>` rejects zero.
- `push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, ProtocolError>` accepts arbitrary chunk boundaries, including inside UTF-8 code points and CRLF pairs.
- `finish(&mut self) -> Result<Vec<SseEvent>, ProtocolError>` explicitly flushes a final pending event even without a terminating blank line. Repeated `finish` calls return no events; subsequent `push` calls fail with `DecoderFinished`.
- `SseEvent { event: Option<String>, data: String }`: absent event type is `None`; an explicitly empty `event:` is `Some("")`. The last event field in one block wins, and event fields do not leak into the next block.

### SSE interpretation

LF and CRLF blank lines delimit events. Multiple data fields join with one LF, including empty data fields. A data field with no colon is an empty data field. Only one optional ASCII space after the colon is removed, as required by SSE framing. Other whitespace and JSON payload text are not normalized, deserialized, or reserialized by the decoder.

Comments (`:`), `id`, `retry`, and unknown fields do not appear in `SseEvent`. A block without any data field emits no event. `[DONE]` remains an ordinary event whose data is exactly `[DONE]`; it is neither swallowed nor treated as a reason to stop accepting further data. The consumer owns stream-completion policy.

UTF-8 is validated when a block dispatches or at `finish`. Invalid or truncated UTF-8 is an explicit error, never replacement-character text. Bare CR line separators and BOM removal are not implemented; CR is stripped only as part of CRLF.

EOF flushing is a deliberate convenience policy, not the strict EventSource rule of discarding unterminated events. Neither EOF nor `[DONE]` proves that a usage record was received or that a request is billable. Do not call `finish` after a transport error and interpret it as upstream success.

### Byte and memory limits

The per-block ceiling counts **every raw wire byte** after the preceding blank line, including comments, unknown fields, non-data fields, line endings, and the dispatching blank line. For example `data:x\n\n` needs a limit of 8; the same CRLF event needs 10. The count resets at each blank line, including blocks that emit no event. An unfinished line is subject to exactly the same ceiling, so an attacker cannot evade it by withholding a newline.

Each byte is checked before it is appended. Input chunks are iterated rather than copied into an unchecked temporary vector. Pending storage grows lazily with requests capped at the configured limit; parsing uses borrowed UTF-8 slices and constructs only bounded per-event fields. Internal pending storage is O(`max_event_bytes`), independent of input chunk size. This is a resource ceiling, not a measured RSS claim.

The returned `Vec<SseEvent>` is caller-owned output. A single chunk containing many small valid events may return many events: the API intentionally does not bound total output bytes or upstream chunk size. The transport/caller should impose its own chunk size and downstream backpressure.

On any decoding error the decoder releases pending storage and becomes terminal (`DecoderFailed` on later calls). If one `push` contains valid events followed by an error, its `Result` is `Err` and none of that call's events are returned. The consumer must handle the request as a protocol failure, not silently continue or conclude that missing usage means zero usage.

## Usage extraction

`from_sse_json(data: &str) -> Result<Option<Usage>, ProtocolError>` borrows input and never changes the source bytes.

Supported shapes:

- Chat completions / chat completion chunks: top-level `usage.prompt_tokens`, `usage.completion_tokens`, `usage.total_tokens`.
- Responses SSE: exact `type: "response.completed"`, with `response.usage.input_tokens`, `response.usage.output_tokens`, `response.usage.total_tokens`.

The result normalizes these to `Usage { input_tokens: u64, output_tokens: u64, total_tokens: u64 }`. Unknown extra fields are ignored. Nested usage in non-completed Responses events is not extracted. Missing or null usage returns `None`, not a fabricated all-zero count. The exact `[DONE]` sentinel also returns `None` without trying to parse it as JSON.

Malformed JSON, non-object JSON events, malformed usage objects, and missing/negative/fractional/string/null/out-of-u64-range required counters return an error. All three counters are required if a usage object is present. Reported totals are preserved even if they do not equal the sum of input and output; there is no arithmetic inference, cache/reasoning-token inference, token accumulation, cost calculation, or price lookup.

Callers invoking this function without `SseDecoder` should separately bound input size. A missing usage record is not permission to drop billing/accounting evidence.

## Local validation

From the repository root, using the environment required by `AGENTS.md`:

```powershell
$env:CARGO_HOME='D:\文档\deepseek-harness\default-workspace\.tools\cargo'
$env:RUSTUP_HOME='D:\文档\deepseek-harness\default-workspace\.tools\rustup'
$env:PATH="$env:CARGO_HOME\bin;D:\文档\deepseek-harness\default-workspace\.tools\mingit\cmd;$env:PATH"
cargo test --offline --locked --manifest-path rust/protocol/Cargo.toml
cargo fmt --manifest-path rust/protocol/Cargo.toml -- --check
cargo clippy --offline --locked --manifest-path rust/protocol/Cargo.toml --all-targets -- -D warnings
```

Executed TDD evidence (compiling stubs; failures were assertions, not missing imports or dependencies):

1. `cargo test --offline --locked --manifest-path rust/protocol/Cargo.toml sse_ -- --nocapture`: RED **10 failed / 1 passed**, including expected event vs actual empty vector, missing zero-limit error, and absent size-limit errors; after implementation the identical command was GREEN **11 passed**.
2. `cargo test --offline --locked --manifest-path rust/protocol/Cargo.toml usage_ -- --nocapture`: RED **5 failed / 2 passed**, including expected reported counts vs actual `None` and invalid JSON accepted; after implementation the identical command was GREEN **7 passed**.

The tests cover all split points of a UTF-8/CRLF stream, multi-event chunks, comments and unknown fields, empty data, exact limit/reset behavior, unfinished lines and a million-byte input chunk, error terminality, EOF flushing, `[DONE]`, both usage shapes, malformed counts and full-u64 values. The crate has no network, runtime, unsafe code, or dependency installation step.
