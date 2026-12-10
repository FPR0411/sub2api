#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

/// One event. The `[DONE]` sentinel is preserved as ordinary `data`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error("max_event_bytes must be greater than zero")]
    InvalidLimit,
    #[error("SSE event exceeds {limit} wire bytes")]
    EventTooLarge { limit: usize },
    #[error("invalid UTF-8 in SSE event: {0}")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("decoder failed; create a new decoder")]
    DecoderFailed,
    #[error("decoder already finished")]
    DecoderFinished,
    #[error("invalid JSON: {0}")]
    InvalidJson(#[from] serde_json::Error),
    #[error("invalid usage: {0}")]
    InvalidUsage(&'static str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DecoderState {
    Active,
    Finished,
    Failed,
}

/// Incremental decoder for LF and CRLF SSE streams.
///
/// The limit counts all raw bytes since the preceding blank line, including
/// comments, unknown fields, line endings and the dispatching blank line.
/// Each byte is checked *before* it is buffered. No entire input chunk is
/// copied into pending storage. Returned events belong to the caller and are
/// not included in the pending-buffer limit.
#[derive(Debug)]
pub struct SseDecoder {
    max_event_bytes: usize,
    pending: Vec<u8>,
    line_start: usize,
    state: DecoderState,
}

impl SseDecoder {
    pub fn new(max_event_bytes: usize) -> Result<Self, ProtocolError> {
        if max_event_bytes == 0 {
            return Err(ProtocolError::InvalidLimit);
        }
        Ok(Self {
            max_event_bytes,
            pending: Vec::new(),
            line_start: 0,
            state: DecoderState::Active,
        })
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, ProtocolError> {
        match self.state {
            DecoderState::Failed => return Err(ProtocolError::DecoderFailed),
            DecoderState::Finished => return Err(ProtocolError::DecoderFinished),
            DecoderState::Active => {}
        }
        let mut events = Vec::new();
        for &byte in chunk {
            if self.pending.len() == self.max_event_bytes {
                self.fail();
                return Err(ProtocolError::EventTooLarge {
                    limit: self.max_event_bytes,
                });
            }
            // Grow lazily and geometrically, but never request capacity above
            // the event ceiling (including for a single gigantic input chunk).
            if self.pending.len() == self.pending.capacity() {
                let growth = self
                    .pending
                    .capacity()
                    .max(64)
                    .min(self.max_event_bytes - self.pending.len());
                self.pending.reserve_exact(growth);
            }
            self.pending.push(byte);
            if byte != b'\n' {
                continue;
            }
            let line = &self.pending[self.line_start..self.pending.len() - 1];
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                match parse_event(&self.pending[..self.line_start]) {
                    Ok(Some(event)) => events.push(event),
                    Ok(None) => {}
                    Err(error) => {
                        self.fail();
                        return Err(error);
                    }
                }
                self.pending.clear();
                self.line_start = 0;
            } else {
                self.line_start = self.pending.len();
            }
        }
        Ok(events)
    }

    /// Flush a final event even without a trailing blank line. Idempotent.
    /// This is an explicit EOF flush policy, not proof that upstream completed.
    pub fn finish(&mut self) -> Result<Vec<SseEvent>, ProtocolError> {
        match self.state {
            DecoderState::Failed => return Err(ProtocolError::DecoderFailed),
            DecoderState::Finished => return Ok(Vec::new()),
            DecoderState::Active => {}
        }
        let event = match parse_event(&self.pending) {
            Ok(event) => event,
            Err(error) => {
                self.fail();
                return Err(error);
            }
        };
        self.pending = Vec::new();
        self.line_start = 0;
        self.state = DecoderState::Finished;
        Ok(event.into_iter().collect())
    }

    fn fail(&mut self) {
        self.pending = Vec::new();
        self.line_start = 0;
        self.state = DecoderState::Failed;
    }
}

fn parse_event(wire: &[u8]) -> Result<Option<SseEvent>, ProtocolError> {
    let text = std::str::from_utf8(wire)?;
    let mut event = None;
    let mut data = String::new();
    let mut has_data = false;
    for raw_line in text.split_inclusive('\n') {
        let line = match raw_line.strip_suffix('\n') {
            Some(line) => line.strip_suffix('\r').unwrap_or(line),
            None => raw_line,
        };
        if line.starts_with(':') || line.is_empty() {
            continue;
        }
        let (field, value) = line.split_once(':').unwrap_or((line, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => event = Some(value.to_owned()),
            "data" => {
                if has_data {
                    data.push('\n');
                }
                data.push_str(value);
                has_data = true;
            }
            _ => {}
        }
    }
    Ok(has_data.then_some(SseEvent { event, data }))
}

/// Upstream-reported token counts, normalized without estimating missing values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub total_tokens: u64,
}

/// Extract reported usage from a chat-completion event or a Responses
/// `response.completed` event. `[DONE]`, absent usage and null usage return
/// `None`. Malformed JSON, non-object events and incomplete/invalid counters
/// return an error instead of inventing zeroes or deriving totals.
///
/// This function borrows the payload and never rewrites it. It does not price
/// tokens, infer cached/reasoning counts, or verify upstream totals by summing.
pub fn from_sse_json(data: &str) -> Result<Option<Usage>, ProtocolError> {
    if data == "[DONE]" {
        return Ok(None);
    }
    let value: serde_json::Value = serde_json::from_str(data)?;
    let object = value
        .as_object()
        .ok_or(ProtocolError::InvalidUsage("event must be a JSON object"))?;
    let completed =
        object.get("type").and_then(serde_json::Value::as_str) == Some("response.completed");
    let (raw_usage, input_key, output_key) = if completed {
        let Some(response) = object.get("response") else {
            return Ok(None);
        };
        let response = response.as_object().ok_or(ProtocolError::InvalidUsage(
            "response.completed response must be an object",
        ))?;
        (response.get("usage"), "input_tokens", "output_tokens")
    } else {
        (object.get("usage"), "prompt_tokens", "completion_tokens")
    };
    let Some(raw_usage) = raw_usage.filter(|usage| !usage.is_null()) else {
        return Ok(None);
    };
    let usage = raw_usage.as_object().ok_or(ProtocolError::InvalidUsage(
        "usage must be an object or null",
    ))?;
    let count = |key: &'static str| {
        usage
            .get(key)
            .and_then(serde_json::Value::as_u64)
            .ok_or(ProtocolError::InvalidUsage(key))
    };
    Ok(Some(Usage {
        input_tokens: count(input_key)?,
        output_tokens: count(output_key)?,
        total_tokens: count("total_tokens")?,
    }))
}

#[cfg(test)]
mod tests;
