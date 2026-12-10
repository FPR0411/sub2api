use super::*;

#[test]
fn sse_emits_lf_event_without_changing_payload() {
    let mut decoder = SseDecoder::new(1024).unwrap();
    let events = decoder.push(b"data: {\"text\":\" a \"}\n\n").unwrap();
    assert_eq!(
        events,
        vec![SseEvent {
            event: None,
            data: "{\"text\":\" a \"}".into()
        }]
    );
}

#[test]
fn sse_rejects_zero_limit() {
    assert!(matches!(
        SseDecoder::new(0),
        Err(ProtocolError::InvalidLimit)
    ));
}

#[test]
fn sse_crlf_multiline_comments_unknown_fields_and_done() {
    let mut decoder = SseDecoder::new(1024).unwrap();
    let input = b": heartbeat\r\nid: ignored\r\nevent: old\r\nevent: response.completed\r\ndata: one\r\ndata:  two\r\ndata\r\nretry: 500\r\n\r\ndata: [DONE]\r\n\r\n";
    assert_eq!(
        decoder.push(input).unwrap(),
        vec![
            SseEvent {
                event: Some("response.completed".into()),
                data: "one\n two\n".into()
            },
            SseEvent {
                event: None,
                data: "[DONE]".into()
            },
        ]
    );
}

#[test]
fn sse_utf8_and_crlf_can_be_split_at_every_byte() {
    let input = "event: 消息\r\ndata: 你好🦀\r\n\r\ndata: end\n\n".as_bytes();
    let expected = vec![
        SseEvent {
            event: Some("消息".into()),
            data: "你好🦀".into(),
        },
        SseEvent {
            event: None,
            data: "end".into(),
        },
    ];
    for split in 0..=input.len() {
        let mut decoder = SseDecoder::new(256).unwrap();
        let mut actual = decoder.push(&input[..split]).unwrap();
        actual.extend(decoder.push(&input[split..]).unwrap());
        actual.extend(decoder.finish().unwrap());
        assert_eq!(actual, expected, "split at byte {split}");
    }
}

#[test]
fn sse_dispatches_empty_data_but_not_comment_only_events() {
    let mut decoder = SseDecoder::new(128).unwrap();
    assert_eq!(
        decoder
            .push(b":hi\n\nevent: ignored\n\ndata:\n\ndata\n\n")
            .unwrap(),
        vec![
            SseEvent {
                event: None,
                data: String::new()
            },
            SseEvent {
                event: None,
                data: String::new()
            },
        ]
    );
}

#[test]
fn sse_limit_counts_raw_wire_bytes_including_delimiters_and_resets() {
    let mut decoder = SseDecoder::new(8).unwrap();
    assert_eq!(decoder.push(b"data:x\n\ndata:y\n\n").unwrap().len(), 2);
    let mut decoder = SseDecoder::new(7).unwrap();
    assert!(matches!(
        decoder.push(b"data:x\n\n"),
        Err(ProtocolError::EventTooLarge { limit: 7 })
    ));
}

#[test]
fn sse_unfinished_line_and_ignored_fields_are_limited_immediately() {
    for input in [
        b"data:abcdefgh".as_slice(),
        b":abcdefghijk",
        b"unknown:abcd",
    ] {
        let mut decoder = SseDecoder::new(8).unwrap();
        assert!(decoder.push(&input[..8]).unwrap().is_empty());
        assert!(matches!(
            decoder.push(&input[8..]),
            Err(ProtocolError::EventTooLarge { limit: 8 })
        ));
        assert!(matches!(
            decoder.push(b"\n\n"),
            Err(ProtocolError::DecoderFailed)
        ));
    }
}

#[test]
fn sse_huge_single_chunk_is_rejected() {
    let mut decoder = SseDecoder::new(16).unwrap();
    assert!(matches!(
        decoder.push(&vec![b'x'; 1_000_000]),
        Err(ProtocolError::EventTooLarge { limit: 16 })
    ));
}

#[test]
fn sse_finish_flushes_final_line_once_and_closes_decoder() {
    let mut decoder = SseDecoder::new(128).unwrap();
    assert!(
        decoder
            .push(b"event: final\ndata: pending")
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        decoder.finish().unwrap(),
        vec![SseEvent {
            event: Some("final".into()),
            data: "pending".into()
        }]
    );
    assert!(decoder.finish().unwrap().is_empty());
    assert!(matches!(
        decoder.push(b"data: later\n\n"),
        Err(ProtocolError::DecoderFinished)
    ));
}

#[test]
fn sse_invalid_utf8_is_not_lossily_changed_or_silently_dropped() {
    let mut decoder = SseDecoder::new(128).unwrap();
    assert!(matches!(
        decoder.push(b"data: \xff\n\n"),
        Err(ProtocolError::InvalidUtf8(_))
    ));
    assert!(matches!(
        decoder.finish(),
        Err(ProtocolError::DecoderFailed)
    ));
    let mut decoder = SseDecoder::new(128).unwrap();
    decoder.push(b"data: \xe4\xbd").unwrap();
    assert!(matches!(
        decoder.finish(),
        Err(ProtocolError::InvalidUtf8(_))
    ));
}

#[test]
fn sse_blank_lines_and_empty_pushes_do_not_create_events() {
    let mut decoder = SseDecoder::new(8).unwrap();
    assert!(decoder.push(b"\n\r\n\n").unwrap().is_empty());
    assert!(decoder.push(b"").unwrap().is_empty());
    assert!(decoder.finish().unwrap().is_empty());
}

#[test]
fn usage_chat_completion_extracts_counts_without_rewriting_or_estimating() {
    let input = String::from(
        r#"{ "object":"chat.completion.chunk", "choices":[], "usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":999,"prompt_tokens_details":{"cached_tokens":3}}, "unrelated":"leave me" }"#,
    );
    let original = input.clone();
    assert_eq!(
        from_sse_json(&input).unwrap(),
        Some(Usage {
            input_tokens: 11,
            output_tokens: 7,
            total_tokens: 999
        })
    );
    assert_eq!(input, original);
}

#[test]
fn usage_response_completed_extracts_nested_counts() {
    let input = r#"{"type":"response.completed","response":{"id":"r1","usage":{"input_tokens":5,"output_tokens":6,"total_tokens":11,"output_tokens_details":{"reasoning_tokens":2}}}}"#;
    assert_eq!(
        from_sse_json(input).unwrap(),
        Some(Usage {
            input_tokens: 5,
            output_tokens: 6,
            total_tokens: 11
        })
    );
}

#[test]
fn usage_missing_null_and_done_are_absent_not_zero() {
    for input in [
        r#"{}"#,
        r#"{"usage":null}"#,
        r#"{"type":"response.completed","response":{}}"#,
        r#"{"type":"response.completed","response":{"usage":null}}"#,
        "[DONE]",
    ] {
        assert_eq!(from_sse_json(input).unwrap(), None, "{input}");
    }
}

#[test]
fn usage_ignores_noncompleted_response_nested_usage() {
    assert_eq!(from_sse_json(r#"{"type":"response.created","response":{"usage":{"input_tokens":1,"output_tokens":2,"total_tokens":3}}}"#).unwrap(), None);
}

#[test]
fn usage_rejects_malformed_json_and_nonobject_events() {
    for input in ["{", "", "oops", "{\"usage\":{},}", "[]", "null", "42"] {
        assert!(from_sse_json(input).is_err(), "must reject {input:?}");
    }
}

#[test]
fn usage_rejects_malformed_or_missing_counters_without_guessing() {
    for usage in [
        "[]",
        "true",
        "{}",
        r#"{"prompt_tokens":1,"completion_tokens":2}"#,
        r#"{"prompt_tokens":-1,"completion_tokens":2,"total_tokens":1}"#,
        r#"{"prompt_tokens":1.5,"completion_tokens":2,"total_tokens":3}"#,
        r#"{"prompt_tokens":"1","completion_tokens":2,"total_tokens":3}"#,
        r#"{"prompt_tokens":null,"completion_tokens":2,"total_tokens":3}"#,
        r#"{"prompt_tokens":18446744073709551616,"completion_tokens":2,"total_tokens":3}"#,
    ] {
        let input = format!("{{\"usage\":{usage}}}");
        assert!(from_sse_json(&input).is_err(), "must reject {input}");
    }
    for input in [
        r#"{"type":"response.completed","response":1}"#,
        r#"{"type":"response.completed","response":{"usage":{"input_tokens":5,"output_tokens":6}}}"#,
    ] {
        assert!(from_sse_json(input).is_err(), "must reject {input}");
    }
}

#[test]
fn usage_accepts_full_u64_and_zero_values_as_reported() {
    let input = r#"{"usage":{"prompt_tokens":18446744073709551615,"completion_tokens":0,"total_tokens":18446744073709551615}}"#;
    assert_eq!(
        from_sse_json(input).unwrap(),
        Some(Usage {
            input_tokens: u64::MAX,
            output_tokens: 0,
            total_tokens: u64::MAX
        })
    );
}
