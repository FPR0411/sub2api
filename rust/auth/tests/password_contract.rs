//! Independently generated, uniquely synthetic Go bcrypt v0.58.0 vectors.
//! Never log passwords/hashes, including in assertion failure messages.
use serde::Deserialize;
use sub2api_auth::password::{
    GO_DEFAULT_COST, MAX_CONFIGURED_COST, MAX_CONFIGURED_VERIFY_BYTES, MAX_GENERATION_BYTES,
    MAX_STORED_HASH_BYTES, PasswordError, PasswordLimits, PasswordWorker,
};

#[derive(Deserialize)]
struct GoVector {
    name: String,
    hash: String,
    compared_hex: String,
    matches: bool,
}
const GO_VECTORS: &str = r#"[
  {
    "name": "empty",
    "password_hex": "",
    "hash": "$2a$04$YRthli26o7GWdQbwdZH06OsQf45R3G0bV89J1oeGTzmIVBxypdj0q",
    "compared_hex": "",
    "matches": true
  },
  {
    "name": "empty-wrong",
    "password_hex": "",
    "hash": "$2a$04$YRthli26o7GWdQbwdZH06OsQf45R3G0bV89J1oeGTzmIVBxypdj0q",
    "compared_hex": "58",
    "matches": false
  },
  {
    "name": "empty-nul-equivalence",
    "password_hex": "",
    "hash": "$2a$04$YRthli26o7GWdQbwdZH06OsQf45R3G0bV89J1oeGTzmIVBxypdj0q",
    "compared_hex": "00",
    "matches": true
  },
  {
    "name": "empty-version-b",
    "password_hex": "",
    "hash": "$2b$04$YRthli26o7GWdQbwdZH06OsQf45R3G0bV89J1oeGTzmIVBxypdj0q",
    "compared_hex": "",
    "matches": true
  },
  {
    "name": "empty-version-y",
    "password_hex": "",
    "hash": "$2y$04$YRthli26o7GWdQbwdZH06OsQf45R3G0bV89J1oeGTzmIVBxypdj0q",
    "compared_hex": "",
    "matches": true
  },
  {
    "name": "empty-version-x",
    "password_hex": "",
    "hash": "$2x$04$YRthli26o7GWdQbwdZH06OsQf45R3G0bV89J1oeGTzmIVBxypdj0q",
    "compared_hex": "",
    "matches": true
  },
  {
    "name": "raw-space",
    "password_hex": "20205261770970617373776f72640a",
    "hash": "$2a$04$4D1irVG5rv7u/nArbK1pauf6zzRG0F0SU478TyOPHRNQyLyB2woim",
    "compared_hex": "20205261770970617373776f72640a",
    "matches": true
  },
  {
    "name": "raw-space-wrong",
    "password_hex": "20205261770970617373776f72640a",
    "hash": "$2a$04$4D1irVG5rv7u/nArbK1pauf6zzRG0F0SU478TyOPHRNQyLyB2woim",
    "compared_hex": "5820205261770970617373776f72640a",
    "matches": false
  },
  {
    "name": "untrimmed",
    "password_hex": "20205261770970617373776f72640a",
    "hash": "$2a$04$4D1irVG5rv7u/nArbK1pauf6zzRG0F0SU478TyOPHRNQyLyB2woim",
    "compared_hex": "5261770970617373776f7264",
    "matches": false
  },
  {
    "name": "raw-space-version-b",
    "password_hex": "20205261770970617373776f72640a",
    "hash": "$2b$04$4D1irVG5rv7u/nArbK1pauf6zzRG0F0SU478TyOPHRNQyLyB2woim",
    "compared_hex": "20205261770970617373776f72640a",
    "matches": true
  },
  {
    "name": "raw-space-version-y",
    "password_hex": "20205261770970617373776f72640a",
    "hash": "$2y$04$4D1irVG5rv7u/nArbK1pauf6zzRG0F0SU478TyOPHRNQyLyB2woim",
    "compared_hex": "20205261770970617373776f72640a",
    "matches": true
  },
  {
    "name": "raw-space-version-x",
    "password_hex": "20205261770970617373776f72640a",
    "hash": "$2x$04$4D1irVG5rv7u/nArbK1pauf6zzRG0F0SU478TyOPHRNQyLyB2woim",
    "compared_hex": "20205261770970617373776f72640a",
    "matches": true
  },
  {
    "name": "embedded-nul",
    "password_hex": "61626300646566",
    "hash": "$2a$04$sy2O9Si6ADkZ3TV01/PvmuCfwLQPUll721jJ8TVqL0UntlTpmg0vy",
    "compared_hex": "61626300646566",
    "matches": true
  },
  {
    "name": "embedded-nul-wrong",
    "password_hex": "61626300646566",
    "hash": "$2a$04$sy2O9Si6ADkZ3TV01/PvmuCfwLQPUll721jJ8TVqL0UntlTpmg0vy",
    "compared_hex": "5861626300646566",
    "matches": false
  },
  {
    "name": "nul-not-terminated",
    "password_hex": "61626300646566",
    "hash": "$2a$04$sy2O9Si6ADkZ3TV01/PvmuCfwLQPUll721jJ8TVqL0UntlTpmg0vy",
    "compared_hex": "616263",
    "matches": false
  },
  {
    "name": "nul-not-trimmed",
    "password_hex": "61626300646566",
    "hash": "$2a$04$sy2O9Si6ADkZ3TV01/PvmuCfwLQPUll721jJ8TVqL0UntlTpmg0vy",
    "compared_hex": "616263646566",
    "matches": false
  },
  {
    "name": "embedded-nul-version-b",
    "password_hex": "61626300646566",
    "hash": "$2b$04$sy2O9Si6ADkZ3TV01/PvmuCfwLQPUll721jJ8TVqL0UntlTpmg0vy",
    "compared_hex": "61626300646566",
    "matches": true
  },
  {
    "name": "embedded-nul-version-y",
    "password_hex": "61626300646566",
    "hash": "$2y$04$sy2O9Si6ADkZ3TV01/PvmuCfwLQPUll721jJ8TVqL0UntlTpmg0vy",
    "compared_hex": "61626300646566",
    "matches": true
  },
  {
    "name": "embedded-nul-version-x",
    "password_hex": "61626300646566",
    "hash": "$2x$04$sy2O9Si6ADkZ3TV01/PvmuCfwLQPUll721jJ8TVqL0UntlTpmg0vy",
    "compared_hex": "61626300646566",
    "matches": true
  },
  {
    "name": "utf8",
    "password_hex": "e5af86e7a2bcc3a9f09f9491",
    "hash": "$2a$04$PSijummjvvr1elWaYPcdO.qldpYWnZP4Zhhw8AQXFHwlUZFlLum3q",
    "compared_hex": "e5af86e7a2bcc3a9f09f9491",
    "matches": true
  },
  {
    "name": "utf8-wrong",
    "password_hex": "e5af86e7a2bcc3a9f09f9491",
    "hash": "$2a$04$PSijummjvvr1elWaYPcdO.qldpYWnZP4Zhhw8AQXFHwlUZFlLum3q",
    "compared_hex": "58e5af86e7a2bcc3a9f09f9491",
    "matches": false
  },
  {
    "name": "utf8-version-b",
    "password_hex": "e5af86e7a2bcc3a9f09f9491",
    "hash": "$2b$04$PSijummjvvr1elWaYPcdO.qldpYWnZP4Zhhw8AQXFHwlUZFlLum3q",
    "compared_hex": "e5af86e7a2bcc3a9f09f9491",
    "matches": true
  },
  {
    "name": "utf8-version-y",
    "password_hex": "e5af86e7a2bcc3a9f09f9491",
    "hash": "$2y$04$PSijummjvvr1elWaYPcdO.qldpYWnZP4Zhhw8AQXFHwlUZFlLum3q",
    "compared_hex": "e5af86e7a2bcc3a9f09f9491",
    "matches": true
  },
  {
    "name": "utf8-version-x",
    "password_hex": "e5af86e7a2bcc3a9f09f9491",
    "hash": "$2x$04$PSijummjvvr1elWaYPcdO.qldpYWnZP4Zhhw8AQXFHwlUZFlLum3q",
    "compared_hex": "e5af86e7a2bcc3a9f09f9491",
    "matches": true
  },
  {
    "name": "bytes72",
    "password_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "hash": "$2a$04$TMBHydJoZGhhaZ.Uo5WuWOwjgF0KNoHCRwWCysgVp5CAdnjFTiepm",
    "compared_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "matches": true
  },
  {
    "name": "bytes72-wrong",
    "password_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "hash": "$2a$04$TMBHydJoZGhhaZ.Uo5WuWOwjgF0KNoHCRwWCysgVp5CAdnjFTiepm",
    "compared_hex": "58414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "matches": false
  },
  {
    "name": "bytes72-long",
    "password_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "hash": "$2a$04$TMBHydJoZGhhaZ.Uo5WuWOwjgF0KNoHCRwWCysgVp5CAdnjFTiepm",
    "compared_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141747261696c696e672d64617461",
    "matches": true
  },
  {
    "name": "bytes72-version-b",
    "password_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "hash": "$2b$04$TMBHydJoZGhhaZ.Uo5WuWOwjgF0KNoHCRwWCysgVp5CAdnjFTiepm",
    "compared_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "matches": true
  },
  {
    "name": "bytes72-version-y",
    "password_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "hash": "$2y$04$TMBHydJoZGhhaZ.Uo5WuWOwjgF0KNoHCRwWCysgVp5CAdnjFTiepm",
    "compared_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "matches": true
  },
  {
    "name": "bytes72-version-x",
    "password_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "hash": "$2x$04$TMBHydJoZGhhaZ.Uo5WuWOwjgF0KNoHCRwWCysgVp5CAdnjFTiepm",
    "compared_hex": "414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141414141",
    "matches": true
  },
  {
    "name": "utf8-72",
    "password_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "hash": "$2a$04$Cbqsvy4WqvSRB3eSARi0RO3.vqL3.ss5cm322ijx1jo9/oDEJ2sUa",
    "compared_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "matches": true
  },
  {
    "name": "utf8-72-wrong",
    "password_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "hash": "$2a$04$Cbqsvy4WqvSRB3eSARi0RO3.vqL3.ss5cm322ijx1jo9/oDEJ2sUa",
    "compared_hex": "58c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "matches": false
  },
  {
    "name": "utf8-72-long",
    "password_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "hash": "$2a$04$Cbqsvy4WqvSRB3eSARi0RO3.vqL3.ss5cm322ijx1jo9/oDEJ2sUa",
    "compared_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9747261696c696e672d64617461",
    "matches": true
  },
  {
    "name": "utf8-72-version-b",
    "password_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "hash": "$2b$04$Cbqsvy4WqvSRB3eSARi0RO3.vqL3.ss5cm322ijx1jo9/oDEJ2sUa",
    "compared_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "matches": true
  },
  {
    "name": "utf8-72-version-y",
    "password_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "hash": "$2y$04$Cbqsvy4WqvSRB3eSARi0RO3.vqL3.ss5cm322ijx1jo9/oDEJ2sUa",
    "compared_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "matches": true
  },
  {
    "name": "utf8-72-version-x",
    "password_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "hash": "$2x$04$Cbqsvy4WqvSRB3eSARi0RO3.vqL3.ss5cm322ijx1jo9/oDEJ2sUa",
    "compared_hex": "c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9c3a9",
    "matches": true
  },
  {
    "name": "arbitrary-bytes",
    "password_hex": "fffe008041",
    "hash": "$2a$04$3TrRrWAH2NPHAaUMjrpf3.HLzVkFVNI/Dvo96u0acJTGAhKXc9MtG",
    "compared_hex": "fffe008041",
    "matches": true
  },
  {
    "name": "arbitrary-bytes-wrong",
    "password_hex": "fffe008041",
    "hash": "$2a$04$3TrRrWAH2NPHAaUMjrpf3.HLzVkFVNI/Dvo96u0acJTGAhKXc9MtG",
    "compared_hex": "58fffe008041",
    "matches": false
  },
  {
    "name": "arbitrary-bytes-version-b",
    "password_hex": "fffe008041",
    "hash": "$2b$04$3TrRrWAH2NPHAaUMjrpf3.HLzVkFVNI/Dvo96u0acJTGAhKXc9MtG",
    "compared_hex": "fffe008041",
    "matches": true
  },
  {
    "name": "arbitrary-bytes-version-y",
    "password_hex": "fffe008041",
    "hash": "$2y$04$3TrRrWAH2NPHAaUMjrpf3.HLzVkFVNI/Dvo96u0acJTGAhKXc9MtG",
    "compared_hex": "fffe008041",
    "matches": true
  },
  {
    "name": "arbitrary-bytes-version-x",
    "password_hex": "fffe008041",
    "hash": "$2x$04$3TrRrWAH2NPHAaUMjrpf3.HLzVkFVNI/Dvo96u0acJTGAhKXc9MtG",
    "compared_hex": "fffe008041",
    "matches": true
  }
]"#;
fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hex = |byte| match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => panic!("invalid synthetic fixture hex"),
            };
            hex(pair[0]) * 16 + hex(pair[1])
        })
        .collect()
}

#[tokio::test]
async fn independent_go_vectors_preserve_raw_bytes_nul_utf8_versions_and_long_comparisons() {
    let worker = PasswordWorker::new(PasswordLimits::default()).unwrap();
    let vectors: Vec<GoVector> = serde_json::from_str(GO_VECTORS).unwrap();
    assert_eq!(vectors.len(), 41, "exact Go oracle vector count");
    for v in vectors {
        let result = worker.verify(&unhex(&v.compared_hex), &v.hash).await;
        assert!(
            matches!(result, Ok(found) if found == v.matches),
            "Go comparison mismatch for synthetic vector {} (secret values redacted)",
            v.name
        );
    }
    assert_eq!(worker.active_workers(), 0);
}

#[tokio::test]
async fn generation_uses_go_default_cost_and_accepts_exactly_72_untrimmed_bytes() {
    let worker = PasswordWorker::new(PasswordLimits::default()).unwrap();
    let raw = b"  raw\0password\n";
    let hash = worker
        .hash(raw)
        .await
        .expect("supported raw password must hash");
    assert!(
        hash.expose_hash().starts_with("$2a$10$") && hash.expose_hash().len() == 60,
        "Go generation uses the explicit cost10 TwoA format, not the Rust crate default"
    );
    assert_eq!(GO_DEFAULT_COST, 10);
    assert!(worker.verify(raw, hash.expose_hash()).await.unwrap());
    assert!(
        !worker
            .verify(b"raw\0password", hash.expose_hash())
            .await
            .unwrap()
    );
    assert!(
        !format!("{hash:?}").contains(hash.expose_hash()),
        "PasswordHash Debug must redact the stored hash"
    );
    assert!(!format!("{worker:?}").contains("raw"));
    let exact = vec![b'A'; MAX_GENERATION_BYTES];
    let hash = worker
        .hash(&exact)
        .await
        .expect("Go accepts exactly 72 bytes even though Rust non_truncating_hash does not");
    assert!(worker.verify(&exact, hash.expose_hash()).await.unwrap());
    let mut overlong = exact;
    overlong.push(b'Z');
    assert!(
        worker.verify(&overlong, hash.expose_hash()).await.unwrap(),
        "Go comparison ignores bytes beyond the first72"
    );
    assert!(matches!(
        worker.hash(&overlong).await,
        Err(PasswordError::PasswordTooLong)
    ));
    assert!(
        matches!(
            worker.hash("\u{00e9}".repeat(37).as_bytes()).await,
            Err(PasswordError::PasswordTooLong)
        ),
        "generation counts UTF8 bytes, not characters"
    );
}

#[tokio::test]
async fn resource_limits_reject_before_expensive_work_and_errors_never_disclose_inputs() {
    for limits in [
        PasswordLimits {
            workers: 0,
            ..PasswordLimits::default()
        },
        PasswordLimits {
            workers: 33,
            ..PasswordLimits::default()
        },
        PasswordLimits {
            max_cost: GO_DEFAULT_COST - 1,
            ..PasswordLimits::default()
        },
        PasswordLimits {
            max_cost: MAX_CONFIGURED_COST + 1,
            ..PasswordLimits::default()
        },
        PasswordLimits {
            max_verify_bytes: 71,
            ..PasswordLimits::default()
        },
        PasswordLimits {
            max_verify_bytes: MAX_CONFIGURED_VERIFY_BYTES + 1,
            ..PasswordLimits::default()
        },
    ] {
        assert!(matches!(
            PasswordWorker::new(limits),
            Err(PasswordError::InvalidLimits)
        ));
    }
    let worker = PasswordWorker::new(PasswordLimits {
        max_cost: 10,
        max_verify_bytes: 72,
        ..PasswordLimits::default()
    })
    .unwrap();
    let vectors: Vec<GoVector> = serde_json::from_str(GO_VECTORS).unwrap();
    let good_hash = &vectors[0].hash;
    for cost in [11, 16, 31] {
        let overcost = format!("{}{:02}{}", &good_hash[..4], cost, &good_hash[6..]);
        assert!(
            matches!(
                worker.verify(b"synthetic-sensitive-input", &overcost).await,
                Err(PasswordError::CostLimit)
            ),
            "overcost must be refused without computing bcrypt"
        );
    }
    assert!(matches!(
        worker.verify(&[b'a'; 73], good_hash).await,
        Err(PasswordError::InputTooLong)
    ));
    assert!(matches!(
        worker
            .verify(b"secret", &"x".repeat(MAX_STORED_HASH_BYTES + 1))
            .await,
        Err(PasswordError::InputTooLong)
    ));
    for malformed in ["", "not-a-bcrypt-hash", "$2a$10$short", "\u{5bc6}\u{78bc}"] {
        let error = worker
            .verify(b"synthetic-sensitive-input", malformed)
            .await
            .unwrap_err();
        assert_eq!(error, PasswordError::MalformedHash);
        let display = format!("{error:?} {error}");
        assert!(
            !display.contains("synthetic-sensitive-input")
                && !display.contains("not-a-bcrypt-hash")
        );
    }
    for (index, value) in [
        (0, b'!'),
        (1, b'3'),
        (2, b'z'),
        (3, b'!'),
        (4, b'x'),
        (6, b'!'),
        (10, b'!'),
        (50, b'!'),
    ] {
        let mut altered = good_hash.as_bytes().to_vec();
        altered[index] = value;
        let altered = String::from_utf8(altered).unwrap();
        assert!(
            matches!(
                worker.verify(b"secret", &altered).await,
                Err(PasswordError::MalformedHash)
            ),
            "malformed standard hash must fail closed before bcrypt"
        );
    }
    assert!(
        matches!(
            worker
                .verify(b"secret", &format!("{good_hash}suffix"))
                .await,
            Err(PasswordError::MalformedHash)
        ),
        "noncanonical Go ignored suffix acceptance is deliberately unsupported"
    );
    assert_eq!(worker.active_workers(), 0);
}
