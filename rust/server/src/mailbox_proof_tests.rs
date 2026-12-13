use super::*;
const EMAIL: &str = "proof+exact@example.invalid";
fn delivered(cache: &EmailVerification, now: u64) -> Zeroizing<String> {
    let key = mailbox_key(EMAIL);
    let code = cache.issue(&key, 0, now).unwrap();
    cache.codes.lock().unwrap().get_mut(&key).unwrap().delivered = true;
    Zeroizing::new(std::str::from_utf8(&*code).unwrap().to_owned())
}

#[test]
fn reservation_blocks_verification_and_replacement_but_not_another_mailbox() {
    let cache = EmailVerification::default();
    let code = delivered(&cache, 100);
    let proof = cache.reserve_mailbox(EMAIL, &code, 101).unwrap();
    assert_eq!(
        cache.reserve_mailbox(EMAIL, &code, 102).err(),
        Some(EmailError::InvalidCode)
    );
    assert_eq!(
        cache.verify_mailbox(EMAIL, &code, 102),
        Err(EmailError::InvalidCode)
    );
    assert_eq!(
        cache.issue(&mailbox_key(EMAIL), 0, 100 + COOLDOWN).err(),
        Some(EmailError::Cooldown)
    );
    assert!(
        cache
            .issue(&mailbox_key("other@example.invalid"), 0, 100 + COOLDOWN)
            .is_ok()
    );
    proof.consume().unwrap();
    assert_eq!(
        cache.verify_mailbox(EMAIL, &code, 161),
        Err(EmailError::InvalidCode)
    );
    let second = delivered(&cache, 161);
    assert!(cache.verify_mailbox(EMAIL, &second, 162).is_ok());
    assert_eq!(
        cache.reserve_mailbox(EMAIL, &second, 163).err(),
        Some(EmailError::InvalidCode)
    );
}

#[test]
fn undelivered_or_expired_code_cannot_be_held_and_release_never_extends_ttl() {
    let cache = EmailVerification::default();
    let key = mailbox_key(EMAIL);
    let code = cache.issue(&key, 0, 100).unwrap();
    let code = std::str::from_utf8(&*code).unwrap();
    assert_eq!(
        cache.reserve_mailbox(EMAIL, code, 101).err(),
        Some(EmailError::InvalidCode)
    );
    cache.codes.lock().unwrap().get_mut(&key).unwrap().delivered = true;
    let proof = cache
        .reserve_mailbox(EMAIL, code, 100 + CODE_TTL - 1)
        .unwrap();
    assert_eq!(
        cache.issue(&key, 0, 100 + CODE_TTL).err(),
        Some(EmailError::Cooldown)
    );
    drop(proof);
    assert_eq!(
        cache.reserve_mailbox(EMAIL, code, 100 + CODE_TTL).err(),
        Some(EmailError::InvalidCode)
    );
    assert!(cache.issue(&key, 0, 100 + CODE_TTL).is_ok());
}

#[tokio::test]
async fn cancelling_a_reservation_preserves_previous_failures_and_allows_retry() {
    let cache = std::sync::Arc::new(EmailVerification::default());
    let code = delivered(&cache, 100);
    for _ in 1..MAX_ATTEMPTS {
        assert_eq!(
            cache.verify_mailbox(EMAIL, "wrong!", 101),
            Err(EmailError::InvalidCode)
        );
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn({
        let c = cache.clone();
        let code = code.clone();
        async move {
            let _proof = c.reserve_mailbox(EMAIL, &code, 102).unwrap();
            tx.send(()).unwrap();
            std::future::pending::<()>().await;
        }
    });
    rx.await.unwrap();
    assert_eq!(
        cache.verify_mailbox(EMAIL, &code, 103),
        Err(EmailError::InvalidCode)
    );
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    drop(cache.reserve_mailbox(EMAIL, &code, 104).unwrap());
    assert_eq!(
        cache.reserve_mailbox(EMAIL, "wrong!", 105).err(),
        Some(EmailError::TooManyAttempts)
    );
    assert_eq!(
        cache.verify_mailbox(EMAIL, &code, 106),
        Err(EmailError::TooManyAttempts)
    );
}
