use serde_json::Value;

use super::*;
use crate::v1::EventType;
use crate::{session_name, user_name};

struct Vector {
    secret: String,
    header: String,
    header_from_other_secret: String,
    body: String,
    timestamp: u64,
    project: String,
    user: String,
    session: String,
}

fn vector() -> Vector {
    let vectors: Value =
        serde_json::from_str(include_str!("../../tests/vectors.json")).expect("vectors");
    let text = |value: &Value| value.as_str().expect("a string").to_owned();
    let webhook = &vectors["webhook"];
    Vector {
        secret: text(&webhook["secret"]),
        header: text(&webhook["header"]),
        header_from_other_secret: text(&webhook["headerFromOtherSecret"]),
        body: text(&webhook["body"]),
        timestamp: webhook["timestamp"].as_u64().expect("timestamp"),
        project: text(&vectors["project"]),
        user: text(&vectors["user"]),
        session: text(&vectors["session"]),
    }
}

fn at(timestamp: u64, offset: i64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(timestamp.saturating_add_signed(offset))
}

const HOUR: Duration = Duration::from_secs(3600);
const MINUTE: Duration = Duration::from_secs(60);

#[test]
fn accepts_what_the_backend_signed() {
    let v = vector();
    let (timestamp, signature) = v.header.split_once(',').expect("two parts");
    let (_, other_signature) = v
        .header_from_other_secret
        .split_once(',')
        .expect("two parts");
    let cases = [
        ("the vector", v.header.clone(), 0, DEFAULT_WEBHOOK_TOLERANCE),
        (
            "a match before another v1",
            format!("{},{other_signature}", v.header),
            0,
            DEFAULT_WEBHOOK_TOLERANCE,
        ),
        (
            "a match after another v1",
            format!("{},{signature}", v.header_from_other_secret),
            0,
            DEFAULT_WEBHOOK_TOLERANCE,
        ),
        (
            "fields in another order",
            format!("{signature}, {timestamp}"),
            0,
            DEFAULT_WEBHOOK_TOLERANCE,
        ),
        (
            "unknown fields in the header",
            format!("{},v2=later", v.header),
            0,
            DEFAULT_WEBHOOK_TOLERANCE,
        ),
        (
            "late within the default",
            v.header.clone(),
            300,
            DEFAULT_WEBHOOK_TOLERANCE,
        ),
        (
            "early within the default",
            v.header.clone(),
            -300,
            DEFAULT_WEBHOOK_TOLERANCE,
        ),
        (
            "late within a wider tolerance",
            v.header.clone(),
            1800,
            HOUR,
        ),
    ];
    for (name, header, offset, tolerance) in cases {
        let event = verify_webhook_at(
            &v.secret,
            &header,
            v.body.as_bytes(),
            tolerance,
            at(v.timestamp, offset),
        )
        .unwrap_or_else(|err| panic!("{name}: {err}"));
        let user = user_name(&v.project, &v.user);
        assert_eq!(
            event.name.as_deref(),
            Some("events/0195c2de-7c4a-7000-8000-00000000d001")
        );
        assert_eq!(event.r#type, Some(EventType::SessionCreated.into()));
        assert_eq!(
            event.create_time.as_option().map(|time| time.seconds),
            Some(1767225600)
        );
        assert_eq!(event.project, Some(format!("projects/{}", v.project)));
        assert_eq!(event.email.as_deref(), Some("ada@example.com"));
        assert_eq!(event.end_user.as_deref(), Some(user.as_str()));
        assert_eq!(event.user.name.as_deref(), Some(user.as_str()));
        assert_eq!(event.user.external_id.as_deref(), Some("customer-42"));
        assert_eq!(
            event.session.name,
            Some(session_name(&v.project, &v.user, &v.session))
        );
    }
}

#[test]
fn rejects_everything_else() {
    let v = vector();
    let (timestamp, signature) = v.header.split_once(',').expect("two parts");
    let unix = v.timestamp;
    let mac = signature.trim_start_matches("v1=");
    let header = v.header.as_str();
    let changed = format!("{} ", v.body);
    let body = v.body.as_str();
    let secret = v.secret.as_str();
    let default = DEFAULT_WEBHOOK_TOLERANCE;
    let cases: [(&str, &str, &str, &str, i64, Duration); 17] = [
        ("late", secret, header, body, 301, default),
        ("early", secret, header, body, -301, default),
        ("beyond a minute", secret, header, body, 120, MINUTE),
        ("another secret", "whsec_other", header, body, 0, default),
        (
            "signed by another secret",
            secret,
            &v.header_from_other_secret,
            body,
            0,
            default,
        ),
        (
            "two v1, neither matching",
            secret,
            &format!("{},v1={}", v.header_from_other_secret, &mac[..32]),
            body,
            0,
            default,
        ),
        ("a changed body", secret, header, &changed, 0, default),
        (
            "a changed timestamp",
            secret,
            &format!("t={},{signature}", unix + 1),
            body,
            0,
            default,
        ),
        (
            "a padded timestamp",
            secret,
            &format!("t=0{unix},{signature}"),
            body,
            0,
            default,
        ),
        (
            "a signed timestamp",
            secret,
            &format!("t=+{unix},{signature}"),
            body,
            0,
            default,
        ),
        (
            "the largest timestamp",
            secret,
            &format!("t={},{signature}", u64::MAX),
            body,
            0,
            default,
        ),
        (
            "an uppercase signature",
            secret,
            &format!("{timestamp},v1={}", mac.to_uppercase()),
            body,
            0,
            default,
        ),
        (
            "a truncated signature",
            secret,
            &format!("{timestamp},v1={}", &mac[..32]),
            body,
            0,
            default,
        ),
        (
            "not hex",
            secret,
            &format!("{timestamp},v1=é"),
            body,
            0,
            default,
        ),
        ("no signature", secret, timestamp, body, 0, default),
        ("no timestamp", secret, signature, body, 0, default),
        ("an empty header", secret, "", body, 0, default),
    ];
    for (name, secret, header, body, offset, tolerance) in cases {
        let result =
            verify_webhook_at(secret, header, body.as_bytes(), tolerance, at(unix, offset));
        assert!(
            matches!(result, Err(WebhookError::InvalidSignature(_))),
            "{name}: {result:?}"
        );
    }
}

fn header_now(secret: &str, age: Duration, body: &[u8]) -> String {
    let sent = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock past 1970")
        - age;
    let timestamp = sent.as_secs().to_string();
    format!("t={timestamp},v1={}", sign(secret, &timestamp, body))
}

#[test]
fn refuses_an_empty_secret() {
    let header = header_now("", Duration::ZERO, b"{}");
    let result = verify_webhook("", &header, b"{}", DEFAULT_WEBHOOK_TOLERANCE);
    assert!(
        matches!(result, Err(WebhookError::EmptySecret)),
        "{result:?}"
    );
}

#[test]
fn reads_an_event_from_a_newer_server() {
    let body = br#"{"name":"events/1","type":"EVENT_TYPE_FROM_THE_FUTURE","futureField":{"a":1}}"#;
    let header = header_now("whsec_test", Duration::ZERO, body);
    let event =
        verify_webhook("whsec_test", &header, body, DEFAULT_WEBHOOK_TOLERANCE).expect("event");
    assert_eq!(event.name.as_deref(), Some("events/1"));
    assert_eq!(event.r#type, None);
}

#[test]
fn tells_a_signed_body_that_is_not_an_event_from_a_bad_signature() {
    let header = header_now("whsec_test", Duration::ZERO, b"not json");
    let result = verify_webhook(
        "whsec_test",
        &header,
        b"not json",
        DEFAULT_WEBHOOK_TOLERANCE,
    );
    assert!(
        matches!(result, Err(WebhookError::InvalidEvent(_))),
        "{result:?}"
    );
}

#[test]
fn uses_the_clock() {
    let header = header_now("whsec_test", HOUR, b"{}");
    let result = verify_webhook("whsec_test", &header, b"{}", DEFAULT_WEBHOOK_TOLERANCE);
    assert!(
        matches!(result, Err(WebhookError::InvalidSignature(_))),
        "{result:?}"
    );
}
