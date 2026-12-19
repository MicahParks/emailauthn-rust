use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use emailauthn::buffa::Message as _;
use emailauthn::{ConnectError, ERROR_DOMAIN, ErrorInfo, ErrorReason, reason_of};

fn detail(reason: &str, domain: &str) -> String {
    let info = ErrorInfo {
        reason: reason.into(),
        domain: domain.into(),
        ..Default::default()
    };
    format!(
        r#"{{"type":"google.rpc.ErrorInfo","value":"{}"}}"#,
        STANDARD_NO_PAD.encode(info.encode_to_vec())
    )
}

#[test]
fn reads_the_reason() {
    let cases = [
        (
            "a known reason",
            vec![detail("CODE_INCORRECT", ERROR_DOMAIN)],
            ErrorReason::CodeIncorrect,
        ),
        (
            "after another domain's detail",
            vec![
                detail("OTHER", "example.com"),
                detail("FLOW_EXPIRED", ERROR_DOMAIN),
            ],
            ErrorReason::FlowExpired,
        ),
        (
            "a reason from a newer server",
            vec![detail("FROM_THE_FUTURE", ERROR_DOMAIN)],
            ErrorReason::Unspecified,
        ),
        (
            "another domain",
            vec![detail("CODE_INCORRECT", "example.com")],
            ErrorReason::Unspecified,
        ),
        ("no details", vec![], ErrorReason::Unspecified),
    ];
    for (name, details, want) in cases {
        let error: ConnectError = serde_json::from_str(&format!(
            r#"{{"code":"invalid_argument","message":"refused","details":[{}]}}"#,
            details.join(",")
        ))
        .expect("a Connect error");
        assert_eq!(reason_of(&error), want, "{name}");
    }
}
