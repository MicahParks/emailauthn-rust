use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD_NO_PAD;
use emailauthn::buffa::Message as _;
use emailauthn::v1::{CreateFlowRequest, CreateFlowResponse, FlowIntent};
use emailauthn::{
    Client, DEFAULT_MAX_RETRIES, DEFAULT_MAX_RETRY_DELAY, ErrorCode, ErrorInfo, RetryInfo,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

struct Case {
    name: &'static str,
    failures: usize,
    reason: &'static str,
    delay: Option<Duration>,
    max_retries: u32,
    max_retry_delay: Duration,
    calls: usize,
    succeeds: bool,
}

const fn case(name: &'static str, failures: usize, calls: usize, succeeds: bool) -> Case {
    Case {
        name,
        failures,
        reason: "RATE_LIMITED",
        delay: Some(Duration::from_millis(10)),
        max_retries: DEFAULT_MAX_RETRIES,
        max_retry_delay: DEFAULT_MAX_RETRY_DELAY,
        calls,
        succeeds,
    }
}

fn limited(reason: &str, delay: Option<Duration>) -> String {
    let info = ErrorInfo {
        reason: reason.into(),
        domain: "emailauthn.com".into(),
        ..Default::default()
    };
    let mut details = vec![format!(
        r#"{{"type":"google.rpc.ErrorInfo","value":"{}"}}"#,
        STANDARD_NO_PAD.encode(info.encode_to_vec())
    )];
    if let Some(delay) = delay {
        let retry = RetryInfo {
            retry_delay: emailauthn::buffa_types::google::protobuf::Duration::from(delay).into(),
            ..Default::default()
        };
        details.push(format!(
            r#"{{"type":"google.rpc.RetryInfo","value":"{}"}}"#,
            STANDARD_NO_PAD.encode(retry.encode_to_vec())
        ));
    }
    let body = format!(
        r#"{{"code":"resource_exhausted","message":"slow down","details":[{}]}}"#,
        details.join(",")
    );
    format!(
        "HTTP/1.1 429 Too Many Requests\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn sign_in() -> CreateFlowRequest {
    CreateFlowRequest::default()
        .with_intent(FlowIntent::SignIn)
        .with_email("ada@example.com")
}

async fn read_request(stream: &mut TcpStream) {
    let mut request = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = stream.read(&mut buffer).await.expect("read");
        assert_ne!(read, 0, "the request ended early");
        request.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|length| length.parse().ok())
                .unwrap_or(0);
            if body.len() >= length {
                return;
            }
        }
    }
}

async fn serve(failures: usize, failure: String) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let calls = Arc::new(AtomicUsize::new(0));
    let counted = calls.clone();
    let ok = CreateFlowResponse::default().encode_to_vec();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.expect("accept");
            read_request(&mut stream).await;
            let call = counted.fetch_add(1, Ordering::SeqCst) + 1;
            let response = if call <= failures {
                failure.clone().into_bytes()
            } else {
                let mut response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/proto\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    ok.len()
                )
                .into_bytes();
                response.extend_from_slice(&ok);
                response
            };
            stream.write_all(&response).await.expect("write");
        }
    });
    (format!("http://{address}/api"), calls)
}

#[tokio::test]
async fn retries_only_what_the_server_asks() {
    let cases = [
        case("retried after the delay", 2, 3, true),
        case("gives up after two retries", 3, 3, false),
        Case {
            delay: Some(Duration::from_secs(3600)),
            ..case("a delay above the cap", 1, 1, false)
        },
        Case {
            delay: None,
            ..case("no RetryInfo", 1, 1, false)
        },
        Case {
            reason: "PLAN_LIMIT_REACHED",
            ..case("another reason", 1, 1, false)
        },
        Case {
            max_retries: 0,
            ..case("turned off", 1, 1, false)
        },
        Case {
            max_retries: 1,
            ..case("one retry", 2, 2, false)
        },
        Case {
            max_retry_delay: Duration::from_millis(5),
            ..case("a lowered cap", 1, 1, false)
        },
        Case {
            max_retry_delay: Duration::from_millis(10),
            ..case("a delay equal to the cap", 1, 2, true)
        },
    ];
    for case in cases {
        let (base_url, calls) = serve(case.failures, limited(case.reason, case.delay)).await;
        let client = Client::builder("ea_sk_example", base_url)
            .max_retries(case.max_retries)
            .max_retry_delay(case.max_retry_delay)
            .build()
            .expect("client");
        let result = client.flows.create_flow(sign_in()).await;
        assert_eq!(calls.load(Ordering::SeqCst), case.calls, "{}", case.name);
        match result {
            Ok(_) => assert!(case.succeeds, "{} succeeded", case.name),
            Err(err) => {
                assert!(!case.succeeds, "{}: {err:?}", case.name);
                assert_eq!(err.code, ErrorCode::ResourceExhausted, "{}", case.name);
            }
        }
    }
}

#[tokio::test]
async fn stops_waiting_at_the_timeout() {
    let (base_url, calls) = serve(
        1,
        limited("RATE_LIMITED", Some(Duration::from_millis(1500))),
    )
    .await;
    let client = Client::new("ea_sk_example", base_url).expect("client");
    let started = Instant::now();
    let result = client
        .flows
        .create_flow_with_options(
            sign_in(),
            emailauthn::connectrpc::client::CallOptions::default()
                .with_timeout(Duration::from_millis(200)),
        )
        .await;
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(started.elapsed() < Duration::from_secs(1));
}
