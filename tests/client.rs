use emailauthn::v1::GetFlowRequest;
use emailauthn::{Client, Error};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const API_KEY: &str = "ea_sk_example";

async fn serve_once(listener: TcpListener) -> String {
    let (mut stream, _) = listener.accept().await.expect("accept");
    let mut request = Vec::new();
    let mut buffer = [0u8; 4096];
    loop {
        let read = stream.read(&mut buffer).await.expect("read");
        request.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
        if let Some((head, body)) = text.split_once("\r\n\r\n") {
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length: "))
                .and_then(|length| length.parse().ok())
                .unwrap_or(0);
            if body.len() >= length {
                break;
            }
        }
        assert_ne!(read, 0, "the request ended early");
    }
    stream
        .write_all(
            b"HTTP/1.1 200 OK\r\ncontent-type: application/proto\r\ncontent-length: 0\r\n\r\n",
        )
        .await
        .expect("write");
    String::from_utf8_lossy(&request).to_ascii_lowercase()
}

#[tokio::test]
async fn sends_the_key_under_the_base_path() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let server = tokio::spawn(serve_once(listener));

    let client =
        Client::new(format!("{API_KEY}\n"), format!("http://{address}/api/")).expect("client");
    let response = client
        .flows
        .get_flow(GetFlowRequest::default().with_name("projects/p/flows/f"))
        .await
        .expect("response")
        .into_owned();
    assert!(response.flow.is_unset());

    let request = server.await.expect("server");
    assert!(
        request.starts_with("post /api/emailauthn.v1.flowservice/getflow http/1.1\r\n"),
        "{request}"
    );
    assert!(
        request.contains("\r\nauthorization: bearer ea_sk_example\r\n"),
        "{request}"
    );
}

#[test]
fn uses_the_base_url() {
    let client = Client::new(API_KEY, "https://auth.example.com/api/").expect("client");
    for base_uri in [
        client.flows.config().base_uri(),
        client.users.config().base_uri(),
        client.user_emails.config().base_uri(),
        client.sessions.config().base_uri(),
        client.passwords.config().base_uri(),
        client.totp.config().base_uri(),
        client.passkeys.config().base_uri(),
        client.social_identities.config().base_uri(),
        client.groups.config().base_uri(),
        client.project_config.config().base_uri(),
    ] {
        assert_eq!(base_uri.to_string(), "https://auth.example.com/api");
    }
    assert!(!format!("{client:?}").contains(API_KEY));
}

#[test]
fn rejects_what_cannot_be_sent() {
    for base_url in [
        "",
        "auth.example.com/api",
        "ftp://auth.example.com",
        "http://",
    ] {
        let result = Client::new(API_KEY, base_url);
        assert!(
            matches!(result, Err(Error::InvalidBaseUrl(_))),
            "{base_url:?}"
        );
    }
    let result = Client::new("ea_sk_\nexample", "https://auth.example.com/api");
    assert!(matches!(result, Err(Error::InvalidApiKey)));
}
