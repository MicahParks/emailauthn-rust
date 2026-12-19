use std::error::Error as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

use super::*;

fn vectors() -> Value {
    serde_json::from_str(include_str!("../../tests/vectors.json")).expect("vectors")
}

fn text(value: &Value) -> String {
    value.as_str().expect("a string").to_owned()
}

fn token(name: &str) -> String {
    text(&vectors()["local"]["tokens"][name])
}

fn key_set(name: &str) -> String {
    vectors()[name].to_string()
}

struct KeySetServer {
    uri: Uri,
    requests: Arc<AtomicUsize>,
}

impl KeySetServer {
    async fn start(responses: Vec<(u16, String)>) -> Self {
        Self::start_slow(responses, Duration::ZERO).await
    }

    async fn start_slow(responses: Vec<(u16, String)>, delay: Duration) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = requests.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buffer = [0u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                let call = counted.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                let (status, body) = &responses[call.min(responses.len() - 1)];
                let response = format!(
                    "HTTP/1.1 {status} Status\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });
        Self {
            uri: format!("http://{address}/api/projects/p/.well-known/jwks.json")
                .parse()
                .expect("uri"),
            requests,
        }
    }

    async fn serving(key_sets: &[&str]) -> Self {
        Self::start(key_sets.iter().map(|name| (200, key_set(name))).collect()).await
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    fn verifier(&self) -> TokenVerifier {
        let issuer = text(&vectors()["local"]["issuer"]);
        let mut verifier =
            TokenVerifier::with_http_client(issuer, HttpClient::plaintext()).expect("verifier");
        verifier.key_set_uri = self.uri.clone();
        verifier
    }
}

async fn age(verifier: &TokenVerifier, by: Duration) {
    let earlier = |instant: Instant| instant.checked_sub(by).expect("an earlier instant");
    let mut cache = verifier.cache.lock().await;
    if let Some(keys) = &mut cache.keys {
        keys.fetched = earlier(keys.fetched);
    }
    cache.attempted = cache.attempted.map(earlier);
}

fn issued_at(token: &str) -> (i64, i64) {
    let payload = token.split('.').nth(1).expect("a payload");
    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).expect("base64url")).expect("json");
    (
        payload["iat"].as_i64().expect("iat"),
        payload["exp"].as_i64().expect("exp"),
    )
}

fn expected(name: &str) -> AccessTokenClaims {
    let vectors = vectors();
    let project = text(&vectors["project"]);
    let (iat, exp) = issued_at(&token(name));
    let base = AccessTokenClaims {
        iss: text(&vectors["local"]["issuer"]),
        sub: text(&vectors["user"]),
        aud: vec![project.clone()],
        exp,
        iat: Some(iat),
        jti: "0195c2de-7c4a-7000-8000-00000000d101".to_owned(),
        sid: text(&vectors["session"]),
        client_id: project.clone(),
        auth_time: Some(iat),
        acr: "aal1".to_owned(),
        amr: vec!["email".to_owned()],
        scope: None,
        email: "ada@example.com".to_owned(),
        email_verified: true,
        groups: Vec::new(),
        external_id: None,
        claims: Map::new(),
    };
    match name {
        "customClaims" => AccessTokenClaims {
            email_verified: false,
            claims: serde_json::from_str(r#"{"role":"admin","plan":{"seats":5}}"#).expect("json"),
            groups: serde_json::from_value(vectors["groups"].clone()).expect("groups"),
            external_id: Some("customer-42".to_owned()),
            acr: "aal2".to_owned(),
            amr: vec!["pwd".to_owned(), "otp".to_owned(), "mfa".to_owned()],
            ..base
        },
        "arrayAudience" => AccessTokenClaims {
            aud: vec![project, text(&vectors["client"])],
            client_id: text(&vectors["client"]),
            scope: Some("openid email".to_owned()),
            ..base
        },
        _ => base,
    }
}

#[tokio::test]
async fn accepts_what_the_backend_signed() {
    let server = KeySetServer::serving(&["jwks"]).await;
    let verifier = server.verifier();
    for name in [
        "rs256",
        "es256",
        "eddsa",
        "customClaims",
        "arrayAudience",
        "applicationAtJwt",
    ] {
        let claims = verifier
            .verify(&token(name))
            .await
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(claims, expected(name), "{name}");
    }
    assert_eq!(verifier.project(), text(&vectors()["project"]));
}

#[tokio::test]
async fn refuses_everything_else() {
    let server = KeySetServer::serving(&["jwks"]).await;
    let verifier = server.verifier();
    let cases = [
        ("expired", "expired"),
        ("noExpiry", "no exp"),
        ("wrongIssuer", "iss is not the issuer"),
        ("wrongAudience", "aud does not name the project"),
        ("wrongArrayAudience", "aud does not name the project"),
        ("forgedSignature", "signature does not verify"),
        ("hs256", "alg is not RS256, ES256, or EdDSA"),
        ("unknownKey", "is not in the key set"),
        ("rotatedKey", "is not in the key set"),
        ("wrongType", r#"typ "JWT" is not at+jwt"#),
        ("idToken", r#"typ "JWT" is not at+jwt"#),
        ("noType", "no typ"),
        ("noKeyId", "no kid"),
    ];
    for (name, reason) in cases {
        let err = verifier.verify(&token(name)).await.expect_err(name);
        assert!(err.to_string().contains(reason), "{name}: {err}");
    }
    let rs256 = token("rs256");
    let (header, rest) = rs256.split_once('.').expect("a header");
    let not_jwts = [
        String::new(),
        "not a jwt".to_owned(),
        "a.b".to_owned(),
        format!("{rs256}.x"),
        format!("{header}=.{rest}"),
        format!("WzFd.{rest}"),
        format!("{header}.WzFd.AA"),
        format!("{header}.e30.!!"),
    ];
    for token in not_jwts {
        let err = verifier.verify(&token).await.expect_err(&token);
        assert_eq!(err.reason(), "not a JWT", "{token}: {err}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetches_once_for_many_verifications() {
    let server = KeySetServer::serving(&["jwks"]).await;
    let verifier = Arc::new(server.verifier());
    assert_eq!(server.requests(), 0, "construction fetched");
    let mut verifications = JoinSet::new();
    for name in ["rs256", "es256", "eddsa", "customClaims"].repeat(4) {
        let verifier = verifier.clone();
        verifications.spawn(async move { verifier.verify(&token(name)).await });
    }
    while let Some(result) = verifications.join_next().await {
        result.expect("join").expect("verified");
    }
    assert_eq!(server.requests(), 1);
}

#[tokio::test]
async fn refetches_for_an_unknown_key_at_most_every_30_seconds() {
    let server = KeySetServer::serving(&["jwks", "rotatedJwks"]).await;
    let verifier = server.verifier();
    verifier.verify(&token("rs256")).await.expect("rs256");
    verifier
        .verify(&token("rotatedKey"))
        .await
        .expect_err("rotatedKey inside 30 seconds of the first fetch");
    assert_eq!(server.requests(), 1);
    age(&verifier, Duration::from_secs(30)).await;
    verifier
        .verify(&token("rotatedKey"))
        .await
        .expect("rotatedKey");
    assert_eq!(server.requests(), 2);
    verifier
        .verify(&token("unknownKey"))
        .await
        .expect_err("unknownKey");
    assert_eq!(server.requests(), 2, "refetched inside 30 seconds");
    age(&verifier, Duration::from_secs(30)).await;
    verifier
        .verify(&token("unknownKey"))
        .await
        .expect_err("unknownKey");
    assert_eq!(server.requests(), 3);
}

#[tokio::test]
async fn refreshes_after_10_minutes() {
    let server = KeySetServer::serving(&["jwks"]).await;
    let verifier = server.verifier();
    verifier.verify(&token("rs256")).await.expect("rs256");
    age(&verifier, Duration::from_secs(599)).await;
    verifier.verify(&token("rs256")).await.expect("rs256");
    assert_eq!(server.requests(), 1);
    age(&verifier, Duration::from_secs(1)).await;
    verifier.verify(&token("rs256")).await.expect("rs256");
    assert_eq!(server.requests(), 2);
}

#[tokio::test]
async fn keeps_the_cached_set_when_a_refresh_fails() {
    let server = KeySetServer::start(vec![(200, key_set("jwks")), (500, String::new())]).await;
    let verifier = server.verifier();
    verifier.verify(&token("rs256")).await.expect("rs256");
    age(&verifier, Duration::from_secs(660)).await;
    verifier.verify(&token("eddsa")).await.expect("eddsa");
    assert_eq!(server.requests(), 2);
    verifier
        .verify(&token("rotatedKey"))
        .await
        .expect_err("rotatedKey");
    assert_eq!(server.requests(), 2);
    age(&verifier, Duration::from_secs(30)).await;
    let err = verifier
        .verify(&token("rotatedKey"))
        .await
        .expect_err("rotatedKey");
    assert_eq!(server.requests(), 3);
    let cause = err.source().expect("the failed fetch");
    assert!(cause.to_string().contains("500"), "{cause}");
}

#[tokio::test]
async fn refuses_while_no_key_set_has_been_fetched() {
    let responses = [
        (500, String::new()),
        (404, String::new()),
        (200, "not json".to_owned()),
        (200, "{}".to_owned()),
        (200, r#"{"keys":{}}"#.to_owned()),
        (200, "[]".to_owned()),
    ];
    for (status, body) in responses {
        let server = KeySetServer::start(vec![(status, body.clone())]).await;
        let verifier = server.verifier();
        let err = verifier.verify(&token("rs256")).await.expect_err(&body);
        assert_eq!(
            err.reason(),
            "the key set is unavailable",
            "{status} {body}"
        );
        assert!(err.source().is_some(), "{status} {body}");
        verifier.verify(&token("rs256")).await.expect_err(&body);
        assert_eq!(server.requests(), 2, "{status} {body}: no second fetch");
    }
}

#[tokio::test]
async fn fetches_at_once_after_a_failed_first_fetch() {
    let server = KeySetServer::start(vec![(503, String::new()), (200, key_set("jwks"))]).await;
    let verifier = server.verifier();
    verifier.verify(&token("rs256")).await.expect_err("rs256");
    verifier.verify(&token("rs256")).await.expect("rs256");
    assert_eq!(server.requests(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_verifications_share_a_failed_fetch() {
    let server =
        KeySetServer::start_slow(vec![(500, String::new())], Duration::from_millis(300)).await;
    let verifier = Arc::new(server.verifier());
    let mut verifications = JoinSet::new();
    for _ in 0..8 {
        let verifier = verifier.clone();
        verifications.spawn(async move { verifier.verify(&token("rs256")).await });
    }
    while let Some(result) = verifications.join_next().await {
        let err = result.expect("join").expect_err("no key set");
        assert_eq!(err.reason(), "the key set is unavailable");
        let cause = err.source().expect("the failed fetch");
        assert!(cause.to_string().contains("500"), "{cause}");
    }
    assert_eq!(server.requests(), 1);
}

#[tokio::test]
async fn skips_keys_it_cannot_use_and_refuses_keys_that_do_not_fit() {
    let vectors = vectors();
    let keys = vectors["jwks"]["keys"].as_array().expect("keys").clone();
    let find = |kid: &str| -> Value {
        keys.iter()
            .find(|key| key["kid"] == kid)
            .cloned()
            .expect("a vector key")
    };
    let rsa = find("0195c2de-7c4a-7000-8000-00000000c001");
    let ec = find("0195c2de-7c4a-7000-8000-00000000c005");
    let with = |key: &Value, name: &str, value: Value| -> Value {
        let mut key = key.clone();
        key[name] = value;
        key
    };
    let unusable = [
        serde_json::json!({"kty": "oct", "kid": "oct", "k": "c2VjcmV0"}),
        with(&ec, "crv", "P-384".into()),
        with(&rsa, "alg", "RS512".into()),
        with(&rsa, "n", "!!".into()),
        with(&ec, "x", "AA".into()),
        serde_json::json!("not a key"),
    ];
    let mut served = unusable.to_vec();
    served.extend(keys.iter().cloned());
    let server = KeySetServer::start(vec![(
        200,
        serde_json::json!({ "keys": served }).to_string(),
    )])
    .await;
    let verifier = server.verifier();
    for name in ["rs256", "es256", "eddsa"] {
        verifier.verify(&token(name)).await.expect(name);
    }

    let misfits = [
        (
            "an RSA key labeled ES256",
            with(&rsa, "alg", "ES256".into()),
        ),
        ("an encryption key", with(&rsa, "use", "enc".into())),
        (
            "an EC key under the RSA key's ID",
            with(&ec, "kid", rsa["kid"].clone()),
        ),
    ];
    for (case, key) in misfits {
        let server = KeySetServer::start(vec![(
            200,
            serde_json::json!({ "keys": [key] }).to_string(),
        )])
        .await;
        let err = server
            .verifier()
            .verify(&token("rs256"))
            .await
            .expect_err(case);
        assert!(err.reason().contains("does not fit"), "{case}: {err}");
    }
}

#[test]
fn validates_the_issuer() {
    let valid = [
        ("https://auth.example.com/api/projects/p", "p"),
        ("https://auth.example.com/api/projects/p/", "p"),
        ("http://127.0.0.1:8080/projects/p//", "p"),
    ];
    for (issuer, project) in valid {
        let verifier = TokenVerifier::new(issuer).unwrap_or_else(|err| panic!("{issuer}: {err}"));
        assert_eq!(verifier.project(), project, "{issuer}");
        assert_eq!(verifier.issuer, issuer.trim_end_matches('/'), "{issuer}");
    }
    let invalid = [
        "",
        "not a url",
        "auth.example.com/api/projects/p",
        "ftp://auth.example.com/api/projects/p",
        "https:///api/projects/p",
        "https://auth.example.com/api",
        "https://auth.example.com/api/projects",
        "https://auth.example.com/api/projects/",
        "https://auth.example.com/api/project/p",
        "https://auth.example.com/api/projects//p",
        "https://auth.example.com/api/projects/p?tenant=1",
    ];
    for issuer in invalid {
        assert!(
            matches!(TokenVerifier::new(issuer), Err(Error::InvalidIssuer(_))),
            "{issuer}"
        );
    }
}
