include!("readme/token_verifier.rs");

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

fn serve_key_set(issuer: &str, key_set: String) {
    let (address, path) = issuer
        .strip_prefix("http://")
        .and_then(|rest| rest.split_once('/'))
        .expect("an http issuer");
    let listener = TcpListener::bind(address).expect("the vectors' issuer address is free");
    let request_line = format!("GET /{path}/.well-known/jwks.json ");
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut request = [0; 2048];
            let read = stream.read(&mut request).unwrap_or(0);
            let response = if request[..read].starts_with(request_line.as_bytes()) {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{key_set}",
                    key_set.len()
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    .to_owned()
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });
}

#[tokio::test]
async fn the_readme_code_verifies_what_the_backend_signed_and_nothing_else() {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("vectors.json")).expect("vectors");
    let text = |value: &serde_json::Value| value.as_str().expect("a string").to_owned();
    let issuer = text(&vectors["local"]["issuer"]);
    let project = text(&vectors["project"]);
    let user = text(&vectors["user"]);
    let session = text(&vectors["session"]);
    let token = |name: &str| text(&vectors["local"]["tokens"][name]);
    serve_key_set(&issuer, vectors["jwks"].to_string());
    let verifier = TokenVerifier::new(&issuer).expect("verifier");

    for name in ["rs256", "es256", "eddsa", "customClaims", "arrayAudience"] {
        let signed_in = authenticate(&verifier, &token(name))
            .await
            .unwrap_or_else(|err| panic!("{name}: {err}"));
        assert_eq!(
            signed_in.user,
            format!("projects/{project}/users/{user}"),
            "{name}"
        );
        assert_eq!(
            signed_in.session,
            format!("projects/{project}/users/{user}/sessions/{session}"),
            "{name}"
        );
        assert_eq!(signed_in.claims.email, "ada@example.com", "{name}");
        assert_eq!(
            signed_in.claims.email_verified,
            name != "customClaims",
            "{name}"
        );
    }

    let refused = [
        ("expired", "expired"),
        ("noExpiry", "no exp"),
        ("wrongIssuer", "iss"),
        ("wrongAudience", "aud"),
        ("forgedSignature", "signature"),
        ("hs256", "alg"),
        ("wrongType", "typ"),
        ("idToken", "typ"),
        ("rotatedKey", "not in the key set"),
        ("unknownKey", "not in the key set"),
    ];
    for (name, reason) in refused {
        let err = authenticate(&verifier, &token(name))
            .await
            .err()
            .unwrap_or_else(|| panic!("{name} was accepted"));
        assert!(err.to_string().contains(reason), "{name}: {err}");
    }
}
