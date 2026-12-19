# EmailAuthn for Rust

The Rust SDK for [EmailAuthn](https://emailauthn.com): email codes and links, passwords, passkeys, social sign-in, authenticator apps, users, sessions, and groups.

## Install

```sh
cargo add emailauthn
cargo add tokio --features macros,rt-multi-thread
```

Rust 1.88 or later. The clients and the token verifier are async and run on Tokio. The generated code is in the crate, so a build needs neither `buf` nor `protoc`.

## Client

```rust
use emailauthn::{Client, v1};

let client = Client::new(
    std::env::var("EMAILAUTHN_API_KEY")?,
    std::env::var("EMAILAUTHN_BASE_URL")?,
)?;
```

The base URL is your instance's public URL plus `/api`, such as `https://auth.example.com/api`; an `http://` base URL connects without TLS. The key, a secret `ea_sk_…` or a publishable `ea_pk_…`, is sent as `Authorization: Bearer <key>`.

`Client` holds one generated [Connect](https://connectrpc.com) client per service:

| Field | Service |
| --- | --- |
| `client.flows` | `FlowService`: sign-in, step-up, address verification, password reset, identity linking |
| `client.users` | `UserService` |
| `client.user_emails` | `UserEmailService` |
| `client.sessions` | `SessionService` |
| `client.passwords` | `PasswordService` |
| `client.totp` | `TotpService` |
| `client.passkeys` | `PasskeyService` |
| `client.social_identities` | `SocialIdentityService` |
| `client.groups` | `GroupService` |
| `client.project_config` | `ProjectConfigService` |

The messages and enums are in `emailauthn::v1`.

- A request is built with `with_…` setters, or as a struct literal ending in `..Default::default()`; a message field, and a oneof set to a message, takes `.into()`.
- `.into_owned()` on a response gives the message; `.view()` borrows it without copying.
- Scalar and enum fields are `Option`s. A message field reads as its default when unset; `is_set()` tells them apart.
- `Client::new` returns an `emailauthn::Error` if the base URL is not an `http` or `https` URL, the key cannot be sent as a header, or the platform's TLS roots cannot be loaded.
- `Client::builder(api_key, base_url).http_client(…)` takes a `connectrpc::client::HttpClient` of your own, for a private certificate authority or client certificates.

A call refused with `RATE_LIMITED` whose `google.rpc.RetryInfo` asks for at most `max_retry_delay` (default 2 seconds) is retried after that delay plus up to 100 ms of jitter, at most `max_retries` times (default 2; `0` turns retries off), inside the call's timeout. An abuse window asks for the time to the next clock hour, so it returns at once unless the hour is under 2 seconds away. The clients run over `emailauthn::Transport`, which does this around the `HttpClient`.

```rust
let client = emailauthn::Client::builder(api_key, base_url)
    .max_retries(4)
    .max_retry_delay(std::time::Duration::from_secs(5))
    .build()?;
```

## Sign in

A sign-in is a flow. Create a `SIGN_IN` flow for the address the user typed, and keep the flow's name and its flow token: every later call for the flow needs both.

```rust
let created = client
    .flows
    .create_flow(
        v1::CreateFlowRequest::default()
            .with_intent(v1::FlowIntent::SignIn)
            .with_email("ada@example.com"),
    )
    .await?
    .into_owned();
let flow_name = created.flow.name.clone().unwrap_or_default();
let flow_token = created.flow_token.clone().unwrap_or_default();
```

When email is the only first factor the project enables, EmailAuthn emails a code and a link at once. Otherwise set `send_email` on the request to send them now, or advance the flow with `FlowInput.send_email` when the user picks email. With a secret key, `send_email: v1::SendEmailInput::default().with_delivery(v1::EmailDelivery::Returned).into()` sends nothing and returns `code` and `link` in the response, for delivering them yourself.

Submit the code the user typed:

```rust
let advanced = client
    .flows
    .advance_flow(v1::AdvanceFlowRequest {
        name: Some(flow_name.clone()),
        flow_token: Some(flow_token.clone()),
        action: v1::FlowInput {
            input: Some(v1::flow_input::Input::EmailCode(code)),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    })
    .await?
    .into_owned();
if advanced.flow.step == Some(v1::FlowStep::Done.into()) {
    let result = advanced.result.ok_or("the flow has no result")?;
    let user = result.user;
    let access_token = result.access_token.unwrap_or_default();
    let refresh_token = result.refresh_token.unwrap_or_default();
}
```

The flow's `step` says what to ask for next: `FIRST_FACTOR` (a code, a password, or a passkey), `SECOND_FACTOR`, `ENROLL`, `NEW_PASSWORD`, or `DONE`, and `factors` lists what the user may submit now. Passwords, passkeys, social sign-in, and authenticator apps go through the same `AdvanceFlow`, each a member of `FlowInput`. At `DONE`, `result` is the `SignInResult`: the user, `user_created`, the session, the access token and its expiry, and the refresh token.

The email's link is one of the project's redirect URIs with a `token` query parameter. Your handler for that URI exchanges the token, naming the flow that browser started: a secret key sends `flow`, the flow's name (a secret key's `flow_token` is ignored; it is for a publishable key in the browser):

```rust
let verified = client
    .flows
    .verify_email_link(
        v1::VerifyEmailLinkRequest::default()
            .with_link_token(link_token)
            .with_flow(flow_name.clone()),
    )
    .await?
    .into_owned();
let access_token = verified.result.access_token.clone().unwrap_or_default();
let refresh_token = verified.result.refresh_token.clone().unwrap_or_default();
```

Opened in a browser that did not start the flow, the link spends nothing and returns `approval` instead of `result`: a second call with a `decision` approves or denies it, and once approved, the flow's `approved_elsewhere` turns true. In the browser that started the flow, ask the person to continue as the flow's `email`, then take the result, once, with `advance_flow` and `action: v1::CollectInput::default().with_confirmed(true).into()`; without the confirmation the call fails with `CONFIRMATION_REQUIRED`.

`GetFlow` reads a flow's state and step; it never returns tokens.

```rust
let flow = client
    .flows
    .get_flow(
        v1::GetFlowRequest::default()
            .with_name(flow_name)
            .with_flow_token(flow_token),
    )
    .await?
    .into_owned()
    .flow;
```

## Sessions

The access token is a short-lived JWT. The refresh token is single use: each refresh returns its replacement, and presenting a spent one revokes the session.

```rust
use emailauthn::v1::revoke_session_request::Target;

let refreshed = client
    .sessions
    .refresh_session(v1::RefreshSessionRequest::default().with_refresh_token(refresh_token))
    .await?
    .into_owned();
let access_token = refreshed.access_token.unwrap_or_default();
let refresh_token = refreshed.refresh_token.unwrap_or_default();

client
    .sessions
    .revoke_session(v1::RevokeSessionRequest {
        target: Some(Target::RefreshToken(refresh_token)),
        ..Default::default()
    })
    .await?;
```

A secret key may also revoke a session by name (`Target::Name(session_name)`, see [Names](#names)) and call `RevokeUserSessions`, `AuthenticateSession`, `GetSession`, and `ListSessions`.

## Publishable keys

A publishable key (`ea_pk_…`) may call `FlowService` (`CreateFlow`, `GetFlow`, `AdvanceFlow`, `VerifyEmailLink`), `SessionService.RefreshSession`, `SessionService.RevokeSession` by refresh token, and `ProjectConfigService.GetProjectConfig`. Every other method needs a secret key (`ea_sk_…`) and otherwise fails with `SECRET_KEY_REQUIRED`, as do `EMAIL_DELIVERY_RETURNED`, `skip_session`, `request_id`, naming a user or session on `CreateFlow`, and revoking by name. A request that carries an `Origin` header must come from one of the project's allowed origins, or it fails with `ORIGIN_NOT_ALLOWED`; a native app sends no `Origin` and is not restricted.

## Errors

A failed call returns `emailauthn::ConnectError`: a `code`, a `message`, and details. `emailauthn::reason_of` returns its reason, an `ErrorReason`. Branch on the reason, never on the message:

```rust
use emailauthn::{ErrorReason, reason_of};

match client.flows.advance_flow(request).await {
    Ok(advanced) => println!("{:?}", advanced.view().result.user.email),
    Err(err) => match reason_of(&err) {
        ErrorReason::CodeIncorrect => println!("ask again"),
        ErrorReason::ChallengeExpired | ErrorReason::ChallengeFailed => {
            println!("send a new code")
        }
        ErrorReason::FlowExpired | ErrorReason::FlowFailed => println!("start over"),
        _ => return Err(err.into()),
    },
}
```

`reason_of` returns `ErrorReason::Unspecified` for an error that is not from EmailAuthn and for a reason newer than this version of the SDK. The reason comes from the error's `google.rpc.ErrorInfo` detail, whose domain is `emailauthn::ERROR_DOMAIN`.

## Access tokens

`emailauthn::TokenVerifier` verifies an access token locally against the project's published keys. Construct it once, at startup, with the project's token issuer, `{base URL}/projects/{project}` (the "Token issuer" on the project's API keys page):

```rust
let verifier = emailauthn::TokenVerifier::new(std::env::var("EMAILAUTHN_ISSUER")?)?;
```

Then verify each request's token, and build the API's names from `verifier.project()`:

```rust
use emailauthn::{AccessTokenClaims, InvalidTokenError, TokenVerifier, session_name, user_name};

struct SignedIn {
    user: String,
    session: String,
    claims: AccessTokenClaims,
}

async fn authenticate(
    verifier: &TokenVerifier,
    access_token: &str,
) -> Result<SignedIn, InvalidTokenError> {
    let claims = verifier.verify(access_token).await?;
    Ok(SignedIn {
        user: user_name(verifier.project(), &claims.sub),
        session: session_name(verifier.project(), &claims.sub, &claims.sid),
        claims,
    })
}
```

`TokenVerifier::new` returns `emailauthn::Error::InvalidIssuer` unless the issuer is an `http` or `https` URL ending in `/projects/{project}` (a trailing slash is ignored); it makes no request. `TokenVerifier::with_http_client(issuer, http_client)` takes your own `HttpClient`.

`verify` accepts a token only when its header's `typ` is `at+jwt` (RFC 9068), which refuses ID tokens; it is signed with RS256, ES256, or EdDSA by a key in the project's key set; `iss` is the issuer; `aud` is the project ID, alone or in an array (an OpenID Connect session's token also names its client); `exp` is in the future and `nbf`, if present, is not; and `sub` and `sid` are set. Anything else is an `emailauthn::InvalidTokenError`, whose `reason()` says which check failed and whose `source()` is the underlying error, such as the failed key-set request.

The verifier fetches `{issuer}/.well-known/jwks.json` on its first verification, and again on each one until a fetch succeeds. It refreshes the key set when it is older than 10 minutes, and refetches it at once for a key ID it does not hold, at most once every 30 seconds. One request runs at a time, and the verifications waiting on it share its result; a failed request keeps the keys already held. Keep one `TokenVerifier` per project for the life of the process.

`AccessTokenClaims` has `iss`, `sub` (the user ID), `aud`, `exp`, `iat`, `jti`, `sid` (the session ID), `client_id`, `auth_time`, `acr` (`aal1`, or `aal2` after a second factor), `amr`, `scope` (OpenID Connect sessions only), `email`, `email_verified`, `groups` (group IDs), `external_id`, and `claims`, the user's `custom_claims`. Times are Unix seconds; claims absent from the token are empty, `false`, or `None`.

Local verification does not see a revoked session until its access token expires. `client.sessions.authenticate_session` asks the server and does.

## Names

Every resource name starts at its project: `projects/{project}/users/{user}` and `projects/{project}/users/{user}/sessions/{session}`. `emailauthn::user_name(project, user)` and `emailauthn::session_name(project, user, session)` build them from the IDs, such as `verifier.project()` and a token's `sub` and `sid`. `emailauthn::parse_user_name(name)` returns `(project, user)` and `emailauthn::parse_session_name(name)` returns `(project, user, session)`, each `None` for a name the server would refuse.

## Webhooks

Verify the signature over the raw request body before trusting it:

```rust
use emailauthn::{DEFAULT_WEBHOOK_TOLERANCE, EventType, WebhookError, verify_webhook};

let status = match verify_webhook(secret, signature_header, body, DEFAULT_WEBHOOK_TOLERANCE) {
    Ok(event) => {
        if event.r#type == Some(EventType::UserCreated.into()) {
            println!("{:?} {:?}", event.end_user, event.email);
        }
        204
    }
    Err(WebhookError::InvalidSignature(_)) => 400,
    Err(err) => return Err(err.into()),
};
```

`secret` is the endpoint's signing secret (`whsec_…`), `signature_header` the value of the `EmailAuthn-Signature` header (`emailauthn::WEBHOOK_SIGNATURE_HEADER`; pass `""` when it is missing), and `body` the bytes as received. `verify_webhook` checks the header (`t=…,v1=…`, HMAC-SHA256 of `{t}.{body}` with the secret) in constant time and refuses a timestamp further than the tolerance from now; `DEFAULT_WEBHOOK_TOLERANCE` is five minutes. Of several `v1` values, one match is enough. A failed check is `WebhookError::InvalidSignature`, and an empty secret `WebhookError::EmptySecret`; a body that is signed but is not an `Event` is `WebhookError::InvalidEvent`.

`event.project` and `event.end_user` are resource names; `event.user` is the user as it was when the event was written, and `event.session` is set for session events. The `EmailAuthn-Event-Id` header (`WEBHOOK_EVENT_ID_HEADER`) is the same on every retry of one event: use it to deduplicate. An event type added after this version was generated parses as an unset `type`; the `EmailAuthn-Event` header still names it.

## Development

Everything here is written by `clients/generate.sh rust` in the [EmailAuthn repository](https://github.com/MicahParks/emailauthn): `src/gen/` from `proto/emailauthn/v1` with `protoc-gen-buffa` and `protoc-gen-connect-rust`, the rest copied from `clients/rust/`. Change it there, not here.

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
EMAILAUTHN_API_KEY=ea_sk_… EMAILAUTHN_BASE_URL=https://auth.example.com/api cargo run --example roundtrip
```

`cargo test` binds `127.0.0.1:18473` for the README's token code, so run one suite at a time. The round trip also reads `EMAILAUTHN_ISSUER` (the project's token issuer, to verify the access token locally) and `EMAILAUTHN_PUBLISHABLE_KEY`; it creates users, expects a project whose sign-in policy ends at an email code, and its link flow needs a redirect URI registered on the project. Without `EMAILAUTHN_API_KEY` it prints what to set and exits. After changing dependencies in `clients/rust/Cargo.toml`, copy the regenerated `Cargo.lock` back there.

`tests/readme/` holds the token code above; `tests/token.rs` runs it against tokens the server signed. `src/token/tests.rs` tests the verifier itself, and `src/webhook/tests.rs` checks `verify_webhook` against a webhook the server signed. `examples/roundtrip.rs` signs in by code and by link against a real instance.

## License

Apache-2.0, copyright Hypoxia, LLC. See [LICENSE](LICENSE).
