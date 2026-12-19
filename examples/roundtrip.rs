include!("../tests/readme/token_verifier.rs");

use std::env;
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use emailauthn::buffa::Enumeration as _;
use emailauthn::v1::{
    AdvanceFlowRequest, CreateFlowRequest, CreateFlowResponse, EmailDelivery, FlowInput,
    FlowIntent, FlowState, FlowStep, GetFlowRequest, ListUsersRequest, RefreshSessionRequest,
    RevokeSessionRequest, SendEmailInput, SignInResult, VerifyEmailLinkRequest, flow_input,
    revoke_session_request,
};
use emailauthn::{Client, ErrorReason, reason_of};

type BoxError = Box<dyn Error + Send + Sync>;

fn email(kind: &str) -> Result<String, BoxError> {
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    Ok(format!("sdk-rust-{kind}-{nanos}@example.com"))
}

async fn create_flow(client: &Client, email: String) -> Result<CreateFlowResponse, BoxError> {
    let created = client
        .flows
        .create_flow(
            CreateFlowRequest {
                send_email: SendEmailInput::default()
                    .with_delivery(EmailDelivery::Returned)
                    .into(),
                ..Default::default()
            }
            .with_intent(FlowIntent::SignIn)
            .with_email(email),
        )
        .await?
        .into_owned();
    println!(
        "created {} at {:?}",
        created.flow.name.as_deref().unwrap_or_default(),
        created.flow.step
    );
    Ok(created)
}

fn advance(flow: &CreateFlowResponse, code: &str) -> AdvanceFlowRequest {
    AdvanceFlowRequest {
        name: flow.flow.name.clone(),
        flow_token: flow.flow_token.clone(),
        action: FlowInput {
            input: Some(flow_input::Input::EmailCode(code.into())),
            ..Default::default()
        }
        .into(),
        ..Default::default()
    }
}

fn link_token(link: &str) -> Option<String> {
    let (_, query) = link.split_once('?')?;
    query
        .split('&')
        .find_map(|pair| pair.strip_prefix("token="))
        .map(str::to_owned)
}

fn signed_in(result: &SignInResult) -> Result<(String, String), BoxError> {
    let access_token = result.access_token.clone().ok_or("no access token")?;
    let refresh_token = result.refresh_token.clone().ok_or("no refresh token")?;
    println!(
        "signed in {} (created: {}), session {}",
        result.user.name.as_deref().unwrap_or_default(),
        result.user_created.unwrap_or_default(),
        result.session.name.as_deref().unwrap_or_default()
    );
    Ok((access_token, refresh_token))
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let (Ok(api_key), Ok(base_url)) = (
        env::var("EMAILAUTHN_API_KEY"),
        env::var("EMAILAUTHN_BASE_URL"),
    ) else {
        println!(
            "set EMAILAUTHN_API_KEY to a secret key (ea_sk_…) and EMAILAUTHN_BASE_URL to the instance's API base URL to run the round trip"
        );
        return Ok(());
    };
    let client = Client::new(api_key, &base_url)?;

    let created = create_flow(&client, email("code")?).await?;
    let code = created
        .code
        .clone()
        .ok_or("no code: is this a secret key?")?;

    let wrong_code = if code == "000000" { "000001" } else { "000000" };
    let rejected = client
        .flows
        .advance_flow(advance(&created, wrong_code))
        .await
        .err()
        .ok_or("a wrong code was accepted")?;
    if reason_of(&rejected) != ErrorReason::CodeIncorrect {
        return Err(format!("a wrong code returned {rejected:?}").into());
    }
    println!(
        "wrong code refused: {:?} ({})",
        rejected.code,
        ErrorReason::CodeIncorrect.proto_name()
    );

    let advanced = client
        .flows
        .advance_flow(advance(&created, &code))
        .await?
        .into_owned();
    if advanced.flow.step != Some(FlowStep::Done.into()) {
        return Err(format!(
            "the flow is at {:?}, not DONE: does the project's sign-in policy ask for more than an email code?",
            advanced.flow.step
        )
        .into());
    }
    let result = advanced.result;
    let (access_token, refresh_token) = signed_in(&result)?;

    if let Ok(issuer) = env::var("EMAILAUTHN_ISSUER") {
        let verifier = TokenVerifier::new(issuer)?;
        let caller = authenticate(&verifier, &access_token).await?;
        if result.user.name.as_deref() != Some(caller.user.as_str()) {
            return Err("the token's sub is not the signed-in user".into());
        }
        if result.session.name.as_deref() != Some(caller.session.as_str()) {
            return Err("the token's sid is not the new session".into());
        }
        if emailauthn::parse_session_name(&caller.session)
            != Some((
                verifier.project(),
                caller.claims.sub.as_str(),
                caller.claims.sid.as_str(),
            ))
        {
            return Err("the session name does not parse back to the token's IDs".into());
        }
        println!(
            "access token verified locally: {} {} acr {} amr {:?} email {} verified {}",
            caller.user,
            caller.session,
            caller.claims.acr,
            caller.claims.amr,
            caller.claims.email,
            caller.claims.email_verified
        );
    }

    let refreshed = client
        .sessions
        .refresh_session(RefreshSessionRequest::default().with_refresh_token(refresh_token))
        .await?
        .into_owned();
    let refresh_token = refreshed.refresh_token.ok_or("no rotated refresh token")?;
    println!(
        "refreshed {}",
        refreshed.session.name.as_deref().unwrap_or_default()
    );

    let revoked = client
        .sessions
        .revoke_session(RevokeSessionRequest {
            target: Some(revoke_session_request::Target::RefreshToken(
                refresh_token.clone(),
            )),
            ..Default::default()
        })
        .await?
        .into_owned();
    if revoked.session.revoke_time.is_unset() {
        return Err("the revoked session has no revoke_time".into());
    }
    let after_revoke = client
        .sessions
        .refresh_session(RefreshSessionRequest::default().with_refresh_token(refresh_token))
        .await
        .err()
        .ok_or("a revoked session refreshed")?;
    println!(
        "revoked; refreshing again is refused: {:?}",
        reason_of(&after_revoke)
    );

    let created = create_flow(&client, email("link")?).await?;
    let link = created
        .link
        .as_deref()
        .ok_or("no link: register a redirect URI on the project")?;
    let token = link_token(link).ok_or("the link has no token parameter")?;
    let verified = client
        .flows
        .verify_email_link(
            VerifyEmailLinkRequest::default()
                .with_link_token(token)
                .with_flow(created.flow.name.clone().unwrap_or_default()),
        )
        .await?
        .into_owned();
    if verified.result.is_unset() {
        return Err(format!(
            "the link did not complete the flow: step {:?}, approval {}",
            verified.flow.step,
            verified.approval.is_set()
        )
        .into());
    }
    signed_in(&verified.result)?;

    let flow = client
        .flows
        .get_flow(
            GetFlowRequest::default()
                .with_name(created.flow.name.clone().unwrap_or_default())
                .with_flow_token(created.flow_token.clone().unwrap_or_default()),
        )
        .await?
        .into_owned()
        .flow;
    if flow.state != Some(FlowState::Completed.into()) {
        return Err(format!("the linked flow is {:?}, not COMPLETED", flow.state).into());
    }
    println!("link flow completed");

    if let Ok(publishable_key) = env::var("EMAILAUTHN_PUBLISHABLE_KEY") {
        let refused = Client::new(publishable_key, &base_url)?
            .users
            .list_users(ListUsersRequest::default())
            .await
            .err()
            .ok_or("a publishable key listed users")?;
        if reason_of(&refused) != ErrorReason::SecretKeyRequired {
            return Err(format!("a publishable key on UserService returned {refused:?}").into());
        }
        println!("publishable key refused on UserService: {:?}", refused.code);
    }
    Ok(())
}
