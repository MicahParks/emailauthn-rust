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
