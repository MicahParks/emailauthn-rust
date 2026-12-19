use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use connectrpc::client::{ClientTransport as _, HttpClient, full_body};
use http::header::ACCEPT;
use http::{Request, StatusCode, Uri};
use http_body_util::{BodyExt as _, Limited};
use jsonwebtoken::crypto::aws_lc::DEFAULT_PROVIDER;
use jsonwebtoken::{Algorithm, DecodingKey};
use serde::Deserialize;
use serde_json::{Map, Value};
use tokio::sync::Mutex;

use crate::{Error, tls_config};

const KEY_SET_MAX_AGE: Duration = Duration::from_secs(600);
const KEY_SET_COOLDOWN: Duration = Duration::from_secs(30);
const KEY_SET_TIMEOUT: Duration = Duration::from_secs(10);
const KEY_SET_MAX_BYTES: usize = 1 << 20;
const MIN_RSA_MODULUS_BYTES: usize = 256;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: Vec<String>,
    pub exp: i64,
    pub iat: Option<i64>,
    pub jti: String,
    pub sid: String,
    pub client_id: String,
    pub auth_time: Option<i64>,
    pub acr: String,
    pub amr: Vec<String>,
    pub scope: Option<String>,
    pub email: String,
    pub email_verified: bool,
    pub groups: Vec<String>,
    pub external_id: Option<String>,
    pub claims: Map<String, Value>,
}

pub struct TokenVerifier {
    issuer: String,
    project: String,
    key_set_uri: Uri,
    http_client: HttpClient,
    cache: Mutex<KeySetCache>,
    fetches: AtomicUsize,
}

impl TokenVerifier {
    pub fn new(issuer: impl Into<String>) -> Result<Self, Error> {
        let (issuer, project) = parse_issuer(issuer.into())?;
        let http_client = if issuer.starts_with("https://") {
            HttpClient::with_tls(tls_config().map_err(Error::Tls)?)
        } else {
            HttpClient::plaintext()
        };
        Self::build(issuer, project, http_client)
    }

    pub fn with_http_client(
        issuer: impl Into<String>,
        http_client: HttpClient,
    ) -> Result<Self, Error> {
        let (issuer, project) = parse_issuer(issuer.into())?;
        Self::build(issuer, project, http_client)
    }

    fn build(issuer: String, project: String, http_client: HttpClient) -> Result<Self, Error> {
        let key_set_uri = format!("{issuer}/.well-known/jwks.json")
            .parse()
            .map_err(|_| Error::InvalidIssuer(issuer.clone()))?;
        Ok(Self {
            issuer,
            project,
            key_set_uri,
            http_client,
            cache: Mutex::new(KeySetCache::default()),
            fetches: AtomicUsize::new(0),
        })
    }

    pub fn project(&self) -> &str {
        &self.project
    }

    pub async fn verify(&self, access_token: &str) -> Result<AccessTokenClaims, InvalidTokenError> {
        let jws = Jws::parse(access_token)?;
        match jws.header.get("typ") {
            Some(Value::String(typ))
                if typ.eq_ignore_ascii_case("at+jwt")
                    || typ.eq_ignore_ascii_case("application/at+jwt") => {}
            Some(typ) => return Err(InvalidTokenError::new(format!("typ {typ} is not at+jwt"))),
            None => return Err(InvalidTokenError::new("no typ: not an access token")),
        }
        let algorithm = match jws.header.get("alg").and_then(Value::as_str) {
            Some("RS256") => Algorithm::RS256,
            Some("ES256") => Algorithm::ES256,
            Some("EdDSA") => Algorithm::EdDSA,
            _ => return Err(InvalidTokenError::new("alg is not RS256, ES256, or EdDSA")),
        };
        let kid = match jws.header.get("kid").and_then(Value::as_str) {
            Some(kid) if !kid.is_empty() => kid,
            _ => return Err(InvalidTokenError::new("no kid")),
        };
        let key = self.key(kid).await?;
        if !key.fits(algorithm) {
            return Err(InvalidTokenError::new(format!(
                "key {kid} does not fit {algorithm:?}"
            )));
        }
        let verifier =
            (DEFAULT_PROVIDER.verifier_factory)(&algorithm, &key.decoding).map_err(|err| {
                InvalidTokenError::new(format!("key {kid} is unusable")).caused_by(err)
            })?;
        verifier
            .verify(jws.signing_input.as_bytes(), &jws.signature)
            .map_err(|_| InvalidTokenError::new("the signature does not verify"))?;
        self.claims(jws.payload)
    }

    fn claims(&self, payload: Map<String, Value>) -> Result<AccessTokenClaims, InvalidTokenError> {
        let payload: Payload = serde_json::from_value(Value::Object(payload))
            .map_err(|err| InvalidTokenError::new("a claim has the wrong type").caused_by(err))?;
        if payload.iss.as_deref() != Some(self.issuer.as_str()) {
            return Err(InvalidTokenError::new("iss is not the issuer"));
        }
        let aud = match payload.aud {
            Some(Audience::One(aud)) => vec![aud],
            Some(Audience::Many(aud)) => aud,
            None => Vec::new(),
        };
        if !aud.contains(&self.project) {
            return Err(InvalidTokenError::new("aud does not name the project"));
        }
        let Some(exp) = payload.exp else {
            return Err(InvalidTokenError::new("no exp"));
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs_f64();
        if now >= exp {
            return Err(InvalidTokenError::new("the token has expired"));
        }
        if payload.nbf.is_some_and(|nbf| now < nbf) {
            return Err(InvalidTokenError::new("the token is not valid yet"));
        }
        let sub = payload.sub.filter(|sub| !sub.is_empty());
        let sid = payload.sid.filter(|sid| !sid.is_empty());
        let (Some(sub), Some(sid)) = (sub, sid) else {
            return Err(InvalidTokenError::new("no sub or sid"));
        };
        Ok(AccessTokenClaims {
            iss: self.issuer.clone(),
            sub,
            aud,
            exp: exp as i64,
            iat: payload.iat.map(|iat| iat as i64),
            jti: payload.jti.unwrap_or_default(),
            sid,
            client_id: payload.client_id.unwrap_or_default(),
            auth_time: payload.auth_time.map(|auth_time| auth_time as i64),
            acr: payload.acr.unwrap_or_default(),
            amr: payload.amr.unwrap_or_default(),
            scope: payload.scope,
            email: payload.email.unwrap_or_default(),
            email_verified: payload.email_verified.unwrap_or_default(),
            groups: payload.groups.unwrap_or_default(),
            external_id: payload.external_id,
            claims: payload.claims.unwrap_or_default(),
        })
    }

    async fn key(&self, kid: &str) -> Result<Arc<Key>, InvalidTokenError> {
        let seen = self.fetches.load(Ordering::Acquire);
        let mut cache = self.cache.lock().await;
        let now = Instant::now();
        let fetch = match &cache.keys {
            None => self.fetches.load(Ordering::Acquire) == seen,
            Some(keys) => {
                cache
                    .attempted
                    .is_none_or(|attempted| now.duration_since(attempted) >= KEY_SET_COOLDOWN)
                    && (now.duration_since(keys.fetched) >= KEY_SET_MAX_AGE
                        || !keys.by_kid.contains_key(kid))
            }
        };
        if fetch {
            cache.attempted = Some(now);
            match self.fetch().await {
                Ok(by_kid) => {
                    cache.keys = Some(KeySet {
                        by_kid,
                        fetched: Instant::now(),
                    });
                    cache.failure = None;
                }
                Err(err) => cache.failure = Some(err.to_string()),
            }
            self.fetches.fetch_add(1, Ordering::Release);
        }
        let cause = cache
            .failure
            .clone()
            .filter(|_| fetch || cache.keys.is_none());
        let err = match &cache.keys {
            Some(keys) => match keys.by_kid.get(kid) {
                Some(key) => return Ok(key.clone()),
                None => InvalidTokenError::new(format!("key {kid} is not in the key set")),
            },
            None => InvalidTokenError::new("the key set is unavailable"),
        };
        Err(match cause {
            Some(cause) => err.caused_by(cause),
            None => err,
        })
    }

    async fn fetch(&self) -> Result<HashMap<String, Arc<Key>>, BoxError> {
        let request = Request::get(self.key_set_uri.clone())
            .header(ACCEPT, "application/json")
            .body(full_body(Bytes::new()))?;
        let body = tokio::time::timeout(KEY_SET_TIMEOUT, async {
            let response = self.http_client.send(request).await?;
            if response.status() != StatusCode::OK {
                return Err(BoxError::from(format!(
                    "GET {} answered {}",
                    self.key_set_uri,
                    response.status()
                )));
            }
            Ok(Limited::new(response.into_body(), KEY_SET_MAX_BYTES)
                .collect()
                .await?
                .to_bytes())
        })
        .await
        .map_err(|_| format!("GET {} timed out", self.key_set_uri))??;
        let key_set: KeySetDocument = serde_json::from_slice(&body)?;
        let mut by_kid = HashMap::new();
        for jwk in key_set.keys {
            if let Some((kid, key)) = Key::from_jwk(&jwk) {
                by_kid.entry(kid).or_insert_with(|| Arc::new(key));
            }
        }
        Ok(by_kid)
    }
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenVerifier")
            .field("issuer", &self.issuer)
            .field("project", &self.project)
            .finish_non_exhaustive()
    }
}

fn parse_issuer(issuer: String) -> Result<(String, String), Error> {
    let trimmed = issuer.trim_end_matches('/');
    let invalid = || Error::InvalidIssuer(issuer.clone());
    let uri: Uri = trimmed.parse().map_err(|_| invalid())?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || uri.host().is_none_or(str::is_empty)
        || uri.query().is_some()
    {
        return Err(invalid());
    }
    let (rest, project) = uri.path().rsplit_once('/').ok_or_else(invalid)?;
    if project.is_empty() || !rest.ends_with("/projects") {
        return Err(invalid());
    }
    Ok((trimmed.to_owned(), project.to_owned()))
}

#[derive(Debug)]
pub struct InvalidTokenError {
    reason: String,
    source: Option<BoxError>,
}

impl InvalidTokenError {
    fn new(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            source: None,
        }
    }

    fn caused_by(mut self, cause: impl Into<BoxError>) -> Self {
        self.source = Some(cause.into());
        self
    }

    pub fn reason(&self) -> &str {
        &self.reason
    }
}

impl fmt::Display for InvalidTokenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid access token: {}", self.reason)
    }
}

impl std::error::Error for InvalidTokenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
    }
}

struct Jws {
    header: Map<String, Value>,
    payload: Map<String, Value>,
    signing_input: String,
    signature: Vec<u8>,
}

impl Jws {
    fn parse(token: &str) -> Result<Self, InvalidTokenError> {
        let not_a_jwt = || InvalidTokenError::new("not a JWT");
        let mut segments = token.split('.');
        let (Some(header), Some(payload), Some(signature), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(not_a_jwt());
        };
        let object = |segment: &str| -> Result<Map<String, Value>, InvalidTokenError> {
            let bytes = URL_SAFE_NO_PAD
                .decode(segment)
                .map_err(|err| not_a_jwt().caused_by(err))?;
            serde_json::from_slice(&bytes).map_err(|err| not_a_jwt().caused_by(err))
        };
        Ok(Self {
            header: object(header)?,
            payload: object(payload)?,
            signing_input: token[..header.len() + 1 + payload.len()].to_owned(),
            signature: URL_SAFE_NO_PAD
                .decode(signature)
                .map_err(|err| not_a_jwt().caused_by(err))?,
        })
    }
}

#[derive(Deserialize)]
struct Payload {
    iss: Option<String>,
    sub: Option<String>,
    aud: Option<Audience>,
    exp: Option<f64>,
    nbf: Option<f64>,
    iat: Option<f64>,
    jti: Option<String>,
    sid: Option<String>,
    client_id: Option<String>,
    auth_time: Option<f64>,
    acr: Option<String>,
    amr: Option<Vec<String>>,
    scope: Option<String>,
    email: Option<String>,
    email_verified: Option<bool>,
    groups: Option<Vec<String>>,
    external_id: Option<String>,
    claims: Option<Map<String, Value>>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Default)]
struct KeySetCache {
    keys: Option<KeySet>,
    attempted: Option<Instant>,
    failure: Option<String>,
}

struct KeySet {
    by_kid: HashMap<String, Arc<Key>>,
    fetched: Instant,
}

#[derive(Deserialize)]
struct KeySetDocument {
    keys: Vec<Value>,
}

#[derive(Clone, Copy, PartialEq)]
enum KeyType {
    Rsa { modulus_bytes: usize },
    P256,
    Ed25519,
}

struct Key {
    key_type: KeyType,
    alg: Option<String>,
    usage: Option<String>,
    decoding: DecodingKey,
}

impl Key {
    fn from_jwk(jwk: &Value) -> Option<(String, Self)> {
        let field = |name: &str| jwk.get(name).and_then(Value::as_str);
        let bytes = |name: &str| URL_SAFE_NO_PAD.decode(field(name)?).ok();
        let kid = field("kid")?.to_owned();
        let alg = match jwk.get("alg") {
            None => None,
            Some(Value::String(alg)) if matches!(alg.as_str(), "RS256" | "ES256" | "EdDSA") => {
                Some(alg.clone())
            }
            Some(_) => return None,
        };
        let usage = jwk
            .get("use")
            .map(|usage| usage.as_str().unwrap_or_default().to_owned());
        let (key_type, decoding) = match (field("kty")?, field("crv")) {
            ("RSA", _) => {
                let n = bytes("n")?;
                let e = bytes("e")?;
                let modulus_bytes = n.iter().skip_while(|byte| **byte == 0).count();
                (
                    KeyType::Rsa { modulus_bytes },
                    DecodingKey::from_rsa_raw_components(&n, &e),
                )
            }
            ("EC", Some("P-256")) => {
                let x = bytes("x")?;
                let y = bytes("y")?;
                if x.len() != 32 || y.len() != 32 {
                    return None;
                }
                let decoding = DecodingKey::from_ec_components(field("x")?, field("y")?).ok()?;
                (KeyType::P256, decoding)
            }
            ("OKP", Some("Ed25519")) => {
                if bytes("x")?.len() != 32 {
                    return None;
                }
                let decoding = DecodingKey::from_ed_components(field("x")?).ok()?;
                (KeyType::Ed25519, decoding)
            }
            _ => return None,
        };
        Some((
            kid,
            Self {
                key_type,
                alg,
                usage,
                decoding,
            },
        ))
    }

    fn fits(&self, algorithm: Algorithm) -> bool {
        let name = match algorithm {
            Algorithm::RS256 => "RS256",
            Algorithm::ES256 => "ES256",
            Algorithm::EdDSA => "EdDSA",
            _ => return false,
        };
        let type_fits = match self.key_type {
            KeyType::Rsa { modulus_bytes } => {
                algorithm == Algorithm::RS256 && modulus_bytes >= MIN_RSA_MODULUS_BYTES
            }
            KeyType::P256 => algorithm == Algorithm::ES256,
            KeyType::Ed25519 => algorithm == Algorithm::EdDSA,
        };
        type_fits
            && self.alg.as_deref().is_none_or(|alg| alg == name)
            && self.usage.as_deref().is_none_or(|usage| usage == "sig")
    }
}

#[cfg(test)]
mod tests;
