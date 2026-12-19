use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use connectrpc::client::{ClientConfig, HttpClient};
use http::header::AUTHORIZATION;
use http::{HeaderValue, Uri};
use rustls::crypto::CryptoProvider;
use rustls_platform_verifier::BuilderVerifierExt;

mod names;
mod reason;
mod retry;
mod token;
mod webhook;

#[allow(clippy::all, rustdoc::all)]
mod proto {
    pub mod emailauthn {
        pub mod v1 {
            include!("gen/buffa/emailauthn.v1.rs");
        }
    }
    pub mod google {
        pub mod rpc {
            include!("gen/buffa/google.rpc.rs");
        }
    }
}

#[allow(clippy::all, rustdoc::all)]
mod connect {
    pub mod emailauthn {
        pub mod v1 {
            include!("gen/connect/emailauthn.v1.rs");
        }
    }
}

pub mod v1 {
    pub use crate::connect::emailauthn::v1::*;
    pub use crate::proto::emailauthn::v1::*;
}

pub mod rpc {
    pub use crate::proto::google::rpc::*;
}

pub use buffa;
pub use buffa_types;
pub use connectrpc;
pub use connectrpc::{ConnectError, ErrorCode};
pub use names::{parse_session_name, parse_user_name, session_name, user_name};
pub use reason::{ERROR_DOMAIN, reason_of};
pub use retry::{DEFAULT_MAX_RETRIES, DEFAULT_MAX_RETRY_DELAY, Transport};
pub use rpc::{ErrorInfo, RetryInfo};
pub use serde_json;
pub use token::{AccessTokenClaims, InvalidTokenError, TokenVerifier};
pub use v1::{
    ErrorReason, Event, EventType, FlowServiceClient, GroupServiceClient, PasskeyServiceClient,
    PasswordServiceClient, ProjectConfigServiceClient, SessionServiceClient,
    SocialIdentityServiceClient, TotpServiceClient, UserEmailServiceClient, UserServiceClient,
};
pub use webhook::{
    DEFAULT_WEBHOOK_TOLERANCE, WEBHOOK_DELIVERY_ID_HEADER, WEBHOOK_EVENT_HEADER,
    WEBHOOK_EVENT_ID_HEADER, WEBHOOK_SIGNATURE_HEADER, WebhookError, verify_webhook,
};

#[derive(Clone)]
#[non_exhaustive]
pub struct Client {
    pub flows: FlowServiceClient<Transport>,
    pub users: UserServiceClient<Transport>,
    pub user_emails: UserEmailServiceClient<Transport>,
    pub sessions: SessionServiceClient<Transport>,
    pub passwords: PasswordServiceClient<Transport>,
    pub totp: TotpServiceClient<Transport>,
    pub passkeys: PasskeyServiceClient<Transport>,
    pub social_identities: SocialIdentityServiceClient<Transport>,
    pub groups: GroupServiceClient<Transport>,
    pub project_config: ProjectConfigServiceClient<Transport>,
}

impl Client {
    pub fn new(api_key: impl Into<String>, base_url: impl Into<String>) -> Result<Self, Error> {
        Self::builder(api_key, base_url).build()
    }

    pub fn builder(api_key: impl Into<String>, base_url: impl Into<String>) -> ClientBuilder {
        ClientBuilder {
            api_key: api_key.into(),
            base_url: base_url.into(),
            http_client: None,
            max_retries: DEFAULT_MAX_RETRIES,
            max_retry_delay: DEFAULT_MAX_RETRY_DELAY,
        }
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("base_url", self.flows.config().base_uri())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
#[must_use = "call build to create the client"]
pub struct ClientBuilder {
    api_key: String,
    base_url: String,
    http_client: Option<HttpClient>,
    max_retries: u32,
    max_retry_delay: Duration,
}

impl ClientBuilder {
    pub fn http_client(mut self, http_client: HttpClient) -> Self {
        self.http_client = Some(http_client);
        self
    }

    pub fn max_retries(mut self, max_retries: u32) -> Self {
        self.max_retries = max_retries;
        self
    }

    pub fn max_retry_delay(mut self, max_retry_delay: Duration) -> Self {
        self.max_retry_delay = max_retry_delay;
        self
    }

    pub fn build(self) -> Result<Client, Error> {
        let invalid_base_url = || Error::InvalidBaseUrl(self.base_url.clone());
        let uri: Uri = self
            .base_url
            .trim_end_matches('/')
            .parse()
            .map_err(|_| invalid_base_url())?;
        if uri.host().is_none() {
            return Err(invalid_base_url());
        }
        let tls = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => return Err(invalid_base_url()),
        };
        let mut authorization = HeaderValue::try_from(format!("Bearer {}", self.api_key.trim()))
            .map_err(|_| Error::InvalidApiKey)?;
        authorization.set_sensitive(true);
        let http_client = match self.http_client {
            Some(http_client) => http_client,
            None if tls => HttpClient::with_tls(tls_config().map_err(Error::Tls)?),
            None => HttpClient::plaintext(),
        };
        let config = ClientConfig::new(uri).with_default_header(AUTHORIZATION, authorization);
        let transport = Transport::new(http_client, self.max_retries, self.max_retry_delay);
        Ok(Client {
            flows: FlowServiceClient::new(transport.clone(), config.clone()),
            users: UserServiceClient::new(transport.clone(), config.clone()),
            user_emails: UserEmailServiceClient::new(transport.clone(), config.clone()),
            sessions: SessionServiceClient::new(transport.clone(), config.clone()),
            passwords: PasswordServiceClient::new(transport.clone(), config.clone()),
            totp: TotpServiceClient::new(transport.clone(), config.clone()),
            passkeys: PasskeyServiceClient::new(transport.clone(), config.clone()),
            social_identities: SocialIdentityServiceClient::new(transport.clone(), config.clone()),
            groups: GroupServiceClient::new(transport.clone(), config.clone()),
            project_config: ProjectConfigServiceClient::new(transport, config),
        })
    }
}

impl fmt::Debug for ClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientBuilder")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

fn tls_config() -> Result<Arc<rustls::ClientConfig>, rustls::Error> {
    let provider = CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_platform_verifier()?
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    InvalidApiKey,
    InvalidBaseUrl(String),
    InvalidIssuer(String),
    Tls(rustls::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidApiKey => f.write_str("the API key is not a valid header value"),
            Self::InvalidBaseUrl(base_url) => {
                write!(f, "{base_url:?} is not an http or https base URL")
            }
            Self::InvalidIssuer(issuer) => write!(
                f,
                "{issuer:?} is not an http or https issuer ending in /projects/{{project}}"
            ),
            Self::Tls(_) => f.write_str("the TLS configuration could not be built"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Tls(err) => Some(err),
            _ => None,
        }
    }
}
