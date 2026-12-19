use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::pin::Pin;
use std::time::Duration;

use bytes::Bytes;
use connectrpc::client::{ClientBody, ClientTransport, HttpClient, full_body};
use connectrpc::{ConnectError, ErrorCode};
use http::header::CONTENT_TYPE;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt as _, Either, Full};

use crate::reason::{details, reason_of};
use crate::rpc::RetryInfo;
use crate::v1::ErrorReason;

pub const DEFAULT_MAX_RETRIES: u32 = 2;
pub const DEFAULT_MAX_RETRY_DELAY: Duration = Duration::from_secs(2);

const MAX_JITTER: Duration = Duration::from_millis(100);

type ResponseFuture<B> = Pin<Box<dyn Future<Output = Result<Response<B>, ConnectError>> + Send>>;

#[derive(Clone)]
pub struct Transport {
    http_client: HttpClient,
    max_retries: u32,
    max_retry_delay: Duration,
}

impl Transport {
    pub(crate) fn new(
        http_client: HttpClient,
        max_retries: u32,
        max_retry_delay: Duration,
    ) -> Self {
        Self {
            http_client,
            max_retries,
            max_retry_delay,
        }
    }
}

impl ClientTransport for Transport {
    type ResponseBody = Either<<HttpClient as ClientTransport>::ResponseBody, Full<Bytes>>;
    type Error = ConnectError;

    fn send(&self, request: Request<ClientBody>) -> ResponseFuture<Self::ResponseBody> {
        let this = self.clone();
        Box::pin(async move {
            if this.max_retries == 0 || is_streaming(&request) {
                return Ok(this.http_client.send(request).await?.map(Either::Left));
            }
            let (parts, body) = request.into_parts();
            let body = body.collect().await?.to_bytes();
            let mut retries = 0;
            loop {
                let request = Request::from_parts(parts.clone(), full_body(body.clone()));
                let response = this.http_client.send(request).await?;
                if response.status() != StatusCode::TOO_MANY_REQUESTS || retries >= this.max_retries
                {
                    return Ok(response.map(Either::Left));
                }
                let (head, incoming) = response.into_parts();
                let error = incoming
                    .collect()
                    .await
                    .map_err(|err| {
                        ConnectError::unavailable(format!("read the error body: {err}"))
                    })?
                    .to_bytes();
                let Some(delay) = rate_limit_delay(&error, this.max_retry_delay) else {
                    return Ok(Response::from_parts(head, Either::Right(Full::new(error))));
                };
                tokio::time::sleep(delay + jitter()).await;
                retries += 1;
            }
        })
    }
}

fn is_streaming(request: &Request<ClientBody>) -> bool {
    request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value.starts_with("application/connect+") || value.starts_with("application/grpc")
        })
}

fn rate_limit_delay(body: &[u8], max_retry_delay: Duration) -> Option<Duration> {
    let error: ConnectError = serde_json::from_slice(body).ok()?;
    if error.code != ErrorCode::ResourceExhausted || reason_of(&error) != ErrorReason::RateLimited {
        return None;
    }
    let delay = details::<RetryInfo>(&error.details, "google.rpc.RetryInfo")
        .find_map(|retry| retry.retry_delay.as_option().cloned())?;
    let delay = Duration::try_from(delay).unwrap_or(Duration::ZERO);
    (delay <= max_retry_delay).then_some(delay)
}

fn jitter() -> Duration {
    let random = RandomState::new().hash_one(std::time::SystemTime::now());
    MAX_JITTER.mul_f64((random % 1_000_000) as f64 / 1_000_000.0)
}
