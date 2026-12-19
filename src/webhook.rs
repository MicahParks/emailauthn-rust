use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::hmac;
use buffa::json::{JsonParseOptions, with_json_parse_options};

use crate::v1::Event;

pub const WEBHOOK_SIGNATURE_HEADER: &str = "EmailAuthn-Signature";
pub const WEBHOOK_EVENT_HEADER: &str = "EmailAuthn-Event";
pub const WEBHOOK_EVENT_ID_HEADER: &str = "EmailAuthn-Event-Id";
pub const WEBHOOK_DELIVERY_ID_HEADER: &str = "EmailAuthn-Delivery-Id";
pub const DEFAULT_WEBHOOK_TOLERANCE: Duration = Duration::from_secs(300);

pub fn verify_webhook(
    secret: &str,
    signature_header: &str,
    body: &[u8],
    tolerance: Duration,
) -> Result<Event, WebhookError> {
    verify_webhook_at(secret, signature_header, body, tolerance, SystemTime::now())
}

fn verify_webhook_at(
    secret: &str,
    signature_header: &str,
    body: &[u8],
    tolerance: Duration,
    now: SystemTime,
) -> Result<Event, WebhookError> {
    let invalid = |reason: &str| WebhookError::InvalidSignature(reason.to_owned());
    if secret.is_empty() {
        return Err(WebhookError::EmptySecret);
    }
    let mut timestamp = "";
    let mut signatures = Vec::new();
    for part in signature_header.split(',') {
        match part.trim().split_once('=') {
            Some(("t", value)) => timestamp = value,
            Some(("v1", value)) => signatures.push(value),
            _ => {}
        }
    }
    let sent = timestamp
        .parse::<u64>()
        .ok()
        .filter(|seconds| seconds.to_string() == timestamp)
        .map(Duration::from_secs)
        .ok_or_else(|| invalid("the header has no timestamp"))?;
    let now = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    if now.abs_diff(sent) > tolerance {
        return Err(invalid(&format!(
            "the timestamp is outside the tolerance of {tolerance:?}"
        )));
    }
    let expected = sign(secret, timestamp, body);
    let matches = |signature: &&str| {
        verify_slices_are_equal(expected.as_bytes(), signature.as_bytes()).is_ok()
    };
    if !signatures.iter().any(matches) {
        return Err(invalid("the signature does not match the body"));
    }
    let lenient = JsonParseOptions::new().ignore_unknown_enum_values(true);
    with_json_parse_options(&lenient, || serde_json::from_slice(body))
        .map_err(WebhookError::InvalidEvent)
}

fn sign(secret: &str, timestamp: &str, body: &[u8]) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let mut mac = hmac::Context::with_key(&key);
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.sign()
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[derive(Debug)]
#[non_exhaustive]
pub enum WebhookError {
    EmptySecret,
    InvalidSignature(String),
    InvalidEvent(serde_json::Error),
}

impl fmt::Display for WebhookError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptySecret => f.write_str("the webhook secret is empty"),
            Self::InvalidSignature(reason) => write!(f, "invalid webhook signature: {reason}"),
            Self::InvalidEvent(_) => f.write_str("the signed webhook body is not an event"),
        }
    }
}

impl std::error::Error for WebhookError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::EmptySecret | Self::InvalidSignature(_) => None,
            Self::InvalidEvent(err) => Some(err),
        }
    }
}

#[cfg(test)]
mod tests;
