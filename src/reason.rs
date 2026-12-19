use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use buffa::Enumeration as _;
use connectrpc::ConnectError;
use connectrpc::error::ErrorDetail;

use crate::rpc::ErrorInfo;
use crate::v1::ErrorReason;

pub const ERROR_DOMAIN: &str = "emailauthn.com";

pub fn reason_of(error: &ConnectError) -> ErrorReason {
    details::<ErrorInfo>(&error.details, "google.rpc.ErrorInfo")
        .find(|info| info.domain == ERROR_DOMAIN)
        .and_then(|info| ErrorReason::from_proto_name(&format!("ERROR_REASON_{}", info.reason)))
        .unwrap_or(ErrorReason::Unspecified)
}

pub(crate) fn details<'a, M: buffa::Message>(
    details: &'a [ErrorDetail],
    type_name: &'a str,
) -> impl Iterator<Item = M> + 'a {
    details
        .iter()
        .filter(move |detail| detail.type_url == type_name)
        .filter_map(|detail| detail.value.as_deref())
        .filter_map(|value| {
            STANDARD_NO_PAD
                .decode(value)
                .or_else(|_| STANDARD.decode(value))
                .ok()
        })
        .filter_map(|bytes| M::decode_from_slice(&bytes).ok())
}
