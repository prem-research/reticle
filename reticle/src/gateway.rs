use attestation_protocol::api::ApiError;
use futures::io::{AsyncRead, AsyncReadExt};
use http::{HeaderMap, StatusCode, header};
use libattest::error::AttestationError;

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(Debug, Clone, thiserror::Error)]
#[error("gateway returned HTTP {status}: {message}")]
#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct GatewayError {
    pub status: u16,

    #[cfg_attr(target_family = "wasm", wasm_bindgen(getter_with_clone))]
    pub message: String,

    /// The server could expose a Retry-After header,
    /// useful for when a resource might be re-available
    /// after some time.
    ///
    /// Unit of measure: seconds
    pub retry_after: Option<u64>,
}

impl GatewayError {
    pub(crate) async fn from_response(
        status: StatusCode,
        headers: &HeaderMap,
        body: impl AsyncRead + Unpin,
    ) -> Self {
        let retry_after = headers
            .get(header::RETRY_AFTER)
            .and_then(|header| header.to_str().ok())
            .and_then(|header| header.parse().ok());

        const MAX_ERROR_BODY: usize = 16_000;
        let mut buffer = Vec::new();
        let body = body
            .take((MAX_ERROR_BODY + 1) as u64)
            .read_to_end(&mut buffer)
            .await
            .ok()
            .filter(|&size| size <= MAX_ERROR_BODY)
            .and_then(|_| serde_json::from_slice::<ApiError>(&buffer).ok());

        let message = body.map_or_else(|| "".to_string(), |body| body.error);

        Self {
            status: status.as_u16(),
            message,
            retry_after,
        }
    }

    pub(crate) fn into_attestation_error(self) -> AttestationError {
        AttestationError::with_root(self)
    }
}
