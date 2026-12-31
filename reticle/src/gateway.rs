use std::{convert::Infallible, fmt::Display};

use attestation_protocol::api::ApiError;
use http::HeaderMap;
use libattest::error::AttestationError;
use reqwest::{IntoUrl, Response};
use serde::{Deserialize, Serialize};

use crate::Client;

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::wasm_bindgen;

#[derive(Debug, Clone)]
#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct GatewayError {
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
    pub fn from_components(headers: &HeaderMap, body: &ApiError) -> GatewayError {
        let retry_after = headers
            .get("Retry-After")
            .and_then(|header| header.to_str().ok())
            .and_then(|header| header.parse().ok());

        GatewayError {
            message: body.error.clone(),
            retry_after,
        }
    }
}

impl Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub async fn response_to_error(response: Response) -> Result<Infallible, AttestationError> {
    let headers = response.headers().clone();

    let error: ApiError = response.json().await?;
    let error = GatewayError::from_components(&headers, &error);
    let error = AttestationError::with_root(error);

    Err(error)
}
