use std::io;

use futures::TryStreamExt;
use libattest::AttestationError;
use reqwest::{IntoUrl, Response};
use serde::Serialize;

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

use crate::{Client, gateway::GatewayError};

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl Client {
    pub(crate) async fn request(
        &self,
        url: impl IntoUrl,
        query: &impl Serialize,
    ) -> Result<Response, AttestationError> {
        let response = self
            .http_client
            .get(url)
            .headers(self.headers.clone())
            .query(&self.query_params)
            .query(&query)
            .send()
            .await?;

        let status = response.status();
        if !status.is_success() {
            let headers = response.headers().clone();
            let body =
                Box::pin(response.bytes_stream().map_err(io::Error::other)).into_async_read();
            let error = GatewayError::from_response(status, &headers, body).await;
            return Err(error.into_attestation_error());
        }

        Ok(response)
    }
}
