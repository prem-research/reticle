use libattest::AttestationError;
use reqwest::{IntoUrl, Response};
use serde::Serialize;

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

use crate::{Client, gateway::response_to_error};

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

        if !response.status().is_success() {
            match response_to_error(response).await? {}
        }

        Ok(response)
    }
}
