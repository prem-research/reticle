use std::{fmt::Display, time::Duration};

use attestation_protocol::report::CvmNonce;
use http::{HeaderMap, HeaderValue, StatusCode, header};
use libattest::error::AttestationError;
use reqwest::Url;
use serde::Deserialize;

use crate::{
    AttestResponse, Client, ResponseHeaders,
    transport::{TransportError, TransportErrorKind, TransportPhase},
};

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

#[derive(Debug, Clone)]
#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct GatewayError {
    pub status: u16,
    #[cfg_attr(target_family = "wasm", wasm_bindgen(getter_with_clone))]
    pub message: String,
    #[cfg_attr(target_family = "wasm", wasm_bindgen(getter_with_clone))]
    pub retry_after: Option<String>,
}

impl Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
}

pub(super) struct GatewayClient {
    authorization: Option<HeaderValue>,
    #[cfg(not(target_family = "wasm"))]
    client: reqwest::Client,
}

impl GatewayClient {
    pub(super) fn new(url: &Url, authorization: Option<HeaderValue>) -> libattest::Result<Self> {
        if authorization.is_some() {
            if !matches!(url.scheme(), "http" | "https") {
                libattest::bail!(exposed: "authorization requires an HTTP(S) URL");
            }
            if !url.username().is_empty() || url.password().is_some() {
                libattest::bail!(exposed: "authorization URL must not contain credentials");
            }
        }
        Ok(Self {
            #[cfg(not(target_family = "wasm"))]
            client: reqwest::Client::builder()
                .retry(reqwest::retry::never())
                .referer(authorization.is_none())
                .build()?,
            authorization,
        })
    }
}

impl Client {
    pub(super) async fn fetch_attestation(
        &self,
        base: &Url,
        nonce: &CvmNonce,
        timeout: Duration,
    ) -> libattest::Result<AttestResponse> {
        if self.query_params.contains_key("nonce") {
            libattest::bail!(exposed: "nonce is reserved for attestation");
        }
        if timeout.is_zero() {
            return Err(AttestationError::with_root(TransportError::new(
                TransportErrorKind::Timeout,
                TransportPhase::Request,
            )));
        }
        let mut url = base.join("/attestation/attest")?;
        url.query_pairs_mut()
            .extend_pairs(self.query_params.iter())
            .append_pair("nonce", &nonce.to_hex());

        self.get_attestation(url, timeout).await
    }

    #[cfg(not(target_family = "wasm"))]
    async fn get_attestation(
        &self,
        url: Url,
        timeout: Duration,
    ) -> libattest::Result<AttestResponse> {
        let mut request = self.gateway.client.get(url).timeout(timeout);
        if let Some(authorization) = &self.gateway.authorization {
            request = request.header(header::AUTHORIZATION, authorization.clone());
        }
        let mut response = request.send().await.map_err(|error| {
            if error.is_builder() || error.is_redirect() || error.is_status() {
                return AttestationError::from(error.without_url());
            }
            AttestationError::with_root(TransportError::from_reqwest(
                &error,
                TransportPhase::Request,
            ))
        })?;
        let status = response.status();
        let headers = std::mem::take(response.headers_mut());
        let body = response
            .bytes()
            .await
            .map_err(|error| TransportError::from_reqwest(&error, TransportPhase::Response));
        decode(status, headers, body)
    }
}

fn decode(
    status: StatusCode,
    headers: HeaderMap,
    body: Result<bytes::Bytes, TransportError>,
) -> libattest::Result<AttestResponse> {
    if !status.is_success() {
        let message = body
            .ok()
            .and_then(|bytes| serde_json::from_slice::<ErrorBody>(&bytes).ok())
            .map(|body| body.error)
            .filter(|message| !message.is_empty())
            .unwrap_or_else(|| status.to_string());
        let mut values = headers.get_all(header::RETRY_AFTER).iter();
        let retry_after = values.next().map(|value| {
            // Preserve a malformed or repeated header as distinct from an absent one.
            if values.next().is_some() {
                return String::new();
            }
            value.to_str().unwrap_or_default().to_owned()
        });
        return Err(AttestationError::with_root(GatewayError {
            status: status.as_u16(),
            message,
            retry_after,
        }));
    }
    let bytes = body.map_err(AttestationError::with_root)?;
    Ok(AttestResponse {
        headers: ResponseHeaders(headers),
        report: serde_json::from_slice(&bytes)?,
    })
}

#[cfg(target_family = "wasm")]
mod browser {
    use super::*;
    use web_sys::js_sys::Uint8Array;

    #[wasm_bindgen(module = "/src/gateway.js")]
    extern "C" {
        #[wasm_bindgen(js_name = startAttestation)]
        fn start_attestation(timeout: u32) -> JsValue;

        #[wasm_bindgen(catch, js_name = fetchAttestation)]
        async fn fetch_attestation(
            handle: &JsValue,
            url: &str,
            authorization: Option<&str>,
        ) -> Result<JsValue, JsValue>;

        #[wasm_bindgen(catch, js_name = readAttestation)]
        async fn read_attestation(handle: &JsValue) -> Result<Uint8Array, JsValue>;

        #[wasm_bindgen(js_name = disposeAttestation)]
        fn dispose_attestation(handle: &JsValue);
    }

    struct FetchGuard(JsValue);

    impl Drop for FetchGuard {
        fn drop(&mut self) {
            dispose_attestation(&self.0);
        }
    }

    #[derive(Deserialize)]
    struct Reply {
        status: u16,
        headers: Vec<(String, String)>,
    }

    impl Client {
        pub(super) async fn get_attestation(
            &self,
            url: Url,
            timeout: Duration,
        ) -> libattest::Result<AttestResponse> {
            let authorization = self
                .gateway
                .authorization
                .as_ref()
                .map(HeaderValue::to_str)
                .transpose()?;
            let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as u32;
            let handle = FetchGuard(start_attestation(timeout_ms));
            let response = fetch_attestation(&handle.0, url.as_str(), authorization)
                .await
                .map_err(|error| {
                    AttestationError::with_root(TransportError::from_fetch(
                        error,
                        TransportPhase::Request,
                    ))
                })?;
            let reply: Reply = serde_wasm_bindgen::from_value(response)
                .map_err(|_| AttestationError::new("invalid gateway response"))?;
            let status = StatusCode::from_u16(reply.status)?;
            let mut headers = HeaderMap::new();
            for (name, value) in reply.headers {
                headers.try_append(name.parse::<http::HeaderName>()?, value.parse()?)?;
            }
            let body = read_attestation(&handle.0)
                .await
                .map(|bytes| bytes.to_vec().into())
                .map_err(|error| TransportError::from_fetch(error, TransportPhase::Response));
            decode(status, headers, body)
        }
    }
}
