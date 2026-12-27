use std::{fmt::Display, time::Duration};

use attestation_protocol::report::CvmNonce;
use libattest::error::AttestationError;
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};
use serde::Deserialize;

use crate::{AttestResponse, Client, ResponseHeaders, httpclient::SafeHttp};

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

#[derive(Deserialize, Debug, Clone)]
#[cfg_attr(target_family = "wasm", wasm_bindgen)]
struct GatewayError {
    #[cfg_attr(target_family = "wasm", wasm_bindgen(getter_with_clone))]
    #[serde(rename = "error")]
    pub message: String,
}

impl Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

pub(super) enum GatewayClient {
    Anonymous(SafeHttp),
    Authenticated {
        authorization: HeaderValue,
        #[cfg(target_family = "wasm")]
        timeout_ms: u32,
        #[cfg(not(target_family = "wasm"))]
        client: reqwest::Client,
    },
}

impl GatewayClient {
    pub(super) fn authenticated(
        url: &Url,
        authorization: HeaderValue,
        timeout: Duration,
    ) -> libattest::Result<Self> {
        if !matches!(url.scheme(), "http" | "https")
            || !url.username().is_empty()
            || url.password().is_some()
        {
            libattest::bail!(exposed: "authorization requires HTTP(S) without URL credentials");
        }
        Ok(Self::Authenticated {
            authorization,
            #[cfg(target_family = "wasm")]
            timeout_ms: timeout.as_millis().min(i32::MAX as u128) as u32,
            #[cfg(not(target_family = "wasm"))]
            client: reqwest::Client::builder()
                .referer(false)
                .timeout(timeout)
                .build()?,
        })
    }
}

impl Client {
    pub(super) async fn fetch_attestation(
        &self,
        base: &Url,
        nonce: &CvmNonce,
    ) -> libattest::Result<AttestResponse> {
        if self.query_params.contains_key("nonce") {
            libattest::bail!(exposed: "nonce is reserved for attestation");
        }
        let mut url = base.join("/attestation/attest")?;
        url.query_pairs_mut()
            .extend_pairs(self.query_params.iter())
            .append_pair("nonce", &nonce.to_hex());

        let mut response = match &self.gateway {
            GatewayClient::Anonymous(client) => client.get(url).send().await?,
            #[cfg(not(target_family = "wasm"))]
            GatewayClient::Authenticated {
                client,
                authorization,
            } => client
                .get(url)
                .header(reqwest::header::AUTHORIZATION, authorization.clone())
                .send()
                .await
                .map_err(reqwest::Error::without_url)?,
            #[cfg(target_family = "wasm")]
            GatewayClient::Authenticated {
                authorization,
                timeout_ms,
            } => {
                let signal = self.cancellation.signal.clone();
                return browser::fetch(url, authorization, signal, *timeout_ms).await;
            }
        };
        let ok = response.status().is_success();
        let headers = std::mem::take(response.headers_mut());
        let body = response
            .bytes()
            .await
            .map_err(reqwest::Error::without_url)?;
        decode(ok, headers, &body)
    }
}

fn decode(ok: bool, headers: HeaderMap, body: &[u8]) -> libattest::Result<AttestResponse> {
    if !ok {
        let error: GatewayError = serde_json::from_slice(body)?;
        return Err(AttestationError::with_root(error));
    }
    Ok(AttestResponse {
        headers: ResponseHeaders(headers),
        report: serde_json::from_slice(body)?,
    })
}

#[cfg(target_family = "wasm")]
mod browser {
    use super::*;
    use web_sys::{AbortSignal, js_sys::Uint8Array};

    #[wasm_bindgen(module = "/src/gateway.js")]
    extern "C" {
        #[wasm_bindgen(catch, js_name = fetchAttestation)]
        async fn fetch_attestation(
            url: &str,
            authorization: &str,
            signal: Option<AbortSignal>,
            timeout: u32,
        ) -> Result<JsValue, JsValue>;
    }

    #[derive(Deserialize)]
    struct Reply {
        ok: bool,
        headers: Vec<(String, String)>,
        #[serde(with = "serde_wasm_bindgen::preserve")]
        body: Uint8Array,
    }

    pub(super) async fn fetch(
        url: Url,
        authorization: &HeaderValue,
        signal: Option<AbortSignal>,
        timeout_ms: u32,
    ) -> libattest::Result<AttestResponse> {
        let response = fetch_attestation(url.as_str(), authorization.to_str()?, signal, timeout_ms)
            .await
            .map_err(|_| AttestationError::new("gateway request failed"))?;
        let reply: Reply = serde_wasm_bindgen::from_value(response)
            .map_err(|_| AttestationError::new("invalid gateway response"))?;
        let mut headers = HeaderMap::new();
        for (name, value) in reply.headers {
            headers.try_append(name.parse::<http::HeaderName>()?, value.parse()?)?;
        }
        decode(reply.ok, headers, &reply.body.to_vec())
    }
}
