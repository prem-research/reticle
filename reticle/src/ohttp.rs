//! Backpressure-driven chunked OHTTP, using reqwest natively and Fetch on WASM.
//!
//! Successful body EOF includes verification of the final OHTTP chunk. Unread
//! response suffixes are not authenticated. Cancel browser bodies when abandoning
//! them; native bodies release their resources on drop.
//! Informational responses and trailers are validated but not exposed.
//!
//! The WASM client accepts browser Requests and returns browser Responses. Streamed
//! uploads are buffered by default for browser and HTTP/1 compatibility. Opt-in
//! streamed uploads require browser support and HTTP/2 or HTTP/3. Both modes
//! require appropriate relay CORS and preserve streaming responses.

use attestation_protocol::report::manifest::PodKey;
use http::{HeaderMap, Method, StatusCode};
use libattest::{AttestationError, error::Context};
use reqwest::Url;
use thiserror::Error;

mod body;
mod codec;
mod middleware;

#[cfg_attr(target_arch = "wasm32", path = "ohttp/browser.rs")]
#[cfg_attr(not(target_arch = "wasm32"), path = "ohttp/native.rs")]
/// Platform dependent HTTP transport module:
/// - Web: uses raw fetch APIs to achieve streaming
/// - Native: sends requests through reqwest
mod transport;

use crate::{AttestResult, transport::TransportError};
use middleware::OhttpMiddleware;

#[cfg(not(target_arch = "wasm32"))]
pub use transport::OhttpReqwest;
use transport::{ByteStream, Producer, Reader};
pub use transport::{Request, RequestBuilder, Response};

#[cfg(target_arch = "wasm32")]
use wasm_bindgen::prelude::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
#[derive(Error, Debug, Clone, Copy)]
pub enum OhttpKeyError {
    /// The outer gateway response had HTTP status 400.
    #[error("the OHTTP key was rejected by the server")]
    InvalidKey,
}

/// A streaming OHTTP client with a target-specific middleware provider.
///
/// Native requests use reqwest; WASM requests use browser Request/Response
/// objects. Both providers use the same OHTTP middleware and protocol pipeline.
#[derive(Clone, Debug)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
pub struct AttestedHttp {
    provider: transport::Provider,
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen)]
impl AttestedHttp {
    #[cfg_attr(target_arch = "wasm32", wasm_bindgen(constructor))]
    pub fn new(attestation: &AttestResult) -> libattest::Result<Self> {
        Self::new_with_gateway_headers(attestation, HeaderMap::new())
    }

    pub async fn make_request(&self, request: Request) -> libattest::Result<Response> {
        self.provider
            .execute(request)
            .await
            .map_err(|error| {
                use middleware::MiddlewareError;
                use reqwest_middleware::Error::Middleware;

                if let Middleware(cause) = &error {
                    if let Some(middleware) = cause.downcast_ref::<MiddlewareError>() {
                        match middleware {
                            MiddlewareError::Key(key) => {
                                return AttestationError::with_root(*key);
                            }
                            MiddlewareError::Io(error) => {
                                if let Some(failure) = TransportError::from_io(error) {
                                    return AttestationError::with_root(failure);
                                }
                            }
                        }
                    }
                    if let Some(failure) = TransportError::from_source(cause.as_ref()) {
                        return AttestationError::with_root(failure);
                    }
                }

                AttestationError::from(error)
            })
            .context("failed making attested http request")
    }
}

impl AttestedHttp {
    /// Adds headers to every outer gateway POST, where the gateway can read them.
    /// The client sets the OHTTP `Content-Type` and `Accept`.
    pub fn new_with_gateway_headers(
        attestation: &AttestResult,
        headers: HeaderMap,
    ) -> libattest::Result<Self> {
        let gateway_url = attestation.attested_url.join("/gateway")?;
        let key = attestation
            .manifest
            .ohttp_key_config
            .as_ref()
            .context("this attestation does not provide an ohttp key")?;

        Self::from_key(gateway_url, key, headers)
    }

    /// Builds a tunnel with an unverified gateway key. Debug use only.
    pub fn new_insecure(gateway_url: Url, key: &PodKey) -> libattest::Result<Self> {
        Self::from_key(gateway_url, key, HeaderMap::new())
    }

    /// Like [`Self::new_insecure`], with headers on every outer gateway POST.
    pub fn new_insecure_with_gateway_headers(
        gateway_url: Url,
        key: &PodKey,
        headers: HeaderMap,
    ) -> libattest::Result<Self> {
        Self::from_key(gateway_url, key, headers)
    }

    fn from_key(gateway_url: Url, key: &PodKey, headers: HeaderMap) -> libattest::Result<Self> {
        let middleware = OhttpMiddleware::new(gateway_url, key.key_config.clone(), headers);
        let provider =
            transport::Provider::new(middleware).context("could not build http provider")?;

        Ok(Self { provider })
    }

    pub fn request(&self, method: Method, url: Url) -> RequestBuilder {
        self.provider.request(method, url)
    }
}

struct HttpRequest {
    method: Method,
    url: Url,
    headers: HeaderMap,
    body: ByteStream,
}

struct HttpResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: ByteStream,
}
