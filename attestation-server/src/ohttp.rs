pub mod rewrite;

use std::{collections::BTreeMap, sync::Arc};

use crate::{
    ohttp::rewrite::{BHTTPRequest, ProxyClient, encrypted_response},
    response::{ApiError, ApiErrorExt, ApiJsonResult, ApiResult},
};
use anyhow::Context;
use attestation_protocol::report::manifest::{PodKey, PodManifest};
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderMap, StatusCode, Uri},
    response::Response,
    routing::{get, post},
};
use bhttp::stream::AsyncReadMessage;
use futures::{AsyncBufReadExt, TryStreamExt};
use ohttp::{
    KeyConfig,
    hpke::{Aead, Kdf, Kem},
};
use reqwest::Url;
use serde::Deserialize;
use tokio::io::AsyncReadExt;
use tokio_util::compat::{TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt};
use tokio_util::io::StreamReader;

#[derive(Deserialize)]
struct RouteEntry {
    path: String,
    forward_to: Url,
}

/// configures the header forwarding between
/// ohttp context and clear context
#[derive(Default, Deserialize)]
pub struct HeadersConfig {
    #[serde(default)]
    request: Vec<String>,
    #[serde(default)]
    response: Vec<String>,
    #[serde(default)]
    response_trailers: Vec<String>,
}

#[derive(Default)]
pub struct HeaderPolicy {
    request: Vec<axum::http::HeaderName>,
    response: Vec<axum::http::HeaderName>,
    response_trailers: Vec<axum::http::HeaderName>,
}

impl HeadersConfig {
    fn build(self) -> anyhow::Result<HeaderPolicy> {
        fn names(
            values: Vec<String>,
            trailers: bool,
        ) -> anyhow::Result<Vec<axum::http::HeaderName>> {
            let mut names = Vec::new();
            for value in values {
                let name = axum::http::HeaderName::from_bytes(value.as_bytes())
                    .context("invalid forwarding header name")?;
                rewrite::validate_forwarded_name(&name, trailers)?;
                if !names.contains(&name) {
                    names.push(name);
                }
            }
            Ok(names)
        }
        Ok(HeaderPolicy {
            request: names(self.request, false)?,
            response: names(self.response, false)?,
            response_trailers: names(self.response_trailers, true)?,
        })
    }
}

#[derive(Deserialize)]
pub struct ReverseProxyConfig {
    routes: Vec<RouteEntry>,
    #[serde(default)]
    headers: HeadersConfig,
}

impl ReverseProxyConfig {
    pub fn build(self) -> anyhow::Result<ReverseProxy> {
        let client = ProxyClient::new();
        let routes = self
            .routes
            .into_iter()
            .map(|RouteEntry { path, forward_to }| {
                let origin = parse_origin(&path).map_err(|error| {
                    anyhow::anyhow!("invalid reverse proxy route {path:?}: {error}")
                })?;
                Ok((
                    origin.path().to_owned(),
                    RouteSettings {
                        base_url: forward_to,
                    },
                ))
            })
            .collect::<anyhow::Result<BTreeMap<_, _>>>()?;

        Ok(ReverseProxy {
            client,
            routes,
            headers: self.headers.build()?,
        })
    }
}

#[derive(Deserialize)]
pub struct RouteSettings {
    base_url: Url,
}

pub struct ReverseProxy {
    headers: HeaderPolicy,
    client: ProxyClient,
    routes: BTreeMap<String, RouteSettings>,
}

impl ReverseProxy {
    pub fn search(&self, path: &Uri) -> Option<(&str, &RouteSettings)> {
        let (path, route) = self.routes.iter().rev().find(|(route, _)| {
            path.path()
                .strip_prefix(route.as_str())
                .is_some_and(|suffix| {
                    suffix.is_empty() || route.as_str().ends_with('/') || suffix.starts_with('/')
                })
        })?;

        Some((path.as_str(), route))
    }

    pub fn client(&self) -> &ProxyClient {
        &self.client
    }

    pub fn reroute(&self, url: &Uri) -> Option<Url> {
        let (prefix, settings) = self.search(url)?;
        let suffix = url.path().strip_prefix(prefix)?;
        let mut target = settings.base_url.clone();
        if target.cannot_be_a_base() {
            return None;
        }

        if !suffix.is_empty() {
            let path = format!(
                "{}/{}",
                target.path().trim_end_matches('/'),
                suffix.trim_start_matches('/')
            );
            // Set only the path so the request cannot replace the configured host.
            target.set_path(&path);
        }
        target.set_query(url.query());
        target.set_fragment(None);

        Some(target)
    }
}

/// Audit: Cloudflare has verified that the key generation
/// behind the ohttp rust library uses a secure system random generator
/// and has found no obvious security flaw in it
///
/// to be independently audited
pub fn generate_key_server() -> ohttp::Server {
    let symmetric = vec![
        ohttp::SymmetricSuite::new(Kdf::HkdfSha384, Aead::Aes256Gcm),
        ohttp::SymmetricSuite::new(Kdf::HkdfSha384, Aead::ChaCha20Poly1305),
    ];

    let config =
        KeyConfig::new(1, Kem::XWing, symmetric).expect("invalid key generation configuration");

    ohttp::Server::new(config).expect("unable to create ohttp server with this configuration")
}

/// Gateway state is shared by the streaming handlers without borrowing requests.
pub struct GatewayState {
    pub reverse_proxy: ReverseProxy,
    pub server: ohttp::Server,
    pub manifest: PodManifest,
    /// Enables the http route /gateway/key_config that allows a client
    /// to fetch the OHTTP key without performing due attestation. This
    /// doesn't really make sense anymore now that we have Mock attestation
    pub raw_key_endpoint: bool,
}

pub fn router(state: GatewayState) -> Router {
    Router::new()
        .route("/gateway", post(ohttp_tunnel))
        .route("/gateway/key_config", get(key_config))
        .with_state(Arc::new(state))
}

pub async fn ohttp_tunnel(
    State(state): State<Arc<GatewayState>>,
    outer_headers: HeaderMap,
    body: Body,
) -> ApiResult<Response> {
    let server = state.server.clone();
    let stream = body.into_data_stream().map_err(std::io::Error::other);
    // Match the previous gateway's 20 MiB request reader cap without buffering.
    let reader = StreamReader::new(stream).take(20 * 1024 * 1024);
    let request = server.decapsulate_stream(reader.compat());

    // we check if the OHTTP key is correct here
    let mut request = futures::io::BufReader::new(request);
    request
        .fill_buf()
        .await
        .context("failed authenticating OHTTP request")
        .map_err(ApiError::from)
        .with_code(StatusCode::BAD_REQUEST)?; // this is the idiomatic way in ohttp to tell the attestation client that the ohttp key is wrong

    let mut async_request = bhttp::Message::async_read(&mut request);
    let header = async_request
        .header()
        .await
        .context("failed getting headers from OHTTP request")?;

    let policy = &state.reverse_proxy.headers;
    if header.iter().any(|field| {
        axum::http::HeaderName::from_bytes(field.name())
            .is_ok_and(|name| policy.request.contains(&name) && outer_headers.contains_key(&name))
    }) {
        crate::bail!(
            StatusCode::BAD_REQUEST,
            "forwarded request header conflicts with encrypted request"
        );
    }
    let mut forwarded_request = BHTTPRequest::from_bhttp(header, async_request)?;
    forwarded_request.forward_headers(&outer_headers, &policy.request)?;
    let rerouted = state
        .reverse_proxy
        .reroute(forwarded_request.path())
        .context("couldn't find the correct route where to reroute the OHTTP request")?;

    // make the request to the backend server
    let response = state
        .reverse_proxy
        .client()
        .reroute(forwarded_request, rerouted)
        .await?;

    // Consume remaining BHTTP padding and verify OHTTP's final chunk.
    // Missing or invalid final authentication causes an error here.
    futures::io::copy(&mut request, &mut futures::io::sink())
        .await
        .context("failed sinking the rest of the request")?;

    let response = encrypted_response(response, policy, move |to| {
        request.get_ref().response(to.compat_write()).unwrap()
    })?;

    Ok(response)
}

/// Return the public key configuration without performing attestation.
pub async fn key_config(State(state): State<Arc<GatewayState>>) -> ApiJsonResult<Option<PodKey>> {
    if !state.raw_key_endpoint {
        crate::bail!(
            StatusCode::FORBIDDEN,
            "Raw key config fetching is not enabled on this attestation-server"
        );
    }

    Ok(axum::Json(state.manifest.ohttp_key_config.clone()))
}

/// Accept only origin-form targets, never an encapsulated host or fragment.
pub(super) fn parse_origin(value: &str) -> anyhow::Result<Uri> {
    anyhow::ensure!(
        value.starts_with('/') && !value.contains('#'),
        "expected an origin-form path"
    );
    let uri: Uri = value.parse().context("invalid request path")?;
    anyhow::ensure!(
        uri.scheme().is_none() && uri.authority().is_none(),
        "expected an origin-form path"
    );

    Ok(uri)
}

pub(super) fn normalize_origin(uri: Uri) -> anyhow::Result<Uri> {
    // Preserve the previous normalization of empty path and query segments.
    let path = uri
        .path()
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("/");
    let mut normalized = format!("/{path}");
    if let Some(query) = uri.query() {
        normalized.push('?');
        normalized.push_str(
            &query
                .split('&')
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join("&"),
        );
    }
    normalized
        .parse()
        .context("invalid normalized request path")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    /// Tests that the current ohttp version supports this KEM + HKDF + Encryption
    /// configuration and does not fail upon creation of keypair
    fn supported_key_configuration() {
        let _server = super::generate_key_server();
    }

    #[test]
    fn validates_forwarding_configuration() {
        let empty: HeadersConfig = serde_json::from_str("{}").unwrap();
        let policy = empty.build().unwrap();
        assert!(
            policy.request.is_empty()
                && policy.response.is_empty()
                && policy.response_trailers.is_empty()
        );
        let config: HeadersConfig = serde_json::from_value(serde_json::json!({
            "request": ["X-Request-ID", "x-request-id"]
        }))
        .unwrap();
        assert_eq!(config.build().unwrap().request.len(), 1);
        for (category, name) in [
            ("request", "bad name"),
            ("request", "host"),
            ("response", "content-type"),
            ("response", "trailer"),
            ("response_trailers", "authorization"),
        ] {
            let config: HeadersConfig =
                serde_json::from_value(serde_json::json!({category: [name]})).unwrap();
            assert!(config.build().is_err(), "{category}: {name}");
        }
    }

    #[test]
    fn reroutes_normalized_paths_on_segment_boundaries() {
        let config: ReverseProxyConfig = serde_json::from_value(serde_json::json!({
            "routes": [
                {"path": "/api", "forward_to": "https://backend.example/upstream"},
                {"path": "/api/v2", "forward_to": "https://v2.example/base"}
            ]
        }))
        .unwrap();
        let proxy = config.build().unwrap();
        for (path, expected) in [
            ("/api", Some("https://backend.example/upstream")),
            (
                "/api//nested/?q=a%20b&&x=1&",
                Some("https://backend.example/upstream/nested?q=a%20b&x=1"),
            ),
            ("/api/v2/item", Some("https://v2.example/base/item")),
            ("/apiary", None),
        ] {
            let uri = normalize_origin(parse_origin(path).unwrap()).unwrap();
            assert_eq!(proxy.reroute(&uri).as_ref().map(Url::as_str), expected);
        }
        for invalid in ["https://other.example/api", "/api#fragment", "*"] {
            assert!(parse_origin(invalid).is_err());
        }
    }
}
