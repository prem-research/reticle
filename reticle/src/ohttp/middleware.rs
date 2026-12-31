//! match error {}
//! Shared OHTTP middleware and per-request encryption state.

use std::{fmt, io};

use attestation_protocol::api::ApiError;
use futures::{
    AsyncReadExt, TryStreamExt,
    channel::{mpsc, oneshot},
    stream,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use reqwest::Url;

use crate::client::gateway::GatewayError;

use super::body::{ChannelWriter, driven_stream};
use super::codec::{decode_response, invalid, request_head, upload};
use super::{ByteStream, HttpRequest, HttpResponse, OhttpKeyError, Reader};

const REQUEST_TYPE: &str = "message/ohttp-chunked-req";
const RESPONSE_TYPE: &str = "message/ohttp-chunked-res";

#[derive(Debug, thiserror::Error)]
pub(super) enum MiddlewareError {
    #[error(transparent)]
    Key(#[from] OhttpKeyError),
    /// A returned error from the server
    #[error("the http gateway returned an error: {0}")]
    Gateway(GatewayError),

    #[error("the request failed with status: {0}")]
    Request(StatusCode),

    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Clone)]
pub(super) struct OhttpMiddleware {
    endpoint: Url,
    key_config: ohttp::KeyConfig,
    gateway_headers: HeaderMap,
}

impl fmt::Debug for OhttpMiddleware {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OhttpMiddleware")
            .field("endpoint", &self.endpoint)
            .field("key_config", &self.key_config)
            .finish_non_exhaustive()
    }
}

impl OhttpMiddleware {
    pub(super) fn new(
        endpoint: Url,
        key_config: ohttp::KeyConfig,
        mut gateway_headers: HeaderMap,
    ) -> Self {
        gateway_headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(REQUEST_TYPE));
        gateway_headers.insert(header::ACCEPT, HeaderValue::from_static(RESPONSE_TYPE));
        Self {
            endpoint,
            key_config,
            gateway_headers,
        }
    }

    pub(super) async fn handle<F, Fut>(
        &self,
        request: HttpRequest,
        send: F,
    ) -> Result<HttpResponse, MiddlewareError>
    where
        F: FnOnce(Url, HeaderMap, ByteStream) -> Fut,
        Fut: std::future::Future<Output = io::Result<HttpResponse>>,
    {
        let Exchange { body, response } = Exchange::new(
            &request.method,
            &request.url,
            &request.headers,
            request.body,
            self.key_config.clone(),
        )?;

        let outer = send(self.endpoint.clone(), self.gateway_headers.clone(), body).await?;

        response
            .decode(outer.status, &outer.headers, outer.body)
            .await
    }
}

struct Exchange {
    body: ByteStream,
    response: ResponseDecoder,
}

struct ResponseDecoder {
    sender: oneshot::Sender<ByteStream>,
    reader: Reader,
}

impl Exchange {
    fn new(
        method: &Method,
        url: &Url,
        headers: &HeaderMap,
        body: ByteStream,
        mut config: ohttp::KeyConfig,
    ) -> io::Result<Self> {
        let head = request_head(method, url, headers)?;
        let client = ohttp::ClientRequest::from_config(&mut config).map_err(io::Error::other)?;
        let (sender, receiver) = mpsc::channel(1);
        let writer = client
            .encapsulate_stream(ChannelWriter(sender))
            .map_err(io::Error::other)?;
        // Derive response keys before moving the encryptor into the upload. The
        // ciphertext source arrives later, without sharing mutable crypto state.
        let (response_tx, response_rx) = oneshot::channel::<ByteStream>();
        let source = stream::once(async move { response_rx.await.map_err(io::Error::other) })
            .try_flatten()
            .into_async_read();
        let reader = writer
            .response(Box::pin(source))
            .map_err(io::Error::other)?;
        let upload = Box::pin(upload(head, Box::pin(body.into_async_read()), writer));
        Ok(Self {
            body: driven_stream(upload, receiver),
            response: ResponseDecoder {
                sender: response_tx,
                reader: Box::pin(reader),
            },
        })
    }
}

impl ResponseDecoder {
    async fn decode(
        self,
        status: StatusCode,
        headers: &HeaderMap,
        body: ByteStream,
    ) -> Result<HttpResponse, MiddlewareError> {
        if !status.is_success() {
            // try to decode the error from the body.
            // If anything fails, just return the status code
            let decode_error = async move {
                let mut buffer = Vec::with_capacity(1024);

                const MAX_ERROR: usize = 16000;
                body.into_async_read()
                    .take(MAX_ERROR as u64)
                    .read_to_end(&mut buffer)
                    .await
                    .ok()?;

                let error = serde_json::from_slice::<ApiError>(&buffer).ok()?;
                Some(error)
            };

            return match decode_error.await {
                Some(error) => {
                    let error = GatewayError::from_components(headers, &error);
                    Err(MiddlewareError::Gateway(error))
                }
                None => Err(MiddlewareError::Request(status)),
            };
        }

        let content_type = headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next());

        if !content_type.is_some_and(|value| value.trim().eq_ignore_ascii_case(RESPONSE_TYPE)) {
            return Err(invalid("unexpected OHTTP response content type").into());
        }

        self.sender
            .send(body)
            .map_err(|_| invalid("OHTTP response decoder closed"))?;

        Ok(decode_response(self.reader).await?)
    }
}
