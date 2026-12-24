//! Decode BHTTP requests and stream their bodies and trailers to the backend.

use std::collections::HashSet;

use anyhow::Context;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Uri, header::CONNECTION};
use bhttp::stream::AsyncMessage;
use futures::TryStreamExt;
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use reqwest::{Url, redirect::Policy};
use tokio::{
    io::{AsyncWriteExt, SimplexStream, WriteHalf},
    sync::oneshot,
};
use tokio_util::{compat::FuturesAsyncReadCompatExt, io::ReaderStream};

use super::headers::{
    combine_trailer_values, header_names, strip_proxy_headers, validate_trailer_name,
    validate_trailers,
};
use crate::ohttp::{normalize_origin, parse_origin};

/// A decoded request head and its streaming BHTTP body.
pub struct BHTTPRequest<S> {
    to: Uri,
    method: Method,
    headers: HeaderMap,
    body: AsyncMessage<S>,
    connection_fields: HashSet<HeaderName>,
}

impl<S> BHTTPRequest<S> {
    pub fn from_bhttp(header: bhttp::Header, body: AsyncMessage<S>) -> anyhow::Result<Self> {
        let bhttp::ControlData::Request {
            method,
            scheme,
            path,
            ..
        } = header.control()
        else {
            anyhow::bail!("expected a BHTTP request, received a response");
        };

        anyhow::ensure!(
            matches!(&scheme[..], b"http" | b"https"),
            "expected HTTP(S) scheme"
        );

        let method = Method::from_bytes(method).context("invalid method")?;

        let path = std::str::from_utf8(path).context("request path is not valid utf-8")?;
        let path = normalize_origin(parse_origin(path)?)?;

        let mut headers = HeaderMap::new();

        for field in header.iter() {
            let name = HeaderName::from_bytes(field.name()).context("invalid BHTTP header name")?;
            let value =
                HeaderValue::from_bytes(field.value()).context("invalid BHTTP header value")?;
            headers.append(name, value);
        }

        let connection_fields = strip_proxy_headers(&mut headers)?;

        Ok(Self {
            to: path,
            method,
            headers,
            body,
            connection_fields,
        })
    }

    pub fn forward_headers(
        &mut self,
        outer: &HeaderMap,
        names: &[HeaderName],
    ) -> anyhow::Result<()> {
        let outer_connection = header_names(outer, CONNECTION)?;
        for name in names {
            if outer_connection.contains(name) || self.connection_fields.contains(name) {
                continue;
            }
            for value in outer.get_all(name) {
                self.headers.append(name.clone(), value.clone());
            }
        }
        Ok(())
    }

    pub fn path(&self) -> &Uri {
        &self.to
    }
}

/// Backend HTTP client used by the OHTTP reverse proxy.
pub struct ProxyClient {
    client: reqwest::Client,
}

impl ProxyClient {
    pub fn new() -> Self {
        let client = reqwest::ClientBuilder::new()
            .redirect(Policy::none())
            .build()
            .expect("failed to build backend HTTP client");

        Self { client }
    }

    pub async fn reroute<S>(
        &self,
        request: BHTTPRequest<S>,
        to: Url,
    ) -> anyhow::Result<reqwest::Response>
    where
        S: futures::io::AsyncRead + Unpin,
    {
        let BHTTPRequest {
            method,
            headers,
            body,
            connection_fields,
            ..
        } = request;
        let trailers = RequestTrailers::new(&headers, connection_fields)?;
        let (reader, writer) = tokio::io::simplex(1024);
        let (trailer_tx, trailer_rx) = oneshot::channel();
        let body_stream = StreamBody::new(ReaderStream::new(reader).map_ok(Frame::data))
            .with_trailers(async move { Some(trailer_rx.await.map_err(std::io::Error::other)) });

        // The BHTTP parser borrows the decryptor. Drive it alongside reqwest,
        // with the byte pipe providing backpressure and the oneshot carrying
        // the terminal trailer section. A failed relay also fails the body.
        let relay = forward_request_body(body, writer, trailers, trailer_tx);
        let send = async {
            self.client
                .request(method, to)
                .headers(headers)
                .header("te", "trailers")
                .header(CONNECTION, "TE")
                .body(reqwest::Body::wrap(body_stream))
                .send()
                .await
                .context("failed sending outbound request")
        };
        let (_, response) = tokio::try_join!(relay, send)?;
        Ok(response)
    }
}

impl Default for ProxyClient {
    fn default() -> Self {
        Self::new()
    }
}

struct RequestTrailers {
    declared: HashSet<HeaderName>,
    connection_fields: HashSet<HeaderName>,
}

impl RequestTrailers {
    fn new(headers: &HeaderMap, connection_fields: HashSet<HeaderName>) -> anyhow::Result<Self> {
        let declared = header_names(headers, axum::http::header::TRAILER)?;
        for name in &declared {
            validate_trailer_name(name)?;
        }
        Ok(Self {
            declared,
            connection_fields,
        })
    }

    fn prepare(&self, fields: &bhttp::FieldSection) -> anyhow::Result<HeaderMap> {
        let mut trailers = HeaderMap::new();
        for field in fields.iter() {
            trailers.append(
                HeaderName::from_bytes(field.name()).context("invalid trailer name")?,
                HeaderValue::from_bytes(field.value()).context("invalid trailer value")?,
            );
        }
        validate_trailers(&trailers, &self.connection_fields)?;
        // Hyper's HTTP/1 encoder only transmits declared trailer fields.
        anyhow::ensure!(
            trailers.keys().all(|name| self.declared.contains(name)),
            "request trailer was not declared in the Trailer header"
        );
        combine_trailer_values(&trailers)
    }
}

async fn forward_request_body<S>(
    mut body: AsyncMessage<S>,
    mut writer: WriteHalf<SimplexStream>,
    trailers: RequestTrailers,
    trailer_tx: oneshot::Sender<HeaderMap>,
) -> anyhow::Result<()>
where
    S: futures::io::AsyncRead + Unpin,
{
    let result = async {
        tokio::io::copy(
            &mut body.body().context("cannot open BHTTP body")?.compat(),
            &mut writer,
        )
        .await
        .context("failed forwarding request body")?;
        let fields = body.trailer().await.context("invalid BHTTP trailers")?;
        trailers.prepare(&fields)
    }
    .await;

    // SimplexStream does not signal EOF when its writer is dropped. Always
    // shut it down so the consumer can observe the trailer result or cancellation.
    writer.shutdown().await?;
    trailer_tx
        .send(result?)
        .map_err(|_| anyhow::anyhow!("backend stopped reading request trailers"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bhttp::Mode;

    #[test]
    fn copies_repeated_request_values_and_excludes_connection_fields() {
        let mut outer = HeaderMap::new();
        outer.append("x-id", HeaderValue::from_static("one"));
        outer.append("x-id", HeaderValue::from_static("two"));
        outer.insert(CONNECTION, HeaderValue::from_static("x-hop"));
        outer.insert("x-hop", HeaderValue::from_static("hidden"));
        outer.insert("x-inner-hop", HeaderValue::from_static("hidden"));
        let mut request = BHTTPRequest {
            to: "/".parse().unwrap(),
            method: Method::GET,
            headers: HeaderMap::new(),
            body: {
                use bhttp::stream::AsyncReadMessage;
                bhttp::Message::async_read(futures::io::Cursor::new(Vec::<u8>::new()))
            },
            connection_fields: [HeaderName::from_static("x-inner-hop")].into(),
        };
        let names = ["x-id", "x-hop", "x-inner-hop", "x-missing"].map(HeaderName::from_static);
        request.forward_headers(&outer, &names).unwrap();
        assert_eq!(
            request.headers.get_all("x-id").iter().collect::<Vec<_>>(),
            ["one", "two"]
        );
        assert_eq!(request.headers.len(), 2);
    }

    #[tokio::test]
    async fn rejects_undeclared_request_trailers() {
        use bhttp::stream::AsyncReadMessage;
        let mut message = bhttp::Message::request(
            b"POST".to_vec(),
            b"http".to_vec(),
            b"unused".to_vec(),
            b"/".to_vec(),
        );
        message.put_trailer("x-checksum", "undeclared");
        let mut bytes = Vec::new();
        message
            .write_bhttp(Mode::IndeterminateLength, &mut bytes)
            .unwrap();
        let mut parsed = bhttp::Message::async_read(futures::io::Cursor::new(bytes));
        let header = parsed.header().await.unwrap();
        let request = BHTTPRequest::from_bhttp(header, parsed).unwrap();
        let trailers = RequestTrailers::new(&request.headers, request.connection_fields).unwrap();
        let (reader, writer) = tokio::io::simplex(1024);
        let (trailer_tx, trailer_rx) = oneshot::channel();
        let body = StreamBody::new(ReaderStream::new(reader).map_ok(Frame::data))
            .with_trailers(async move { Some(trailer_rx.await.map_err(std::io::Error::other)) });
        let (relay, received) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            tokio::join!(
                forward_request_body(request.body, writer, trailers, trailer_tx),
                body.collect(),
            )
        })
        .await
        .expect("failed request body must terminate");
        let error = relay.unwrap_err();
        assert!(error.to_string().contains("not declared"), "{error:#}");
        // Dropping the failed relay must not turn a partial upload into clean EOF.
        assert!(received.is_err());
    }
}
