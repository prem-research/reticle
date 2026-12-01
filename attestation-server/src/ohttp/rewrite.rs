use std::collections::HashSet;

use super::{normalize_origin, parse_origin};
use anyhow::Context;
use axum::{
    body::Body,
    http::{Uri, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};
use bhttp::{ControlData, Mode, stream::AsyncMessage};

use futures::TryStreamExt;
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use reqwest::{
    Method, Url,
    header::{CONNECTION, HeaderMap, HeaderName, HeaderValue},
    redirect::Policy,
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt, SimplexStream, WriteHalf},
    sync::oneshot,
};
use tokio_util::{
    compat::{FuturesAsyncReadCompatExt, FuturesAsyncWriteCompatExt},
    io::ReaderStream,
};

const STRIPPED_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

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

    pub fn path(&self) -> &Uri {
        &self.to
    }
}

pub struct ProxyClient {
    client: reqwest::Client,
}

impl ProxyClient {
    pub fn new() -> Self {
        let client = reqwest::ClientBuilder::new()
            .redirect(Policy::limited(0))
            .build()
            .unwrap();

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

pub fn encrypted_response<W>(
    response: reqwest::Response,
    encrypt: impl FnOnce(WriteHalf<SimplexStream>) -> W,
) -> Response
where
    W: futures::io::AsyncWrite + Send + Unpin + 'static,
{
    let (reader, writer) = tokio::io::simplex(64 * 1024);
    let mut encrypter = encrypt(writer).compat_write();

    tokio::spawn(async move {
        let res = async move {
            pipe_http_to_bhttp(response, &mut encrypter).await?;
            encrypter.shutdown().await?;

            Ok::<(), anyhow::Error>(())
        };

        if let Err(error) = res.await {
            log::error!("Pipe closed unexpectedly: {error:#?}");
        }
    });

    (
        [(CONTENT_TYPE, "message/ohttp-chunked-res")],
        Body::from_stream(ReaderStream::new(reader)),
    )
        .into_response()
}

async fn pipe_http_to_bhttp<A: AsyncWrite + Unpin>(
    response: reqwest::Response,
    writer: &mut A,
) -> anyhow::Result<()> {
    let mut headers = response.headers().clone();
    let connection_fields = strip_proxy_headers(&mut headers)?;
    let mut header = vec![3]; // Indeterminate-length BHTTP response.
    let status = bhttp::StatusCode::try_from(response.status().as_u16())?;
    ControlData::Response(status).write_bhttp(&mut header)?;
    field_section(&headers).write_bhttp(Mode::IndeterminateLength, &mut header)?;
    writer.write_all(&header).await?;

    let response: axum::http::Response<reqwest::Body> = response.into();
    let mut body = response.into_body();
    let mut trailers = None;
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        let chunk = match frame.into_data() {
            Ok(chunk) => {
                anyhow::ensure!(trailers.is_none(), "backend sent data after trailers");
                chunk
            }
            Err(frame) => {
                if let Ok(fields) = frame.into_trailers() {
                    anyhow::ensure!(trailers.is_none(), "backend sent multiple trailer sections");
                    validate_trailers(&fields, &connection_fields)?;
                    trailers = Some(fields);
                }
                continue;
            }
        };
        if chunk.is_empty() {
            continue;
        }

        let mut size_header_buffer = [0u8; 8];
        let chunk_size = chunk.len();

        let size = write_bhttp_varint(chunk_size as u64, &mut size_header_buffer);

        writer.write_all(&size_header_buffer[..size]).await?;
        writer.write_all(&chunk).await?;
        writer.flush().await?;
    }

    // End the content, then serialize the separate BHTTP trailer section.
    let mut ending = vec![0];
    field_section(&trailers.unwrap_or_default())
        .write_bhttp(Mode::IndeterminateLength, &mut ending)?;
    writer.write_all(&ending).await?;
    writer.flush().await?;

    Ok(())
}

const MAX_TRAILER_BYTES: usize = 64 * 1024;

fn validate_trailer_name(name: &HeaderName) -> anyhow::Result<()> {
    anyhow::ensure!(
        !STRIPPED_HEADERS.contains(&name.as_str())
            && !matches!(
                name.as_str(),
                "trailer"
                    | "authorization"
                    | "cache-control"
                    | "content-encoding"
                    | "content-range"
                    | "content-type"
                    | "max-forwards"
                    | "set-cookie"
            ),
        "forbidden trailer field: {name}"
    );
    Ok(())
}

fn header_names(headers: &HeaderMap, field: HeaderName) -> anyhow::Result<HashSet<HeaderName>> {
    let mut names = HashSet::new();
    for value in headers.get_all(field) {
        for name in value
            .to_str()?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            names.insert(HeaderName::from_bytes(name.as_bytes())?);
        }
    }
    Ok(names)
}

/// Strip hop-specific headers, retaining their names for trailer validation.
fn strip_proxy_headers(headers: &mut HeaderMap) -> anyhow::Result<HashSet<HeaderName>> {
    let connection_fields = header_names(headers, CONNECTION)?;
    for name in &connection_fields {
        headers.remove(name);
    }
    for name in STRIPPED_HEADERS {
        headers.remove(*name);
    }
    Ok(connection_fields)
}

fn field_section(headers: &HeaderMap) -> bhttp::FieldSection {
    let mut fields = bhttp::FieldSection::default();
    for (name, value) in headers {
        fields.put(name.as_str(), value.as_bytes());
    }
    fields
}

// Repeated trailer fields have list semantics (RFC 9110, section 6.5.2).
// Hyper's HTTP/1 encoder inserts values into a map, losing earlier entries,
// so combine them before handing the frame to the transport.
fn combine_trailer_values(trailers: &HeaderMap) -> anyhow::Result<HeaderMap> {
    let mut combined = HeaderMap::new();
    for name in trailers.keys() {
        let mut bytes = Vec::new();
        for (index, value) in trailers.get_all(name).iter().enumerate() {
            if index != 0 {
                bytes.extend_from_slice(b", ");
            }
            bytes.extend_from_slice(value.as_bytes());
        }
        combined.insert(name.clone(), HeaderValue::from_bytes(&bytes)?);
    }
    Ok(combined)
}

fn validate_trailers(
    trailers: &HeaderMap,
    connection_fields: &HashSet<HeaderName>,
) -> anyhow::Result<()> {
    let mut bytes = 0usize;
    for (name, value) in trailers {
        validate_trailer_name(name)?;
        anyhow::ensure!(
            !connection_fields.contains(name),
            "connection-specific trailer: {name}"
        );
        bytes = bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len());
        anyhow::ensure!(bytes <= MAX_TRAILER_BYTES, "trailers exceed 64 KiB");
    }
    Ok(())
}

// BHTTP uses QUIC variable-length integers.
fn write_bhttp_varint(n: u64, out: &mut [u8]) -> usize {
    debug_assert!(out.len() >= 8);

    let (tagged, width) = match n {
        0..=63 => (n, 1),
        64..=16383 => (n | (1u64 << 14), 2),
        16384..=1073741823 => (n | (2u64 << 30), 4),
        1073741824..=4_611_686_018_427_387_903 => (n | (3u64 << 62), 8),
        _ => panic!("how did we get here?"),
    };

    out[..width].copy_from_slice(&tagged.to_be_bytes()[8 - width..]);
    width
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Bytes;

    fn response(frames: Vec<Result<Frame<Bytes>, std::io::Error>>) -> reqwest::Response {
        axum::http::Response::new(reqwest::Body::wrap(StreamBody::new(futures::stream::iter(
            frames,
        ))))
        .into()
    }

    #[tokio::test]
    async fn rejects_invalid_response_trailers_and_body_errors() {
        let mut forbidden = HeaderMap::new();
        forbidden.insert("content-length", HeaderValue::from_static("10"));
        let mut oversized = HeaderMap::new();
        oversized.insert(
            "x-checksum",
            HeaderValue::from_bytes(&vec![b'a'; MAX_TRAILER_BYTES]).unwrap(),
        );
        for frames in [
            vec![Ok(Frame::trailers(forbidden))],
            vec![Ok(Frame::trailers(oversized))],
            vec![
                Ok(Frame::trailers(HeaderMap::new())),
                Ok(Frame::data(Bytes::from_static(b"late"))),
            ],
            vec![Err(std::io::Error::other("backend disconnected"))],
        ] {
            let mut encoded = Vec::new();
            assert!(
                pipe_http_to_bhttp(response(frames), &mut encoded)
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn preserves_duplicate_response_trailers() {
        let mut trailers = HeaderMap::new();
        trailers.append("x-checksum", HeaderValue::from_static("first"));
        trailers.append("x-checksum", HeaderValue::from_static("second"));
        let mut encoded = Vec::new();
        pipe_http_to_bhttp(response(vec![Ok(Frame::trailers(trailers))]), &mut encoded)
            .await
            .unwrap();
        let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(encoded)).unwrap();
        let values: Vec<_> = message
            .trailer()
            .iter()
            .map(|field| field.value())
            .collect();
        assert_eq!(values, [b"first".as_slice(), b"second".as_slice()]);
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
