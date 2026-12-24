//! Stream backend HTTP frames into an indeterminate-length BHTTP response.

use axum::http::HeaderMap;
use bhttp::{ControlData, Mode};
use http_body_util::BodyExt;
use tokio::io::{AsyncWrite, AsyncWriteExt};

use super::headers::{field_section, strip_proxy_headers, validate_trailers};

pub(super) async fn pipe_http_to_bhttp<A: AsyncWrite + Unpin>(
    response: reqwest::Response,
    writer: &mut A,
) -> anyhow::Result<HeaderMap> {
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
    let trailers = trailers.unwrap_or_default();
    field_section(&trailers).write_bhttp(Mode::IndeterminateLength, &mut ending)?;
    writer.write_all(&ending).await?;
    writer.flush().await?;

    Ok(trailers)
}

// BHTTP uses QUIC variable-length integers.
fn write_bhttp_varint(n: u64, out: &mut [u8; 8]) -> usize {
    let (tagged, width) = match n {
        0..=63 => (n, 1),
        64..=16383 => (n | (1u64 << 14), 2),
        16384..=1073741823 => (n | (2u64 << 30), 4),
        1073741824..=4_611_686_018_427_387_903 => (n | (3u64 << 62), 8),
        _ => panic!("BHTTP variable-length integer exceeds 62 bits"),
    };

    out[..width].copy_from_slice(&tagged.to_be_bytes()[8 - width..]);
    width
}

#[cfg(test)]
mod tests {
    use super::super::headers::MAX_TRAILER_BYTES;
    use super::*;
    use axum::{body::Bytes, http::HeaderValue};
    use http_body::Frame;
    use http_body_util::StreamBody;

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
}
