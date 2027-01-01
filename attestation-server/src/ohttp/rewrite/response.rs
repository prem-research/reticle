//! Wrap streamed ciphertext in an HTTP response with selected public fields.

use axum::{
    body::Body,
    http::{
        HeaderName, HeaderValue,
        header::{CONTENT_TYPE, TRAILER},
    },
    response::{IntoResponse, Response},
};
use futures::{StreamExt, TryStreamExt};
use http_body::Frame;
use http_body_util::StreamBody;
use tokio::{
    io::{AsyncWriteExt, DuplexStream, WriteHalf},
    sync::oneshot,
};
use tokio_util::{compat::FuturesAsyncWriteCompatExt, io::ReaderStream};

use super::{
    codec::pipe_http_to_bhttp,
    headers::{combine_trailer_values, select_headers, strip_proxy_headers},
};
use crate::ohttp::HeaderPolicy;

/// Encrypt the backend response while exposing only the configured HTTP fields.
///
/// Outer trailers are emitted after encryption succeeds. Dropping the response
/// body cancels the backend relay.
pub fn encrypted_response<W>(
    response: reqwest::Response,
    policy: &HeaderPolicy,
    encrypt: impl FnOnce(WriteHalf<DuplexStream>) -> W,
) -> anyhow::Result<Response>
where
    W: futures::io::AsyncWrite + Send + Unpin + 'static,
{
    let mut headers = response.headers().clone();
    strip_proxy_headers(&mut headers)?;
    let mut outer = select_headers(&headers, &policy.response);
    outer.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("message/ohttp-chunked-res"),
    );
    let trailer_names = policy.response_trailers.clone();
    if !trailer_names.is_empty() {
        outer.insert(
            TRAILER,
            HeaderValue::from_str(
                &trailer_names
                    .iter()
                    .map(HeaderName::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            )?,
        );
    }
    // DuplexStream closes on drop, including failure and cancellation paths.
    let (reader, writer) = tokio::io::duplex(64 * 1024);
    let (_, writer) = tokio::io::split(writer);
    let mut encrypter = encrypt(writer).compat_write();
    let (mut completion_tx, completion_rx) = oneshot::channel();
    tokio::spawn(async move {
        let relay = async {
            let trailers = pipe_http_to_bhttp(response, &mut encrypter).await?;
            encrypter.shutdown().await?;
            let selected = select_headers(&trailers, &trailer_names);
            combine_trailer_values(&selected)
        };
        let result = tokio::select! {
            result = relay => result,
            _ = completion_tx.closed() => return,
        };
        drop(encrypter);
        if let Err(error) = &result {
            log::error!("Pipe closed unexpectedly: {error:#}");
        }
        let _ = completion_tx.send(result.map_err(std::io::Error::other));
    });
    let completion = futures::stream::once(async move {
        let trailers = completion_rx.await.map_err(std::io::Error::other)??;
        Ok::<_, std::io::Error>((!trailers.is_empty()).then(|| Frame::trailers(trailers)))
    })
    .filter_map(|result| async move { result.transpose() });
    let frames = ReaderStream::new(reader)
        .map_ok(Frame::data)
        .chain(completion);
    let mut response = Body::new(StreamBody::new(frames)).into_response();
    *response.headers_mut() = outer;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Bytes, http::HeaderMap};
    use http_body_util::BodyExt;

    fn response(frames: Vec<Result<Frame<Bytes>, std::io::Error>>) -> reqwest::Response {
        axum::http::Response::new(reqwest::Body::wrap(StreamBody::new(futures::stream::iter(
            frames,
        ))))
        .into()
    }

    #[tokio::test]
    async fn outer_body_reports_errors_and_terminates_without_trailers() {
        use tokio_util::compat::TokioAsyncWriteCompatExt;
        let policy = HeaderPolicy::default();
        let failed = response(vec![Err(std::io::Error::other("backend disconnected"))]);
        let outer = encrypted_response(failed, &policy, |writer| writer.compat_write()).unwrap();
        let collected = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            outer.into_body().collect(),
        )
        .await
        .unwrap();
        assert!(collected.is_err());
        let outer =
            encrypted_response(response(vec![]), &policy, |writer| writer.compat_write()).unwrap();
        let collected = outer.into_body().collect().await.unwrap();
        assert!(collected.trailers().is_none());
    }

    #[tokio::test]
    async fn outer_trailers_preserve_repeated_values() {
        use tokio_util::compat::TokioAsyncWriteCompatExt;
        let mut trailers = HeaderMap::new();
        trailers.append("x-usage", HeaderValue::from_static("one"));
        trailers.append("x-usage", HeaderValue::from_static("two"));
        let policy = HeaderPolicy {
            response_trailers: vec![HeaderName::from_static("x-usage")],
            ..Default::default()
        };
        let outer = encrypted_response(
            response(vec![Ok(Frame::trailers(trailers))]),
            &policy,
            |writer| writer.compat_write(),
        )
        .unwrap();
        let collected = outer.into_body().collect().await.unwrap();
        assert_eq!(collected.trailers().unwrap()["x-usage"], "one, two");
    }

    #[tokio::test]
    async fn failed_encryption_finalization_emits_body_error() {
        struct FailClose;
        impl futures::io::AsyncWrite for FailClose {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::task::Poll::Ready(Ok(buf.len()))
            }
            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Ok(()))
            }
            fn poll_close(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::task::Poll::Ready(Err(std::io::Error::other("encryption failed")))
            }
        }
        let mut trailers = HeaderMap::new();
        trailers.insert("x-usage", HeaderValue::from_static("one"));
        let policy = HeaderPolicy {
            response_trailers: vec![HeaderName::from_static("x-usage")],
            ..Default::default()
        };
        let outer = encrypted_response(
            response(vec![Ok(Frame::trailers(trailers))]),
            &policy,
            |_| FailClose,
        )
        .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            outer.into_body().collect(),
        )
        .await
        .unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn dropping_outer_body_cancels_pending_backend() {
        use tokio_util::compat::TokioAsyncWriteCompatExt;
        struct DropSignal(Option<oneshot::Sender<()>>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                let _ = self.0.take().unwrap().send(());
            }
        }
        let (tx, rx) = oneshot::channel();
        let guard = DropSignal(Some(tx));
        let stream = futures::stream::once(async move {
            let _guard = guard;
            futures::future::pending::<Result<Frame<axum::body::Bytes>, std::io::Error>>().await
        });
        let backend =
            axum::http::Response::new(reqwest::Body::wrap(StreamBody::new(stream))).into();
        let outer = encrypted_response(backend, &HeaderPolicy::default(), |writer| {
            writer.compat_write()
        })
        .unwrap();
        drop(outer);
        tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap();
    }
}
