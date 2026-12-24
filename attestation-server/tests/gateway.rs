use std::{sync::Arc, time::Duration};

use attestation_protocol::report::manifest::{InitData, PodKey, PodManifest};
use attestation_server::ohttp;
use axum::{
    Router,
    body::Body,
    extract::{Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, header},
    middleware::{self, Next},
    routing::{get, post},
};
use reqwest::{Method, StatusCode, Url};
use reticle::ohttp::AttestedHttp;
use tokio::{net::TcpListener, sync::Notify};

const TIMEOUT: Duration = Duration::from_secs(15);
const FIRST_LEN: usize = 128 * 1024;
const LAST_LEN: usize = 96 * 1024;

struct Server {
    url: Url,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn launch(app: Router) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Server {
        url: Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap(),
        task,
    }
}

async fn echo(
    Path(path): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
    headers: HeaderMap,
    body: String,
) -> (StatusCode, String) {
    assert_eq!(headers["x-gateway-id"], "outer-id");
    assert_eq!(headers[header::AUTHORIZATION], "Bearer backend");
    assert!(!headers.contains_key("x-gateway-only"));
    (
        StatusCode::ACCEPTED,
        format!("{path}?{}\n{body}", query["query"]),
    )
}

async fn stream(State(release): State<Arc<Notify>>) -> Body {
    let chunks = futures::stream::unfold(0, move |step| {
        let release = release.clone();
        async move {
            let bytes = match step {
                0 => vec![b'a'; FIRST_LEN],
                1 => {
                    release.notified().await;
                    vec![b'b'; LAST_LEN]
                }
                _ => return None,
            };
            Some((Ok::<_, std::io::Error>(bytes), step + 1))
        }
    });
    Body::from_stream(chunks)
}

async fn setup(gateway_headers: HeaderMap) -> (Server, Server, AttestedHttp) {
    let backend = launch(
        Router::new()
            .route("/upstream/{*path}", post(echo))
            .route("/upstream/stream", get(stream))
            .route("/release", post(release))
            .with_state(Arc::new(Notify::new())),
    )
    .await;
    let proxy: ohttp::ReverseProxyConfig = serde_json::from_value(serde_json::json!({
        "routes": [{"path": "/api", "forward_to": backend.url.join("upstream").unwrap()}],
        "headers": {"request": ["x-gateway-id"]},
    }))
    .unwrap();
    let key_server = ohttp::generate_key_server();
    let manifest = PodManifest {
        podvm_version: "test".into(),
        init_data: InitData { gpus: 0 },
        workload_id: "mock-backend".into(),
        ohttp_key_config: Some(PodKey {
            key_config: key_server.config().clone(),
        }),
    };
    let gateway = launch(
        ohttp::router(ohttp::GatewayState {
            reverse_proxy: proxy.build().unwrap(),
            server: key_server,
            manifest,
            raw_key_endpoint: true,
        })
        .layer(middleware::from_fn(
            |request: Request, next: Next| async move {
                if request.method() == Method::POST {
                    let headers = request.headers();
                    assert_eq!(headers[header::CONTENT_TYPE], "message/ohttp-chunked-req");
                    assert_eq!(headers[header::ACCEPT], "message/ohttp-chunked-res");
                    if headers.contains_key("x-gateway-id") {
                        assert_eq!(headers[header::AUTHORIZATION], "Bearer gateway");
                        assert_eq!(headers["x-gateway-only"], "visible at gateway");
                    }
                }
                next.run(request).await
            },
        )),
    )
    .await;

    let key = reqwest::Client::new()
        .get(gateway.url.join("gateway/key_config").unwrap())
        .timeout(TIMEOUT)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Option<PodKey>>()
        .await
        .unwrap()
        .expect("gateway must expose its public key");
    let client = AttestedHttp::new_insecure_with_gateway_headers(
        gateway.url.join("gateway").unwrap(),
        &key,
        gateway_headers,
    )
    .unwrap();
    (backend, gateway, client)
}

#[tokio::test]
async fn forwards_requests_to_mock_backend() {
    tokio::time::timeout(TIMEOUT, async {
        let mut headers = HeaderMap::new();
        headers.insert("x-gateway-id", HeaderValue::from_static("outer-id"));
        headers.insert(
            "x-gateway-only",
            HeaderValue::from_static("visible at gateway"),
        );
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Bearer gateway"),
        );
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        headers.insert(header::ACCEPT, HeaderValue::from_static("text/plain"));
        let (_backend, _gateway, client) = setup(headers).await;
        for body in ["first request", "second request"] {
            // This host must never be contacted: only the configured backend is used.
            let request = client
                .request(
                    Method::POST,
                    Url::parse("http://unused.invalid/api/nested/echo?query=hello%20world")
                        .unwrap(),
                )
                .header(header::AUTHORIZATION, "Bearer backend")
                .body(body)
                .build()
                .unwrap();
            let response = client.make_request(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::ACCEPTED);
            assert_eq!(
                response.headers()["content-type"],
                "text/plain; charset=utf-8"
            );
            assert_eq!(
                response.text().await.unwrap(),
                format!("nested/echo?hello world\n{body}")
            );
        }
    })
    .await
    .expect("gateway request timed out");
}

#[tokio::test]
async fn streams_response_before_backend_finishes() {
    tokio::time::timeout(TIMEOUT, async {
        let (backend, _gateway, client) = setup(HeaderMap::new()).await;
        let mut response = client
            .request(
                Method::GET,
                Url::parse("http://unused.invalid/api/stream").unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        // The backend cannot finish until the client has received the whole prefix.
        // Buffering the full response anywhere in the tunnel deadlocks this test.
        let mut first = Vec::new();
        while first.len() < FIRST_LEN {
            first.extend_from_slice(&response.chunk().await.unwrap().expect("early EOF"));
        }
        assert_eq!(first, vec![b'a'; FIRST_LEN]);

        // Notify the backend through a separate mock-only endpoint.
        reqwest::Client::new()
            .post(backend.url.join("release").unwrap())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            vec![b'b'; LAST_LEN]
        );
    })
    .await
    .expect("response was buffered instead of streamed");
}

async fn release(State(release): State<Arc<Notify>>) {
    release.notify_one();
}

// Exercise trailers independently of the Reticle client, which currently drops them.
#[tokio::test]
async fn forwards_ohttp_trailers() {
    use futures::io::{AsyncReadExt, AsyncWriteExt};
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};

    async fn trailers(headers: HeaderMap, body: Body) -> axum::response::Response {
        assert_eq!(headers["x-request-id"], "outer-id");
        assert!(!headers.contains_key("x-not-forwarded"));
        let collected = body.collect().await.unwrap();
        let trailers = collected.trailers().unwrap().clone();
        assert_eq!(trailers["x-checksum"], "request-checksum, second-checksum");
        let bytes = collected.to_bytes();
        let mut response_trailers = HeaderMap::new();
        response_trailers.append("x-checksum", "response-checksum, second".parse().unwrap());
        response_trailers.insert("x-private", "private".parse().unwrap());
        let frames = futures::stream::iter([
            Ok::<_, std::io::Error>(Frame::data(bytes)),
            Ok(Frame::trailers(response_trailers)),
        ]);
        axum::http::Response::builder()
            .header("trailer", "x-checksum, x-private")
            .header("x-response-id", "public-id")
            .header("x-private", "private")
            .body(Body::new(StreamBody::new(frames)))
            .unwrap()
    }

    tokio::time::timeout(TIMEOUT, async {
        let backend = launch(Router::new().route("/", post(trailers))).await;
        let proxy: ohttp::ReverseProxyConfig = serde_json::from_value(serde_json::json!({
            "routes": [{"path": "/", "forward_to": backend.url}],
            "headers": {
                "request": ["x-request-id"],
                "response": ["x-response-id"],
                "response_trailers": ["x-checksum"]
            }
        }))
        .unwrap();
        let server = ohttp::generate_key_server();
        let config = server.config().clone();
        let gateway = launch(ohttp::router(ohttp::GatewayState {
            reverse_proxy: proxy.build().unwrap(),
            server,
            manifest: PodManifest {
                podvm_version: "test".into(),
                init_data: InitData { gpus: 0 },
                workload_id: "trailers".into(),
                ohttp_key_config: None,
            },
            raw_key_endpoint: false,
        }))
        .await;
        for (content, http2, conflict) in [
            (b"hello".as_slice(), false, false),
            (b"".as_slice(), false, false),
            (b"hello".as_slice(), true, false),
            (b"".as_slice(), true, false),
            (b"".as_slice(), false, true),
        ] {
            let mut message = bhttp::Message::request(
                b"POST".to_vec(),
                b"http".to_vec(),
                b"unused.invalid".to_vec(),
                b"/".to_vec(),
            );
            message.put_header("trailer", "x-checksum");
            if conflict {
                message.put_header("x-request-id", "outer-id");
            }
            message.put_trailer("x-checksum", "request-checksum");
            message.put_trailer("x-checksum", "second-checksum");
            message.write_content(content);
            let mut plaintext = Vec::new();
            message
                .write_bhttp(bhttp::Mode::IndeterminateLength, &mut plaintext)
                .unwrap();
            let mut ciphertext = Vec::new();
            let mut encryptor = ::ohttp::ClientRequest::from_config(&mut config.clone())
                .unwrap()
                .encapsulate_stream(&mut ciphertext)
                .unwrap();
            encryptor.write_all(&plaintext).await.unwrap();
            encryptor.close().await.unwrap();
            // Response keys are independent of the request output buffer.
            let (response_tx, response_rx) = futures::channel::oneshot::channel::<Vec<u8>>();
            use futures::TryStreamExt;
            let input =
                futures::stream::once(async { response_rx.await.map_err(std::io::Error::other) })
                    .into_async_read();
            let mut decryptor = encryptor.response(Box::pin(input)).unwrap();
            drop(encryptor);
            let builder = reqwest::Client::builder();
            let client = if http2 {
                builder.http2_prior_knowledge()
            } else {
                builder.http1_only()
            }
            .build()
            .unwrap();
            let response = client
                .post(gateway.url.join("gateway").unwrap())
                .header("te", "trailers")
                .header("x-request-id", "outer-id")
                .header("x-not-forwarded", "secret")
                .body(ciphertext)
                .send()
                .await
                .unwrap();
            if conflict {
                assert_eq!(response.status(), StatusCode::BAD_REQUEST);
                continue;
            }
            let response = response.error_for_status().unwrap();
            assert_eq!(
                response.version(),
                if http2 {
                    axum::http::Version::HTTP_2
                } else {
                    axum::http::Version::HTTP_11
                }
            );
            assert_eq!(response.headers()["x-response-id"], "public-id");
            assert_eq!(
                response.headers()["content-type"],
                "message/ohttp-chunked-res"
            );
            assert!(!response.headers().contains_key("x-private"));
            let response: axum::http::Response<reqwest::Body> = response.into();
            let collected = response.into_body().collect().await.unwrap();
            let outer_trailers = collected.trailers().unwrap();
            assert_eq!(outer_trailers["x-checksum"], "response-checksum, second");
            assert!(!outer_trailers.contains_key("x-private"));
            response_tx.send(collected.to_bytes().to_vec()).unwrap();
            let mut decoded = Vec::new();
            decryptor.read_to_end(&mut decoded).await.unwrap();
            let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(decoded)).unwrap();
            assert_eq!(message.content(), content);
            let fields: Vec<_> = message.trailer().iter().collect();
            assert_eq!(fields.len(), 2);
            assert_eq!(fields[0].name(), b"x-checksum");
            assert_eq!(fields[0].value(), b"response-checksum, second");
            assert_eq!(fields[1].name(), b"x-private");
        }
    })
    .await
    .expect("trailer forwarding timed out");
}
