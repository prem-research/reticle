use attestation_server::cors::cors;
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
    middleware,
    routing::{get, options},
};
use tower::ServiceExt;

fn app() -> Router {
    Router::new()
        .route("/attestation/modules", get(|| async { "modules" }))
        .route("/explicit", options(|| async { "explicit options" }))
        .layer(middleware::from_fn(cors))
}

#[tokio::test]
async fn preflights_support_gateway_and_attestation() {
    for (path, method, headers) in [
        ("/gateway/", "POST", "content-type"),
        ("/attestation/attest?nonce=00", "GET", "authorization"),
        ("/gateway/", "POST", "content-type, authorization"),
    ] {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri(path)
                    .header("Origin", "https://app.example")
                    .header("Access-Control-Request-Method", method)
                    .header("Access-Control-Request-Headers", headers)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(response.headers()["Access-Control-Allow-Origin"], "*");
        let header_values = |value: &str| {
            value
                .split(',')
                .map(|part| part.trim().to_ascii_lowercase())
                .collect::<std::collections::BTreeSet<_>>()
        };
        assert_eq!(
            header_values(
                response.headers()["Access-Control-Allow-Methods"]
                    .to_str()
                    .unwrap()
            ),
            header_values("GET, POST")
        );
        assert_eq!(
            header_values(
                response.headers()["Access-Control-Allow-Headers"]
                    .to_str()
                    .unwrap()
            ),
            header_values(headers)
        );
        assert!(
            !response
                .headers()
                .contains_key("Access-Control-Allow-Credentials")
        );
        assert!(
            to_bytes(response.into_body(), 1024)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn preflights_reject_disallowed_methods_and_headers() {
    for (method, headers) in [("DELETE", "content-type"), ("POST", "x-custom")] {
        let response = app()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/gateway/")
                    .header("Origin", "https://app.example")
                    .header("Access-Control-Request-Method", method)
                    .header("Access-Control-Request-Headers", headers)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            !response
                .headers()
                .contains_key("Access-Control-Allow-Origin")
        );
    }
}

#[tokio::test]
async fn cors_headers_cover_successes_and_errors() {
    for (path, status) in [
        ("/attestation/modules", StatusCode::OK),
        ("/missing", StatusCode::NOT_FOUND),
    ] {
        let response = app()
            .oneshot(
                Request::builder()
                    .uri(path)
                    .header("Origin", "https://app.example")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["Access-Control-Allow-Origin"], "*");
    }
}

#[tokio::test]
async fn ordinary_options_and_explicit_handlers_are_preserved() {
    let response = app()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/missing")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
    let response = app()
        .oneshot(
            Request::builder()
                .method("OPTIONS")
                .uri("/explicit")
                .header("Origin", "https://app.example")
                .header("Access-Control-Request-Method", "POST")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap(),
        "explicit options"
    );
}
