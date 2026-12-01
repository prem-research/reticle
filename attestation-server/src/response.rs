use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

#[derive(Serialize)]
pub struct ErrorInner {
    failed: bool,
    error: String,
}

pub struct ApiError(Json<ErrorInner>);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (StatusCode::INTERNAL_SERVER_ERROR, self.0).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        let inner = ErrorInner {
            failed: true,
            error: value.to_string(),
        };

        ApiError(inner.into())
    }
}

pub fn ok<T>(ok: T) -> ApiJsonResult<T> {
    ApiJsonResult::Ok(Json(ok))
}

pub type ApiJsonResult<T> = Result<Json<T>, ApiError>;
pub type ApiResult<T> = Result<T, ApiError>;
