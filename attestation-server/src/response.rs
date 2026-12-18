use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

pub type ApiJsonResult<T> = Result<Json<T>, ApiError>;
pub type ApiResult<T> = Result<T, ApiError>;

#[macro_export]
macro_rules! bail {
    ($code: expr, $inner:tt) => {{
        use $crate::response::ApiErrorExt as _;
        let error = Err(ApiError::from(anyhow::anyhow!($inner)));
        return error.with_code($code);
    }};
}

#[derive(Serialize)]
pub struct ErrorInner {
    /// this is always true, indicates in the json response
    /// whether this is an error
    failed: bool,
    /// the text content of the error
    error: String,
}

pub struct ApiError {
    status_code: StatusCode,
    body: Json<ErrorInner>,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status_code, self.body).into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        let inner = ErrorInner {
            failed: true,
            error: value.to_string(),
        };

        ApiError {
            body: inner.into(),
            status_code: StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

pub fn ok<T>(ok: T) -> ApiJsonResult<T> {
    ApiJsonResult::Ok(Json(ok))
}

/// Extensions on ApiError types
pub trait ApiErrorExt {
    /// Replaces the default error status code with a more
    /// appropriate one. 500 is the default.
    fn with_code(self, status_code: StatusCode) -> Self;
}

impl<T> ApiErrorExt for Result<T, ApiError> {
    fn with_code(self, status_code: StatusCode) -> Self {
        self.map_err(|err| ApiError { status_code, ..err })
    }
}
