use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

use crate::server::forward::ManageError;
use crate::server::store::StoreError;

/// Unified HTTP/JSON error type for management API handlers and extractors.
#[derive(Debug)]
pub struct WebError {
    pub status: StatusCode,
    pub code: &'static str,
    pub message: String,
}

impl WebError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "bad_request",
            message: message.into(),
        }
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "unauthorized",
            message: message.into(),
        }
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            code: "forbidden",
            message: message.into(),
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            code: "not_found",
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            code: "conflict",
            message: message.into(),
        }
    }

    pub fn too_many_requests(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            code: "rate_limited",
            message: message.into(),
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: message.into(),
        }
    }
}

impl IntoResponse for WebError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(serde_json::json!({
                "error": self.message,
                "code": self.code,
            })),
        )
            .into_response()
    }
}

impl From<StoreError> for WebError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::NotFound(msg) => Self::not_found(msg),
            StoreError::Conflict(msg) => Self::conflict(msg),
            StoreError::Io { .. } => Self::internal("storage filesystem operation failed"),
            other => Self::internal(other.to_string()),
        }
    }
}

impl From<ManageError> for WebError {
    fn from(err: ManageError) -> Self {
        match err {
            ManageError::Validation(msg) | ManageError::Policy(msg) => Self::bad_request(msg),
            ManageError::Conflict(msg) | ManageError::Bind(msg) => Self::conflict(msg),
            ManageError::NotFound(msg) => Self::not_found(msg),
            ManageError::Store(se) => Self::from(se),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_store_and_manage_errors_to_expected_status_codes() {
        assert_eq!(
            WebError::from(StoreError::NotFound("missing".into())).status,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            WebError::from(StoreError::Conflict("dup".into())).status,
            StatusCode::CONFLICT
        );
        let io = StoreError::Io {
            path: "/private/database".into(),
            source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        };
        let response = WebError::from(io);
        assert_eq!(response.status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!response.message.contains("/private/database"));
        assert_eq!(
            WebError::from(ManageError::Policy("denied".into())).status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            WebError::from(ManageError::Bind("in use".into())).status,
            StatusCode::CONFLICT
        );
    }
}
