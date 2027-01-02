use axum::http::StatusCode;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, BrowserError>;

#[derive(Debug, Error)]
pub enum BrowserError {
    #[error("invalid URL: {0}")]
    InvalidUrl(String),

    #[error("HTTP request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("no active page loaded in session")]
    NoActivePage,

    #[error("element ref not found: {0}")]
    ElementNotFound(String),

    #[error("invalid action on element {ref_id}: {reason}")]
    InvalidAction { ref_id: String, reason: String },

    #[error("session not found: {0}")]
    SessionNotFound(String),

    #[error("security violation: {0}")]
    SecurityViolation(String),

    #[error("secret not found: {0}")]
    SecretNotFound(String),

    #[error("secret expired: {0}")]
    SecretExpired(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("vault error: {0}")]
    Vault(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("navigation failed: {0}")]
    Navigation(String),

    #[error("service unavailable: {0}")]
    ServiceUnavailable(String),

    #[error("too many requests: {0}")]
    TooManyRequests(String),

    #[error("conflict: {0}")]
    Conflict(String),

    #[error("gone: {0}")]
    Gone(String),

    #[error("payload too large: {0}")]
    PayloadTooLarge(String),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("unsupported: {0}")]
    Unsupported(String),

    #[error("internal error: {0}")]
    Internal(String),
}

impl BrowserError {
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::InvalidUrl(_)
            | Self::NoActivePage
            | Self::InvalidAction { .. }
            | Self::InvalidArgument(_)
            | Self::Unsupported(_) => StatusCode::BAD_REQUEST,
            Self::ElementNotFound(_) | Self::SessionNotFound(_) | Self::SecretNotFound(_) => {
                StatusCode::NOT_FOUND
            }
            Self::SecurityViolation(_) | Self::SecretExpired(_) | Self::Forbidden(_) => {
                StatusCode::FORBIDDEN
            }
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Gone(_) => StatusCode::GONE,
            Self::PayloadTooLarge(_) => StatusCode::PAYLOAD_TOO_LARGE,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::Http(_) | Self::Navigation(_) => StatusCode::BAD_GATEWAY,
            Self::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            Self::Vault(_) | Self::Config(_) | Self::Internal(_) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        }
    }
}
