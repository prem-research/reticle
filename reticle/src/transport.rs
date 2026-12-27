use std::{error::Error, io};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, Error)]
#[serde(rename_all = "snake_case")]
pub enum TransportErrorKind {
    #[error("connection failed")]
    Connection,
    #[error("request timed out")]
    Timeout,
    #[error("request cancelled")]
    Cancelled,
    #[error("response interrupted")]
    Interrupted,
    #[error("network request failed")]
    Network,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportPhase {
    Request,
    Response,
}

/// A request-phase failure does not establish whether the server received the request.
#[derive(Clone, Copy, Debug, Serialize, Error)]
#[error("{kind}")]
pub struct TransportError {
    #[serde(rename = "transport")]
    pub kind: TransportErrorKind,
    pub phase: TransportPhase,
}

impl TransportError {
    pub(crate) fn new(kind: TransportErrorKind, phase: TransportPhase) -> Self {
        Self { kind, phase }
    }

    #[cfg(target_family = "wasm")]
    pub(crate) fn from_fetch(value: wasm_bindgen::JsValue, phase: TransportPhase) -> Self {
        let kind = serde_wasm_bindgen::from_value(value).unwrap_or(match phase {
            TransportPhase::Request => TransportErrorKind::Network,
            TransportPhase::Response => TransportErrorKind::Interrupted,
        });
        Self::new(kind, phase)
    }

    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn from_reqwest(error: &reqwest::Error, phase: TransportPhase) -> Self {
        let kind = if error.is_timeout() {
            TransportErrorKind::Timeout
        } else if error.is_connect() {
            TransportErrorKind::Connection
        } else if phase == TransportPhase::Response {
            TransportErrorKind::Interrupted
        } else {
            TransportErrorKind::Network
        };
        Self::new(kind, phase)
    }

    pub(crate) fn into_io(self) -> io::Error {
        let kind = match self.kind {
            TransportErrorKind::Timeout => io::ErrorKind::TimedOut,
            TransportErrorKind::Cancelled => io::ErrorKind::ConnectionAborted,
            _ => io::ErrorKind::Other,
        };
        io::Error::new(kind, self)
    }

    pub(crate) fn from_io(error: &io::Error) -> Option<Self> {
        error.get_ref()?.downcast_ref::<Self>().copied()
    }

    /// Recover a transport failure from a native response body read.
    pub fn from_source(mut error: &(dyn Error + 'static)) -> Option<Self> {
        loop {
            if let Some(failure) = error.downcast_ref::<Self>() {
                return Some(*failure);
            }
            if let Some(failure) = error.downcast_ref::<io::Error>().and_then(Self::from_io) {
                return Some(failure);
            }
            error = error.source()?;
        }
    }
}

#[cfg(target_family = "wasm")]
impl From<TransportError> for wasm_bindgen::JsValue {
    fn from(error: TransportError) -> Self {
        serde_wasm_bindgen::to_value(&error).expect("transport errors contain only scalars")
    }
}
