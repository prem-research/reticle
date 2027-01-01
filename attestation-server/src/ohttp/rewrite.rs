//! Streaming translation between backend HTTP and encrypted BHTTP messages.

mod codec;
mod headers;
mod request;
mod response;

pub(super) use headers::validate_forwarded_name;
pub use request::{BHTTPRequest, ProxyClient};
pub use response::encrypted_response;
