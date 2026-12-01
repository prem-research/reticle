//! Shared HTTP field sanitization, selection, and trailer validation.

use axum::http::{HeaderMap, HeaderName, HeaderValue, header::CONNECTION};
use std::collections::HashSet;

const STRIPPED_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

pub(super) const MAX_TRAILER_BYTES: usize = 64 * 1024;

pub(in crate::ohttp) fn validate_forwarded_name(
    name: &HeaderName,
    trailers: bool,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        !STRIPPED_HEADERS.contains(&name.as_str())
            && !matches!(
                name.as_str(),
                "content-type" | "content-encoding" | "content-range" | "trailer"
            ),
        "transport or envelope header cannot be forwarded: {name}"
    );
    if trailers {
        validate_trailer_name(name)?;
    }
    Ok(())
}

pub(super) fn validate_trailer_name(name: &HeaderName) -> anyhow::Result<()> {
    anyhow::ensure!(
        !STRIPPED_HEADERS.contains(&name.as_str())
            && !matches!(
                name.as_str(),
                "trailer"
                    | "authorization"
                    | "cache-control"
                    | "content-encoding"
                    | "content-range"
                    | "content-type"
                    | "max-forwards"
                    | "set-cookie"
            ),
        "forbidden trailer field: {name}"
    );
    Ok(())
}

pub(super) fn header_names(
    headers: &HeaderMap,
    field: HeaderName,
) -> anyhow::Result<HashSet<HeaderName>> {
    let mut names = HashSet::new();
    for value in headers.get_all(field) {
        for name in value
            .to_str()?
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            names.insert(HeaderName::from_bytes(name.as_bytes())?);
        }
    }
    Ok(names)
}

/// Strip hop-specific headers, retaining their names for trailer validation.
pub(super) fn strip_proxy_headers(headers: &mut HeaderMap) -> anyhow::Result<HashSet<HeaderName>> {
    let connection_fields = header_names(headers, CONNECTION)?;
    for name in &connection_fields {
        headers.remove(name);
    }
    for name in STRIPPED_HEADERS {
        headers.remove(*name);
    }
    Ok(connection_fields)
}

pub(super) fn field_section(headers: &HeaderMap) -> bhttp::FieldSection {
    let mut fields = bhttp::FieldSection::default();
    for (name, value) in headers {
        fields.put(name.as_str(), value.as_bytes());
    }
    fields
}

// Repeated trailer fields have list semantics (RFC 9110, section 6.5.2).
// Hyper's HTTP/1 encoder inserts values into a map, losing earlier entries,
// so combine them before handing the frame to the transport.
pub(super) fn combine_trailer_values(trailers: &HeaderMap) -> anyhow::Result<HeaderMap> {
    let mut combined = HeaderMap::new();
    for name in trailers.keys() {
        let mut bytes = Vec::new();
        for (index, value) in trailers.get_all(name).iter().enumerate() {
            if index != 0 {
                bytes.extend_from_slice(b", ");
            }
            bytes.extend_from_slice(value.as_bytes());
        }
        combined.insert(name.clone(), HeaderValue::from_bytes(&bytes)?);
    }
    Ok(combined)
}

pub(super) fn validate_trailers(
    trailers: &HeaderMap,
    connection_fields: &HashSet<HeaderName>,
) -> anyhow::Result<()> {
    let mut bytes = 0usize;
    for (name, value) in trailers {
        validate_trailer_name(name)?;
        anyhow::ensure!(
            !connection_fields.contains(name),
            "connection-specific trailer: {name}"
        );
        bytes = bytes
            .saturating_add(name.as_str().len())
            .saturating_add(value.as_bytes().len());
        anyhow::ensure!(bytes <= MAX_TRAILER_BYTES, "trailers exceed 64 KiB");
    }
    Ok(())
}

/// Copy every value for each selected field, preserving duplicate values.
pub(super) fn select_headers(headers: &HeaderMap, names: &[HeaderName]) -> HeaderMap {
    let mut selected = HeaderMap::new();
    for name in names {
        for value in headers.get_all(name) {
            selected.append(name.clone(), value.clone());
        }
    }
    selected
}
