pub mod client;
pub mod gateway;
pub mod httpclient;
pub mod measurements;
pub mod ohttp;
pub mod query;
pub mod rego;
pub mod sigstore;

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use attestation_protocol::{
    modules::Modules,
    report::{CvmReport, manifest::PodManifest},
};
use reqwest::{Url, header::HeaderMap};
use serde::Serialize;

pub use client::{Client, builder::ClientBuilder};
pub use nvidia_attest;
pub use snp_attest;

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

#[cfg(feature = "debug")]
#[cfg(target_family = "wasm")]
#[wasm_bindgen(start)]
pub fn __prem_rs_start() {
    console_error_panic_hook::set_once();
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
#[derive(Clone, Debug, Serialize)]

pub struct AttestResult {
    #[serde(skip)]
    attested_url: Url,
    manifest: PodManifest,
    modules: Modules,
    headers: ResponseHeaders,
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl AttestResult {
    /// Returns the manifest as serde serialized data. This means that it will
    /// go through JSON representation first. You can expect this to preserve the
    /// same format as the JSON report inside the CVM.
    #[cfg(target_family = "wasm")]
    pub fn pod_report(&self) -> JsValue {
        serde_wasm_bindgen::to_value(&self.manifest)
            .expect("Failed serializing the manifest into a JsValue. This should not ever happen.")
    }

    /// Returns the Modules that the remote party attested.
    pub fn modules(&self) -> Modules {
        self.modules
    }

    /// Returns the response headers returned by the attestation request.
    pub fn headers(&self) -> ResponseHeaders {
        self.headers.clone()
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct ResponseHeaders(HeaderMap);

impl Serialize for ResponseHeaders {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let map: HashMap<_, _> = self
            .0
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str(), v)))
            .collect();

        map.serialize(serializer)
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl ResponseHeaders {
    pub fn get(&self, name: &str) -> Option<String> {
        self.0.get(name)?.to_str().ok().map(String::from)
    }

    pub fn keys(&self) -> Vec<String> {
        self.0.keys().map(|k| k.to_string()).collect()
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct AttestResponse {
    report: CvmReport,
    headers: ResponseHeaders,
}
