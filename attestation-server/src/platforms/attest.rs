use anyhow::Context;
use attestation_protocol::modules::Modules;
use attestation_protocol::{
    bind::Bind,
    report::{CpuReport, CvmReport, GpuReport, manifest::PodManifest},
};
use attestation_server::response::ApiJsonResult;
use axum::{
    Json, Router,
    extract::{Query, State, rejection::QueryRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use azure_attest::AzureQuote;
use libattest::ByteNonce;
use nvat::{AttestationBuilder, SdkHandle, nonce::NvatNonce};
use serde::Deserialize;
use sev::firmware::guest::Firmware;
use snp_attest::SevQuote;
use std::sync::Arc;

use crate::{
    nonce::NonceParam,
    platforms::{azure::TpmDevice, sev::SharedFirmware, tdx::TdxProvider},
};

pub enum CpuAttestation {
    Azure(TpmDevice),
    Tdx(TdxProvider),
    Sev(SharedFirmware),
}

pub struct AttestationState {
    pub modules: Modules,
    pub manifest: PodManifest,
    pub cpu: CpuAttestation,
    pub gpu: Option<SdkHandle>,
}

pub fn router(state: AttestationState) -> Router {
    Router::new()
        .route("/attestation/modules", get(get_modules))
        .route("/attestation/modules/", get(get_modules))
        .route("/attestation/attest", get(attest))
        .route("/attestation/attest/", get(attest))
        .with_state(Arc::new(state))
}

async fn get_modules(State(state): State<Arc<AttestationState>>) -> Json<Modules> {
    Json(state.modules)
}

#[derive(Deserialize)]
pub struct AttestQuery {
    nonce: NonceParam<ByteNonce<64>, 64>,
}

fn attest_tpm(tpm: &TpmDevice, nonce: ByteNonce<32>) -> anyhow::Result<AzureQuote> {
    let tpm = tpm.create_context()?;
    azure_attest::host::azure_attest(tpm, &(nonce.into()))
}

fn attest_tdx(tdx: &TdxProvider, nonce: ByteNonce<64>) -> anyhow::Result<Vec<u8>> {
    tdx.create_tdx_quote(*nonce.as_ref())
        .context("could not generate tdx quote")
}

fn attest_sev(sev: &mut Firmware, nonce: ByteNonce<64>) -> anyhow::Result<Vec<u8>> {
    sev.get_report(None, Some(*nonce), None)
        .context("error sourcing the report")
}

fn attest_gpu(sdk: &SdkHandle, nonce: ByteNonce<32>) -> anyhow::Result<String> {
    // TEMPORARY FIX FOR BAD NVIDIA APIS
    let nonce = hex::encode(&nonce[..]);
    let nonce = NvatNonce::from_hex(sdk, &nonce)
        .context("internal nvat error when converting the nonce")?;

    let result = AttestationBuilder::new(sdk)
        .context("cannot create attestation context")?
        .gpu()
        .verifier_remote()
        .build()
        .attest_device(&nonce)
        .context("cannot complete attestation process")?;

    Ok(result
        .detached_eat
        .as_str()
        .context("attestation contains bad string data")?
        .to_string())
}

pub async fn attest(
    State(state): State<Arc<AttestationState>>,
    query: Result<Query<AttestQuery>, QueryRejection>,
) -> Response {
    // Preserve the API's 422 status for missing or malformed nonce parameters.
    let Query(AttestQuery {
        nonce: NonceParam(nonce),
    }) = match query {
        Ok(query) => query,
        Err(error) => return (StatusCode::UNPROCESSABLE_ENTITY, error.body_text()).into_response(),
    };
    create_report(&state, nonce).await.into_response()
}

async fn create_report(state: &AttestationState, nonce: ByteNonce<64>) -> ApiJsonResult<CvmReport> {
    let manifest = &state.manifest;
    let cpu_report = match &state.cpu {
        CpuAttestation::Azure(tpm) => {
            let nonce = manifest.bind(&nonce);
            attest_tpm(tpm, nonce).map(Box::new).map(CpuReport::Azr)?
        }
        CpuAttestation::Tdx(tdx) => {
            let nonce: ByteNonce<64> = manifest.bind(&nonce);
            attest_tdx(tdx, nonce).map(CpuReport::Tdx)?
        }
        CpuAttestation::Sev(state) => {
            let nonce = manifest.bind(&nonce);
            let mut sev = state.lock().await;
            let attestation = attest_sev(&mut sev, nonce)?;

            SevQuote::new(&attestation)
                .map(Box::new)
                .map(CpuReport::Sev)
                .map_err(anyhow::Error::from)?
        }
    };

    let gpu_report = match &state.gpu {
        None => GpuReport::Absent,
        Some(sdk) => {
            let nonce = cpu_report.bind(nonce);
            attest_gpu(sdk, nonce).map(GpuReport::Nvidia)?
        }
    };

    let report = CvmReport {
        manifest: PodManifest::clone(manifest),
        cpu: cpu_report,
        gpu: gpu_report,
    };

    Ok(report.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use attestation_protocol::modules::{CpuModule, ModulesBuilder};
    use axum::{
        body::Body,
        http::{Request, Uri},
    };
    use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
    use tower::ServiceExt;

    #[test]
    fn nonce_query_accepts_hex_and_unpadded_base64url() {
        let nonce = [0xfb; 64];
        for encoded in [hex::encode(nonce), BASE64_URL_SAFE_NO_PAD.encode(nonce)] {
            let uri: Uri = format!("/attestation/attest?nonce={encoded}")
                .parse()
                .unwrap();
            let Query(query) = Query::<AttestQuery>::try_from_uri(&uri).unwrap();
            assert_eq!(&query.nonce.0[..], &nonce);
        }
        // A 64-byte base64url value made only of hex characters is decoded as hex first.
        let ambiguous = format!("{}aA", "aa".repeat(42));
        assert_eq!(BASE64_URL_SAFE_NO_PAD.decode(&ambiguous).unwrap().len(), 64);
        let uri: Uri = format!("/attestation/attest?nonce={ambiguous}")
            .parse()
            .unwrap();
        assert!(Query::<AttestQuery>::try_from_uri(&uri).is_err());
    }

    #[tokio::test]
    async fn invalid_nonce_queries_return_422_before_attesting() {
        let app = router(AttestationState {
            modules: ModulesBuilder::new()
                .with_cpu(CpuModule::Tdx)
                .build()
                .unwrap(),
            manifest: PodManifest {
                podvm_version: "test".into(),
                workload_id: "test".into(),
                ohttp_key_config: None,
            },
            cpu: CpuAttestation::Tdx(TdxProvider),
            gpu: None,
        });
        for query in ["", "?nonce=", "?nonce=00", "?nonce=!!!"] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/attestation/attest{query}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        }
    }
}
