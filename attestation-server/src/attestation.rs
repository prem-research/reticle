use std::sync::Arc;

use anyhow::Context;
use attestation_protocol::{
    bind::Bind,
    modules::Modules,
    report::{CvmReport, manifest::PodManifest},
};
use axum::{
    Json, Router,
    extract::{Query, State},
    response::{IntoResponse, Response},
    routing::get,
};
use libattest::ByteNonce;
use serde::Deserialize;
use tokio::sync::Mutex;

use crate::{
    attestation::attest::{CpuAttestation, GpuAttestation},
    response::ApiJsonResult,
};

pub mod attest;
pub mod azure;
pub mod nvidia;
pub mod sev;
pub mod tdx;

pub struct AttestationState {
    pub modules: Modules,
    pub manifest: PodManifest,
    /// The attestation modules, CPU and GPU,
    /// behind a shared mutex. These attestation functions are
    /// blocking and are better possibly called inside a tokio
    /// blocking context
    pub cpu: Mutex<Box<dyn CpuAttestation + Send + Sync>>,
    pub gpu: Mutex<Box<dyn GpuAttestation + Send + Sync>>,
}

pub fn router(state: AttestationState) -> Router {
    Router::new()
        .route("/attestation/modules", get(get_modules))
        .route("/attestation/attest", get(attest))
        .with_state(Arc::new(state))
}

/// modules route
///
/// This is kind of deprecated and expected to be removed as
/// there's no need anymore to query the server for attestation
/// modules separately from attestation
async fn get_modules(State(state): State<Arc<AttestationState>>) -> Json<Modules> {
    Json(state.modules)
}

#[derive(Deserialize)]
pub struct AttestQuery {
    #[serde(deserialize_with = "crate::nonce::deserialize_nonce")]
    nonce: ByteNonce<64>,
}

pub async fn attest(
    State(state): State<Arc<AttestationState>>,
    query: Query<AttestQuery>,
) -> Response {
    create_report(state, query.0.nonce).await.into_response()
}

async fn create_report(
    state: Arc<AttestationState>,
    nonce: ByteNonce<64>,
) -> ApiJsonResult<CvmReport> {
    let report = tokio::task::spawn_blocking(move || -> anyhow::Result<CvmReport> {
        let cpu_nonde: ByteNonce<64> = state.manifest.bind(&nonce);
        let cpu = state.cpu.blocking_lock().attest(&cpu_nonde)?;

        let gpu_nonce: ByteNonce<32> = cpu.bind(&nonce);
        let gpu = state.gpu.blocking_lock().attest(&gpu_nonce)?;

        Ok(CvmReport {
            manifest: state.manifest.clone(),
            cpu,
            gpu,
        })
    })
    .await
    .context("The attestation task panicked")??;

    Ok(report.into())
}
