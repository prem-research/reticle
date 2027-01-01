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
pub mod mock;
#[cfg(target_arch = "x86_64")]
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

#[cfg(test)]
mod tests {
    use attestation_protocol::{
        modules::{CpuModule, GpuModule, ModulesBuilder},
        report::{CpuReport, GpuReport, manifest::PodKey},
    };
    use axum::{
        body::{Body, to_bytes},
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use super::{
        mock::{MockCpu, MockGpu},
        *,
    };

    /// Supply real OHTTP key material but synthetic manifest metadata and mock
    /// providers, so HTTP tests need neither device access nor PodVM files.
    fn mock_state() -> AttestationState {
        let ohttp_server = crate::ohttp::generate_key_server();
        AttestationState {
            modules: ModulesBuilder::new()
                .with_cpu(CpuModule::Mock)
                .with_gpu(Some(GpuModule::Mock))
                .build()
                .unwrap(),
            manifest: PodManifest {
                podvm_version: "test-version".into(),
                init_data: attestation_protocol::report::manifest::InitData { gpus: 1 },
                workload_id: "test-workload".into(),
                ohttp_key_config: Some(PodKey {
                    key_config: ohttp_server.config().clone(),
                }),
            },
            cpu: Mutex::new(Box::new(MockCpu {})),
            gpu: Mutex::new(Box::new(MockGpu {})),
        }
    }

    async fn get(app: &Router, uri: &str) -> Response {
        let request = Request::builder().uri(uri).body(Body::empty()).unwrap();
        app.clone().oneshot(request).await.unwrap()
    }

    async fn assert_mock_bindings(app: &Router, manifest: &PodManifest, bytes: &[u8; 64]) {
        let nonce = ByteNonce::from(bytes);
        let uri = format!("/attestation/attest?nonce={}", nonce.to_hex());
        let response = get(app, &uri).await;
        assert_eq!(response.status(), StatusCode::OK);

        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        let report: CvmReport = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            serde_json::to_value(&report.manifest).unwrap(),
            serde_json::to_value(manifest).unwrap()
        );

        let expected_cpu: ByteNonce<64> = manifest.bind(&nonce);
        let CpuReport::Mock(cpu_nonce) = &report.cpu else {
            panic!("expected mock CPU evidence");
        };
        assert_eq!(cpu_nonce.as_slice(), &expected_cpu[..]);

        let expected_gpu: ByteNonce<32> = report.cpu.bind(&nonce);
        let GpuReport::Mock(gpu_nonce) = report.gpu else {
            panic!("expected mock GPU evidence");
        };
        assert_eq!(gpu_nonce.as_slice(), &expected_gpu[..]);
    }

    /// Discovery must identify both providers as mocks rather than advertising
    /// a real platform. Pin the public JSON shape and deserialize it as a client.
    #[tokio::test]
    async fn mock_modules_are_advertised() {
        let app = router(mock_state());
        let response = get(&app, "/attestation/modules").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({ "cpu": "Mock", "gpu": "Mock" })
        );
        let modules: Modules = serde_json::from_slice(&body).unwrap();
        assert_eq!(modules.cpu(), CpuModule::Mock);
        assert_eq!(modules.gpu(), Some(GpuModule::Mock));
    }

    /// Exercise both providers through the HTTP handler and blocking task.
    /// For two client nonces against the same manifest/key, verify that CPU
    /// evidence contains manifest.bind(nonce), GPU evidence contains
    /// cpu.bind(nonce), and the manifest is returned intact.
    #[tokio::test]
    async fn mock_reports_preserve_manifest_and_nonce_bindings() {
        let state = mock_state();
        let manifest = state.manifest.clone();
        let app = router(state);

        assert_mock_bindings(&app, &manifest, &[0; 64]).await;
        assert_mock_bindings(&app, &manifest, &[42; 64]).await;
    }

    /// Mock providers must not bypass the normal nonce extractor: missing,
    /// malformed, and wrong-length inputs still fail before report generation.
    #[tokio::test]
    async fn mock_attestation_still_rejects_invalid_nonces() {
        let app = router(mock_state());
        let missing = get(&app, "/attestation/attest").await;
        let malformed = get(&app, "/attestation/attest?nonce=invalid!").await;
        let wrong_length = get(&app, "/attestation/attest?nonce=00").await;

        assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
        assert_eq!(malformed.status(), StatusCode::BAD_REQUEST);
        assert_eq!(wrong_length.status(), StatusCode::BAD_REQUEST);
    }
}
