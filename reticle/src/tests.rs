use attestation_protocol::{
    bind::Bind,
    modules::{CpuModule, GpuModule},
    report::{CpuReport, CvmNonce, CvmReport, GpuReport, manifest::PodManifest},
};
use reqwest::header::HeaderMap;

use super::{AttestResponse, Client, ClientBuilder, ResponseHeaders};

fn mock_attestation() -> (AttestResponse, CvmNonce) {
    let nonce = CvmNonce::from([42; 64]);
    let manifest = PodManifest {
        podvm_version: "test-version".into(),
        init_data: attestation_protocol::report::manifest::InitData { gpus: 1 },
        workload_id: "test-workload".into(),
        ohttp_key_config: None,
    };
    let cpu = CpuReport::Mock(manifest.bind::<64>(&*nonce).to_vec());
    let gpu = GpuReport::Mock(cpu.bind::<32>(&*nonce).to_vec());
    let response = AttestResponse {
        report: CvmReport { manifest, cpu, gpu },
        headers: ResponseHeaders(HeaderMap::new()),
    };
    (response, nonce)
}

async fn client() -> Client {
    ClientBuilder::new("http://localhost:8000")
        .with_mock_attestation()
        .unsafe_client()
        .build()
        .await
        .unwrap()
}

#[tokio::test]
async fn skipping_policies_does_not_enable_mock_attestation() {
    let client = ClientBuilder::new("http://localhost:8000")
        .unsafe_client()
        .build()
        .await
        .unwrap();
    let reports = [
        (CpuReport::Mock(vec![]), GpuReport::Absent),
        (CpuReport::Tdx(vec![]), GpuReport::Mock(vec![])),
    ];
    for (cpu, gpu) in reports {
        let (mut response, nonce) = mock_attestation();
        response.report.cpu = cpu;
        response.report.gpu = gpu;

        let error = client
            .verify_attestation(response, nonce)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "mock attestation is not enabled");
    }
}

#[tokio::test]
async fn accepts_mock_attestation() {
    let (response, nonce) = mock_attestation();
    let result = client()
        .await
        .verify_attestation(response, nonce)
        .await
        .unwrap();

    assert_eq!(result.modules().cpu(), CpuModule::Mock);
    assert_eq!(result.modules().gpu(), Some(GpuModule::Mock));
    assert_eq!(result.manifest.workload_id, "test-workload");
}

#[tokio::test]
async fn rejects_mock_cpu_binding_mismatches() {
    let client = client().await;
    for evidence in [vec![0; 64], vec![0; 63], vec![0; 65]] {
        let (mut response, nonce) = mock_attestation();
        response.report.cpu = CpuReport::Mock(evidence);

        let error = client
            .verify_attestation(response, nonce)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "mock CPU nonce binding mismatch");
    }
}

#[tokio::test]
async fn rejects_mock_gpu_binding_mismatches() {
    let client = client().await;
    for evidence in [vec![0; 32], vec![0; 31], vec![0; 33]] {
        let (mut response, nonce) = mock_attestation();
        response.report.gpu = GpuReport::Mock(evidence);

        let error = client
            .verify_attestation(response, nonce)
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "mock GPU nonce binding mismatch");
    }
}
