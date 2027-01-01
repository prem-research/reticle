use attestation_protocol::report::{CpuReport, GpuReport};
use libattest::ByteNonce;

use super::attest::{CpuAttestation, GpuAttestation};

/// Echoes the bound CPU nonce without producing trusted evidence.
pub struct MockCpu {}

impl CpuAttestation for MockCpu {
    fn attest(&mut self, nonce: &ByteNonce<64>) -> anyhow::Result<CpuReport> {
        Ok(CpuReport::Mock(nonce.to_vec()))
    }
}

/// Echoes the bound GPU nonce without producing trusted evidence.
pub struct MockGpu {}

impl GpuAttestation for MockGpu {
    fn attest(&mut self, nonce: &ByteNonce<32>) -> anyhow::Result<GpuReport> {
        Ok(GpuReport::Mock(nonce.to_vec()))
    }
}
