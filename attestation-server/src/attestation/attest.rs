use attestation_protocol::report::{CpuReport, GpuReport};
use libattest::ByteNonce;

pub trait CpuAttestation {
    fn attest(&mut self, nonce: &ByteNonce<64>) -> anyhow::Result<CpuReport>;
}

pub trait GpuAttestation {
    fn attest(&mut self, nonce: &ByteNonce<32>) -> anyhow::Result<GpuReport>;
}

/// Platforms can also lack a gpu attestation
/// but not a CPU attestation, which is why the NoGpu module exists
pub struct NoGpu;

impl GpuAttestation for NoGpu {
    fn attest(&mut self, _: &ByteNonce<32>) -> anyhow::Result<GpuReport> {
        Ok(GpuReport::Absent)
    }
}
