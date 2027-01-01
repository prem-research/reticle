use anyhow::Context;
use attestation_protocol::report::CpuReport;
use configfs_tsm::QuoteGenerationError;
use libattest::ByteNonce;

use crate::attestation::attest::CpuAttestation;

pub struct TdxProvider;

impl TdxProvider {
    pub fn create_tdx_quote(&self, input: [u8; 64]) -> Result<Vec<u8>, QuoteGenerationError> {
        configfs_tsm::create_tdx_quote(input)
    }
}

impl CpuAttestation for TdxProvider {
    fn attest(&mut self, nonce: &ByteNonce<64>) -> anyhow::Result<CpuReport> {
        let quote = self
            .create_tdx_quote(**nonce)
            .context("failed to generate TDX quote")?;

        Ok(CpuReport::Tdx(quote))
    }
}
