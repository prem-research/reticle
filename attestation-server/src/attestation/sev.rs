use anyhow::Context;
use attestation_protocol::report::CpuReport;
use libattest::ByteNonce;
use sev::firmware::guest::Firmware;
use snp_attest::SevQuote;

use crate::attestation::attest::CpuAttestation;

impl CpuAttestation for Firmware {
    fn attest(&mut self, nonce: &ByteNonce<64>) -> anyhow::Result<CpuReport> {
        let bytes = self
            .get_report(None, Some(**nonce), None)
            .context("failed to obtain SEV-SNP report")?;
        let quote = SevQuote::new(&bytes)
            .map_err(anyhow::Error::from)
            .context("failed to parse SEV-SNP report")?;

        Ok(CpuReport::Sev(Box::new(quote)))
    }
}
