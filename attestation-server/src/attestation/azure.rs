use std::{borrow::Cow, path::Path};

use anyhow::Context;
use attestation_protocol::report::CpuReport;
use azure_attest::{host::vtpm::AzureTpmCtx, nonce::AzureNonce};
use libattest::ByteNonce;

use crate::attestation::attest::CpuAttestation;

#[derive(Clone)]
pub struct TpmDevice {
    tpm_path: Cow<'static, Path>,
}

impl TpmDevice {
    const TPM_PATH: &'static str = "/dev/tpm0";
    const TPMRM_PATH: &'static str = "/dev/tpmrm0";

    pub fn auto_detect() -> anyhow::Result<Self> {
        let tpm_path = Path::new(Self::TPM_PATH);
        let tpmrm_path = Path::new(Self::TPMRM_PATH);

        let tpm_path = if tpmrm_path.exists() {
            tpmrm_path.into()
        } else if tpm_path.exists() {
            tpm_path.into()
        } else {
            anyhow::bail!("Could not find a tpm device at /dev/tpm0 or /dev/tpmrm0");
        };

        Ok(Self { tpm_path })
    }

    pub fn create_context(&self) -> anyhow::Result<AzureTpmCtx> {
        let ctx = AzureTpmCtx::with_device(&self.tpm_path)?;
        Ok(ctx)
    }
}

impl CpuAttestation for TpmDevice {
    fn attest(&mut self, nonce: &ByteNonce<64>) -> anyhow::Result<CpuReport> {
        let nonce = AzureNonce::from(nonce.clamp::<32>());
        let tpm = self
            .create_context()
            .context("failed to open Azure TPM context")?;
        let quote = azure_attest::host::azure_attest(tpm, &nonce)
            .context("failed to generate Azure attestation")?;

        Ok(CpuReport::Azr(Box::new(quote)))
    }
}
