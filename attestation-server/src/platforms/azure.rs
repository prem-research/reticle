use std::{
    borrow::Cow,
    path::{Path, PathBuf},
};

use azure_attest::host::vtpm::AzureTpmCtx;

#[derive(Clone)]
pub struct TpmDevice {
    tpm_path: Cow<'static, Path>,
}

impl TpmDevice {
    const TPM_PATH: &'static str = "/dev/tpm0";
    const TPMRM_PATH: &'static str = "/dev/tpmrm0";

    #[allow(dead_code)]
    pub fn with_path(device: impl Into<PathBuf>) -> Self {
        Self {
            tpm_path: device.into().into(),
        }
    }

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
}

impl TpmDevice {
    pub fn create_context(&self) -> anyhow::Result<AzureTpmCtx> {
        let ctx = AzureTpmCtx::with_device(&self.tpm_path)?;
        Ok(ctx)
    }
}
