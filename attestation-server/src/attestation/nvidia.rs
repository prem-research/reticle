use anyhow::Context;
use attestation_protocol::report::GpuReport;
use libattest::ByteNonce;
use libattest::quote::QuoteVerifier;
use nvat::{AttestationBuilder, SdkHandle, nonce::NvatNonce};
use nvidia_attest::EATToken;
use nvidia_attest::keychain::KeyChain;
use nvidia_attest::nonce::NvidiaNonce;
use nvidia_attest::types::GpuClaims;
use nvidia_attest::verifier::NvidiaVerifier;
use nvml_wrapper::Nvml;

use crate::attestation::attest::GpuAttestation;

pub struct NvidiaProvider {
    handle: SdkHandle,
}

impl NvidiaProvider {
    pub fn new(handle: SdkHandle) -> Self {
        Self { handle }
    }
}

impl GpuAttestation for NvidiaProvider {
    fn attest(&mut self, nonce: &ByteNonce<32>) -> anyhow::Result<GpuReport> {
        let nonce = NvatNonce::from_hex(&self.handle, &nonce.to_hex())
            .context("failed to convert NVIDIA nonce")?;
        let result = AttestationBuilder::new(&self.handle)
            .context("failed to create NVIDIA attestation context")?
            .gpu()
            .verifier_remote()
            .build()
            .attest_device(&nonce)
            .context("failed to attest NVIDIA GPUs")?;
        let token = result
            .detached_eat
            .as_str()
            .context("invalid NVIDIA EAT string")?
            .to_owned();

        Ok(GpuReport::Nvidia(token))
    }
}

pub struct NvidiaInitializer {
    handle: SdkHandle,
    nvml: Nvml,
}

impl NvidiaInitializer {
    pub async fn initialize() -> anyhow::Result<SdkHandle> {
        let handle = SdkHandle::get_handle()?;
        let initializer = Self {
            handle,
            nvml: Nvml::init()?,
        };
        initializer.attest_and_init().await?;
        Ok(initializer.handle)
    }

    async fn attest_and_init(&self) -> anyhow::Result<()> {
        let keychain = KeyChain::fetch_keychain().await?;

        let nonce = NvidiaNonce::generate();
        let nvat_nonce = NvatNonce::from_hex(&self.handle, &nonce.to_hex())?;

        let attestation = AttestationBuilder::new(&self.handle)
            .context("cannot create attestation context")?
            .gpu()
            .verifier_remote()
            .build()
            .attest_device(&nvat_nonce)?;

        let quote = EATToken::parse(attestation.detached_eat.as_str()?)?;
        let claims = NvidiaVerifier::new(keychain).verify(&quote, &nonce)?;

        // we gather the device uuids from the claims of the attested gpus
        // so we don't accidentally turn on confidential computing for
        // gpus we didn't explicitly verify
        let attested_gpus: Vec<&GpuClaims> = claims.gpu_claims().values().collect();
        let available_gpus: Vec<nvml_wrapper::Device> = (0..self.nvml.device_count()?)
            .map(|idx| self.nvml.device_by_index(idx))
            .collect::<Result<_, _>>()?;

        if attested_gpus.len() != available_gpus.len() {
            let attested_gpus = attested_gpus.len();
            let available_gpus = available_gpus.len();

            anyhow::bail!(
                "there's a mismatch between the number of available gpus {available_gpus} on this machine and the attested number of gpus {attested_gpus}"
            );
        }

        let gpu = available_gpus
            .first()
            .context("No GPUs available in the system for confidential computing workloads")?;

        // nvml wrapper library is broken and calling this method
        // on the device enables it systemwide. It should be
        // self.nvml.set_confidential_compute_state(true);
        gpu.set_confidential_compute_state(true)?;

        Ok(())
    }
}
