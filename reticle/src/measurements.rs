pub mod url;

pub use attestation_protocol::measurements::*;
use libattest::AttestationError;

use crate::{httpclient::SafeHttp, sigstore::SigstoreVerifier};

#[async_trait::async_trait(?Send)]
pub trait MeasurementsProvider {
    async fn fetch_measurements(
        &self,
        client: &SafeHttp,
        sigstore: &SigstoreVerifier,
    ) -> Result<Measurements, AttestationError>;
}
