use azure_attest::AzureQuote;
use serde::{Deserialize, Serialize};
use serde_with::base64::Base64;
use serde_with::serde_as;
use snp_attest::SevQuote;

pub mod manifest;

use crate::bind::sealed::Bindable;
use crate::report::manifest::PodManifest;

#[serde_as]
#[derive(Serialize, Deserialize)]
pub enum CpuReport {
    /// AMD Sev-Snp
    Sev(Box<SevQuote>),
    /// Intel TDX
    Tdx(#[serde_as(as = "Base64")] Vec<u8>),
    /// Hyper-V
    Azr(Box<AzureQuote>),
    /// Debug-only evidence containing the bound nonce, without a signature.
    /// This must never be trusted as hardware attestation.
    Mock(#[serde_as(as = "Base64")] Vec<u8>),
}

impl Bindable for CpuReport {}

#[serde_as]
#[derive(Serialize, Deserialize)]
pub enum GpuReport {
    Absent,
    Nvidia(String),
    /// Debug-only evidence containing the bound nonce, without a signature.
    /// This must never be trusted as hardware attestation.
    Mock(#[serde_as(as = "Base64")] Vec<u8>),
}

#[derive(Serialize, Deserialize)]
pub struct CvmReport {
    // everything else to be defined.
    pub manifest: PodManifest,
    pub cpu: CpuReport,
    pub gpu: GpuReport,
}

libattest::define_nonce_type!(pub CvmNonce, 64);

#[cfg(test)]
mod tests {
    use super::*;

    /// CPU mock evidence must retain its explicit tag and all 64 nonce bytes
    /// across the JSON/base64 boundary. Nonuniform bytes detect reordering.
    #[test]
    fn mock_cpu_report_round_trips_as_base64() {
        let bytes: Vec<u8> = (0..64).collect();
        let report = CpuReport::Mock(bytes.clone());
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "Mock": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+Pw=="
            })
        );
        let CpuReport::Mock(nonce) = serde_json::from_value::<CpuReport>(json).unwrap() else {
            panic!("expected mock CPU evidence");
        };
        assert_eq!(nonce, bytes);
    }

    /// GPU mock evidence has a separate serde implementation and a 32-byte
    /// nonce; verify its tag, base64 padding, and byte order independently.
    #[test]
    fn mock_gpu_report_round_trips_as_base64() {
        let bytes: Vec<u8> = (0..32).collect();
        let report = GpuReport::Mock(bytes.clone());
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "Mock": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" })
        );
        let GpuReport::Mock(nonce) = serde_json::from_value::<GpuReport>(json).unwrap() else {
            panic!("expected mock GPU evidence");
        };
        assert_eq!(nonce, bytes);
    }

    /// Adding the GPU base64 adapter must not change existing GPU JSON.
    /// Keep a representative CPU Postcard encoding stable as well: those
    /// serialized bytes feed the GPU nonce binding on server and client.
    #[test]
    fn existing_report_formats_are_unchanged() {
        assert_eq!(
            serde_json::to_string(&GpuReport::Absent).unwrap(),
            r#""Absent""#
        );
        assert_eq!(
            serde_json::to_string(&GpuReport::Nvidia("token".into())).unwrap(),
            r#"{"Nvidia":"token"}"#
        );
        assert_eq!(
            postcard::to_allocvec(&CpuReport::Tdx(vec![1, 2, 3])).unwrap(),
            [1, 4, b'A', b'Q', b'I', b'D']
        );
    }
}
