use std::str::FromStr;

use der::Decode;
use hex::ToHex;
use serde::{Deserialize, Serialize};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

pub type SVNs = [u8; 16];

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Fmspc(
    /// Six-byte platform identifier for family, model, stepping, platform type, and custom SKU.
    #[serde(with = "hex::serde")]
    pub [u8; 6],
);

impl From<[u8; 6]> for Fmspc {
    fn from(value: [u8; 6]) -> Self {
        Self(value)
    }
}

impl Fmspc {
    pub fn hex(&self) -> String {
        self.0.encode_hex()
    }
}

impl ToString for Fmspc {
    fn to_string(&self) -> String {
        self.hex()
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct PceId(#[serde(with = "hex::serde")] pub [u8; 2]);

#[repr(C, packed)]
#[derive(
    FromBytes, KnownLayout, IntoBytes, Immutable, Unaligned, Debug, Clone, Serialize, Deserialize,
)]
pub struct TdxQuoteHeader {
    /// DCAP quote format version; this parser supports version 4.
    pub version: u16,
    /// Quoting Enclave attestation key type; `2` denotes ECDSA P-256.
    pub attestation_type: u16,
    /// Trusted execution environment type; `0x81` denotes TDX.
    pub tee_type: u32,

    /// Reserved bytes specified as zero in the version 4 header.
    pub reserved: [u8; 4],

    /// UUID identifying the Quoting Enclave vendor.
    pub qe_vendor_id: [u8; 16],
    /// Vendor-defined header data; Intel uses the first 16 bytes for a platform identifier.
    pub user_data: [u8; 20],
}

#[derive(
    Serialize, Debug, FromBytes, Immutable, KnownLayout, IntoBytes, Clone, Copy, Deserialize,
)]
#[repr(transparent)]
#[serde(transparent)]
pub struct Sha384(
    /// Raw 48-byte SHA-384 measurement or digest.
    #[serde(with = "hex::serde")]
    [u8; 48],
);

impl Sha384 {
    /// Wraps raw digest bytes, e.g. a synthetic register value in a test.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 48]) -> Self {
        Self(bytes)
    }
}

pub type ReportData = [u8; 64];

#[repr(C, packed)]
#[derive(
    FromBytes, KnownLayout, Immutable, Unaligned, Debug, IntoBytes, Clone, Serialize, Deserialize,
)]
pub struct TdxQuoteBody {
    /// Security version bytes for the TDX trusted computing base (TCB).
    pub tee_tcb_svn: SVNs,
    /// SHA-384 measurement of the TDX module.
    pub mrseam: Sha384,
    /// TDX module signer measurement; zero for the Intel TDX module.
    pub mrsignerseam: Sha384,
    /// SEAM module attributes, reserved as zero for the Intel TDX module.
    pub seamsttributes: [u8; 8],
    /// Trust domain attribute flags, including whether debug mode is enabled.
    pub tdattributes: [u8; 8],
    /// Mask of extended CPU state features enabled for the trust domain.
    pub xfam: [u8; 8],
    /// SHA-384 measurement of the trust domain's initial build.
    pub mrtd: Sha384,
    /// Software-defined ID for non-owner configuration, such as the guest OS or runtime.
    #[serde(with = "hex::serde")]
    pub mrconfigid: [u8; 48],
    /// Software-defined ID for the trust domain's owner.
    #[serde(with = "hex::serde")]
    pub mrowner: [u8; 48],
    /// Software-defined ID for the owner's configuration, such as workload settings.
    #[serde(with = "hex::serde")]
    pub mrownerconfig: [u8; 48],
    /// Four runtime measurement registers, in order from RTMR0 through RTMR3.
    pub rtmr: [Sha384; 4],
    /// Guest-supplied data covered by the quote signature, such as a nonce or binding digest.
    #[serde(with = "hex::serde")]
    pub report_data: ReportData,
}

#[repr(C, packed)]
#[derive(FromBytes, Immutable, KnownLayout, Unaligned, Debug, Clone, IntoBytes)]
pub struct EnclaveReport {
    /// Raw CPU security version bytes recorded in the SGX enclave report.
    pub cpu_svn: SVNs,
    /// Mask of extended features enabled in the enclave's State Save Area.
    pub miscselect: [u8; 4],
    /// Reserved bytes following `MISCSELECT` in the DCAP report layout.
    pub reserved: [u8; 28],
    /// SGX enclave flags and extended-state attributes.
    pub attributes: [u8; 16],
    /// SHA-256 measurement of the enclave's initial code and data.
    pub mrenclave: [u8; 32],
    /// Reserved bytes between `MRENCLAVE` and `MRSIGNER`.
    pub _1_reserved: [u8; 32],
    /// SHA-256 measurement of the enclave's signing key.
    pub mrsigner: [u8; 32],
    /// Reserved bytes preceding the enclave product ID.
    pub _2_reserved: [u8; 96],
    /// Product ID assigned by the enclave author.
    pub isv_prod_id: u16,
    /// Security version number assigned by the enclave author.
    pub isv_svn: u16,
    /// Reserved bytes preceding `REPORTDATA`.
    pub _3_reserved: [u8; 60],
    /// For a QE report, the first 32 bytes bind the attestation key and QE authentication data.
    pub report_data: [u8; 64],
}
