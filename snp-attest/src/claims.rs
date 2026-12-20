use serde::Serialize;
use sev::firmware::guest::{AttestationReport, GuestPolicy};

#[derive(Debug, Serialize)]
pub struct GuestPolicyClaims {
    pub abi_minor: u64,
    pub abi_major: u64,
    pub smt_allowed: bool,
    pub migrate_ma_allowed: bool,
    pub debug_allowed: bool,
    pub single_socket_required: bool,
    pub cxl_allowed: bool,
    pub mem_aes_256_xts: bool,
    pub rapl_dis: bool,
    pub ciphertext_hiding: bool,
    pub page_swap_disabled: bool,
}

impl From<&GuestPolicy> for GuestPolicyClaims {
    fn from(p: &GuestPolicy) -> Self {
        Self {
            abi_minor: p.abi_minor(),
            abi_major: p.abi_major(),
            smt_allowed: p.smt_allowed(),
            migrate_ma_allowed: p.migrate_ma_allowed(),
            debug_allowed: p.debug_allowed(),
            single_socket_required: p.single_socket_required(),
            cxl_allowed: p.cxl_allowed(),
            mem_aes_256_xts: p.mem_aes_256_xts(),
            rapl_dis: p.rapl_dis(),
            ciphertext_hiding: p.ciphertext_hiding(),
            page_swap_disabled: p.page_swap_disabled(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SevClaims {
    pub version: u32,
    pub policy: GuestPolicyClaims,
    pub vmpl: u32,
    #[serde(with = "hex::serde")]
    pub measurement: [u8; 48],
    #[serde(with = "hex::serde")]
    pub host_data: [u8; 32],

    pub cpuid_fam_id: u8,
    pub cpuid_mod_id: u8,
    pub cpuid_step: u8,
    pub launch_mit_vector: Option<u64>,
    pub current_mit_vector: Option<u64>,

    /// EPYC generation derived from cpuid ("Milan", "Genoa", "Turin", ...),
    /// used by policies to select per-generation TCB floors.
    pub generation: String,

    /// TCB used to derive the VCEK that signed this report.
    pub reported_tcb: sev::firmware::host::TcbVersion,
    pub current_tcb: sev::firmware::host::TcbVersion,
    /// `current_tcb` at the time the guest was launched.
    pub launch_tcb: sev::firmware::host::TcbVersion,
}

impl SevClaims {
    pub fn from_attestation_report(report: &AttestationReport) -> Option<Self> {
        let generation =
            sev::Generation::identify_cpu(report.cpuid_fam_id?, report.cpuid_mod_id?).ok()?;

        Some(Self {
            generation: generation.titlecase(),
            version: report.version,
            policy: GuestPolicyClaims::from(&report.policy),
            vmpl: report.vmpl,
            cpuid_fam_id: report.cpuid_fam_id?,
            cpuid_mod_id: report.cpuid_mod_id?,
            cpuid_step: report.cpuid_step?,
            launch_mit_vector: report.launch_mit_vector,
            current_mit_vector: report.current_mit_vector,
            measurement: report.measurement,
            host_data: report.host_data,
            reported_tcb: report.reported_tcb,
            current_tcb: report.current_tcb,
            launch_tcb: report.launch_tcb,
        })
    }
}
