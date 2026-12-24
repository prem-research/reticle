//! Exercises the per-generation TCB floors of the shipped SEV-SNP example
//! policy (`sev.tcb_floor_met`) applied to `reported_tcb` and `launch_tcb`.

use libattest::validation::{ValidationResult, Validator};
use serde_json::json;
use sev::firmware::host::TcbVersion;
use snp_attest::claims::{GuestPolicyClaims, SevClaims};

const POLICY: &str = include_str!("../examples/policies/sev.rego");

/// Genoa floor from the policy.
fn genoa_floor() -> TcbVersion {
    TcbVersion {
        fmc: None,
        bootloader: 9,
        tee: 0,
        snp: 23,
        microcode: 72,
    }
}

fn claims(generation: &str, reported_tcb: TcbVersion, launch_tcb: TcbVersion) -> SevClaims {
    SevClaims {
        version: 3,
        policy: GuestPolicyClaims {
            abi_minor: 0,
            abi_major: 1,
            smt_allowed: true,
            migrate_ma_allowed: false,
            debug_allowed: false,
            single_socket_required: false,
            cxl_allowed: false,
            mem_aes_256_xts: false,
            rapl_dis: false,
            ciphertext_hiding: false,
            page_swap_disabled: false,
        },
        vmpl: 1,
        measurement: [0; 48],
        host_data: [0; 32],
        cpuid_fam_id: 0x19,
        cpuid_mod_id: 0x11,
        cpuid_step: 1,
        launch_mit_vector: None,
        current_mit_vector: None,
        generation: generation.to_owned(),
        reported_tcb,
        current_tcb: reported_tcb,
        launch_tcb,
    }
}

/// `tcb_floor_met` has no default, so a failed floor is undefined and
/// surfaces as an evaluation error rather than `false`.
fn floor_met(claims: &SevClaims) -> bool {
    let validator = Validator::builder()
        .add_policy(POLICY)
        .build()
        .expect("shipped SEV policy should compile");

    matches!(
        validator.evaluate("sev.tcb_floor_met", &json!({ "claims": claims })),
        Ok(ValidationResult::Success)
    )
}

#[test]
fn accepts_tcb_at_floor() {
    assert!(floor_met(&claims("Genoa", genoa_floor(), genoa_floor())));
}

#[test]
fn accepts_tcb_above_floor() {
    let newer = TcbVersion {
        microcode: 0x72,
        ..genoa_floor()
    };
    assert!(floor_met(&claims("Genoa", newer, newer)));
}

#[test]
fn rejects_reported_tcb_below_floor() {
    for downgrade in [
        TcbVersion { bootloader: 8, ..genoa_floor() },
        TcbVersion { snp: 22, ..genoa_floor() },
        TcbVersion { microcode: 71, ..genoa_floor() },
    ] {
        assert!(!floor_met(&claims("Genoa", downgrade, genoa_floor())));
    }
}

#[test]
fn rejects_launch_tcb_below_floor() {
    let old = TcbVersion { snp: 22, ..genoa_floor() };
    assert!(!floor_met(&claims("Genoa", genoa_floor(), old)));
}

#[test]
fn compares_components_independently() {
    // A higher SNP SPL must not compensate for an older microcode.
    let mixed = TcbVersion {
        snp: 0xff,
        microcode: 0,
        ..genoa_floor()
    };
    assert!(!floor_met(&claims("Genoa", mixed, genoa_floor())));
}

#[test]
fn rejects_unknown_generation() {
    assert!(!floor_met(&claims("Venice", genoa_floor(), genoa_floor())));
}
