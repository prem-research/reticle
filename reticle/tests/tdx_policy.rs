//! Exercises the shipped TDX example policy against the processor-keyed
//! Trustbase catalog shape. `Client::attest_quote` serializes the same
//! `{manifest, claims}` input for the same `tdx.allow` query.

use std::collections::BTreeMap;

use attestation_protocol::{
    measurements::{
        HashAlgorithm, InitData as CatalogInitData, InitDataInner, Measurements, Release,
        RevokedWorkload, TdxMeasurements, TeeMeasurements, Workload,
    },
    report::manifest::{InitData, PodManifest},
};
use azure_attest::quote::claims::HardwareClaims;
use libattest::validation::{ValidationResult, Validator};
use serde::Serialize;
use serde_json::{json, to_value};
use tdx_attest::{
    dcap::types::{Sha384, TdxQuoteBody},
    verify::claims::TdxClaims,
};

const POLICY: &str = include_str!("../examples/policies/tdx.rego");
const PROCESSOR: &str = "granite-rapids-a06d1";

fn register(byte: u8) -> [u8; 48] {
    [byte; 48]
}

fn sha(byte: u8) -> Sha384 {
    Sha384::from_bytes(register(byte))
}

fn manifest() -> PodManifest {
    PodManifest {
        init_data: InitData { gpus: 0 },
        workload_id: "deepseek".to_owned(),
        podvm_version: "v0.3.19".to_owned(),
        ohttp_key_config: None,
    }
}

fn processor_keyed_catalog() -> Measurements {
    let tdx = BTreeMap::from([
        (
            PROCESSOR.to_owned(),
            TdxMeasurements {
                mr_td: register(0x10),
                rtmr_0: register(0x11),
                rtmr_1: register(0x12),
                rtmr_2: register(0x13),
            },
        ),
        (
            "sapphire-rapids-8a00f".to_owned(),
            TdxMeasurements {
                mr_td: register(0x20),
                rtmr_0: register(0x21),
                rtmr_1: register(0x22),
                rtmr_2: register(0x23),
            },
        ),
    ]);
    let workload = Workload {
        initdata: CatalogInitData {
            measurements: InitDataInner {
                algorithm: HashAlgorithm::Sha384,
                digest: vec![0x03; 48],
                path: format!("init-data/{}.toml", "04".repeat(32)),
                sha256: [0x02; 32],
                host_data: [0x05; 32],
                mr_config_id: register(0x01),
            },
            previous: None,
        },
        releases: BTreeMap::from([(
            "v0.3.19".to_owned(),
            TeeMeasurements {
                snp: None,
                tdx: Some(tdx),
            },
        )]),
    };

    Measurements {
        schema_version: 1,
        schema: "schemas/measurements.schema.json".to_owned(),
        release: Release {
            version: "v1.1.3".to_owned(),
            source_repository: "https://github.com/prem-research/trustbase".to_owned(),
            source_revision: [0x06; 20],
            previous: None,
        },
        workloads: BTreeMap::from([("deepseek".to_owned(), workload)]),
        revoked: Vec::new(),
    }
}

fn matching_claims(catalog: &Measurements) -> TdxQuoteBody {
    let initdata = &catalog.workloads["deepseek"].initdata.measurements;
    TdxQuoteBody {
        tee_tcb_svn: [7, 3, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        mrseam: sha(0),
        mrsignerseam: sha(0),
        seamattributes: [0; 8],
        tdattributes: [0; 8],
        xfam: [0; 8],
        mrtd: sha(0x20),
        mrconfigid: initdata.mr_config_id,
        mrowner: register(0),
        mrownerconfig: register(0),
        rtmr: [sha(0x21), sha(0x22), sha(0x23), sha(0x24)],
        report_data: [0; 64],
    }
}

fn with_collateral(body: &TdxQuoteBody) -> TdxClaims {
    let mut claims = to_value(body).expect("quote body should serialize");
    claims["qe_identity"] = json!({
        "id": "TD_QE",
        "version": 2,
        "issueDate": "2026-08-12T00:00:00Z",
        "nextUpdate": "2026-09-11T00:00:00Z",
        "tcbEvaluationDataNumber": 22,
        "miscselect": "00000000",
        "miscselectMask": "ffffffff",
        "attributes": "00".repeat(16),
        "attributesMask": "ff".repeat(16),
        "mrsigner": "01".repeat(32),
        "isvprodid": 2,
        "tcbLevels": [{
            "tcb": {"isvsvn": 8},
            "tcbDate": "2026-08-12T00:00:00Z",
            "tcbStatus": "UpToDate",
        }],
    });
    claims["tcb_info"] = json!({
        "id": "TDX",
        "version": 3,
        "issueDate": "2026-08-12T00:00:00Z",
        "nextUpdate": "2026-09-11T00:00:00Z",
        "fmspc": "50806f000000",
        "pceId": "0000",
        "tcbType": 0,
        "tcbEvaluationDataNumber": 23,
        "tcbLevels": [{
            "tcb": {
                "pcesvn": 1,
                "sgxtcbcomponents": vec![json!({"svn": 1}); 16],
                "tdxtcbcomponents": vec![json!({"svn": 1}); 16],
            },
            "tcbDate": "2026-08-12T00:00:00Z",
            "tcbStatus": "UpToDate",
        }],
    });
    serde_json::from_value(claims).expect("expanded TDX claims should deserialize")
}

fn evaluate(measurements: Measurements, claims: &impl Serialize) -> ValidationResult {
    // Keep the claims typed so Validator exercises the same Serde path as Client::attest_quote.
    #[derive(Serialize)]
    struct Input<C> {
        manifest: PodManifest,
        claims: C,
    }

    let validator = Validator::builder()
        .add_measurements(measurements)
        .expect("catalog should convert to Rego data")
        .add_policy(POLICY)
        .build()
        .expect("shipped TDX policy should compile");

    validator
        .evaluate(
            "tdx.allow",
            &Input {
                manifest: manifest(),
                claims,
            },
        )
        .expect("policy should evaluate")
}

#[test]
fn expanded_claims_preserve_legacy_quote_serialization() {
    let catalog = processor_keyed_catalog();
    let body = matching_claims(&catalog);
    let claims = with_collateral(&body);
    let mut serialized = to_value(&claims).expect("expanded TDX claims should serialize");

    assert_eq!(
        to_value(HardwareClaims::Tdx(Box::new(claims))).expect("Azure TDX claims should serialize"),
        json!({"type": "Tdx", "report": &serialized}),
    );

    let legacy_fields = serialized
        .as_object_mut()
        .expect("claims should be an object");
    let qe_identity = legacy_fields
        .remove("qe_identity")
        .expect("QE identity should be present");
    let tcb_info = legacy_fields
        .remove("tcb_info")
        .expect("TCB Info should be present");
    assert_eq!(qe_identity["tcbEvaluationDataNumber"], 22);
    assert_eq!(tcb_info["tcbEvaluationDataNumber"], 23);
    assert_eq!(serialized, json!(body));
}

#[test]
fn existing_tdx_policy_accepts_matching_expanded_claims() {
    let measurements = processor_keyed_catalog();
    let claims = with_collateral(&matching_claims(&measurements));

    match evaluate(measurements, &claims) {
        ValidationResult::Success => {}
        ValidationResult::Failure { coverage } => panic!("{coverage}"),
    }
}

#[test]
fn existing_tdx_policy_rejects_mismatched_expanded_claims() {
    let measurements = processor_keyed_catalog();
    let mut body = matching_claims(&measurements);
    body.rtmr[2] = sha(0x30);

    assert!(matches!(
        evaluate(measurements, &with_collateral(&body)),
        ValidationResult::Failure { .. }
    ));
}

#[test]
fn processor_keyed_catalog_matches_listed_processor() {
    let measurements = processor_keyed_catalog();
    let claims = matching_claims(&measurements);

    match evaluate(measurements, &claims) {
        ValidationResult::Success => {}
        ValidationResult::Failure { coverage } => panic!("{coverage}"),
    }
}

#[test]
fn processor_keyed_catalog_rejects_unlisted_measurements() {
    let measurements = processor_keyed_catalog();
    let mut claims = matching_claims(&measurements);
    claims.rtmr[2] = sha(0x30);

    assert!(matches!(
        evaluate(measurements, &claims),
        ValidationResult::Failure { .. }
    ));
}

#[test]
fn processor_keyed_catalog_rejects_mixed_processor_registers() {
    let measurements = processor_keyed_catalog();
    let mut claims = matching_claims(&measurements);
    claims.rtmr[0] = sha(0x11);

    assert!(matches!(
        evaluate(measurements, &claims),
        ValidationResult::Failure { .. }
    ));
}

#[test]
fn processor_keyed_catalog_rejects_revoked_initdata() {
    let mut measurements = processor_keyed_catalog();
    let claims = matching_claims(&measurements);
    let initdata = &measurements.workloads["deepseek"].initdata.measurements;
    measurements.revoked.push(RevokedWorkload {
        id: "deepseek".to_owned(),
        sha256: initdata.sha256,
        reason: "withdrawn".to_owned(),
    });

    assert!(matches!(
        evaluate(measurements, &claims),
        ValidationResult::Failure { .. }
    ));
}
