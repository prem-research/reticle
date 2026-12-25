use chrono::Utc;
use serde::Deserialize;

use crate::pcs::tcb::{TcbLevel, TcbStatus};

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EnclaveIdentityId {
    Qe,
    Qve,
    Qae,
    TdQe,
    /// An ID this verifier does not know; rejected by the policy checks, not at parse time.
    #[serde(other)]
    Unknown,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnclaveIdentity {
    pub id: EnclaveIdentityId,
    pub version: u32,
    pub issue_date: String,
    pub next_update: String,
    pub tcb_evaluation_data_number: u32,
    #[serde(with = "hex::serde")]
    pub miscselect: [u8; 4],
    #[serde(with = "hex::serde")]
    pub miscselect_mask: [u8; 4],
    #[serde(with = "hex::serde")]
    pub attributes: [u8; 16],
    #[serde(with = "hex::serde")]
    pub attributes_mask: [u8; 16],
    #[serde(with = "hex::serde")]
    pub mrsigner: [u8; 32],
    pub isvprodid: u16,
    pub tcb_levels: Vec<QeTcbLevel>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[must_use]
pub struct QeTcbLevel {
    pub tcb: QeTcb,
    pub tcb_date: chrono::DateTime<Utc>,
    pub tcb_status: TcbStatus,
}

#[derive(Debug, Clone, Deserialize)]
pub struct QeTcb {
    pub isvsvn: u16,
}

#[cfg(test)]
mod test {
    use super::EnclaveIdentityId;

    #[test]
    fn unknown_id_deserializes_as_unknown() {
        let id = |s: &str| serde_json::from_str::<EnclaveIdentityId>(s).unwrap();
        assert!(matches!(id("\"TD_QE\""), EnclaveIdentityId::TdQe));
        assert!(matches!(id("\"QVE\""), EnclaveIdentityId::Qve));
        assert!(matches!(id("\"TD_QVE\""), EnclaveIdentityId::Unknown));
    }
}
