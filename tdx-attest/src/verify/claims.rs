use serde::{Deserialize, Serialize};

use crate::{
    dcap::types::TdxQuoteBody,
    pcs::{qe::EnclaveIdentity, tcb::TcbInfo},
};

#[derive(Serialize, Deserialize, Debug)]
pub struct TdxClaims {
    /// #[serde(flatten)] is purely for retro-compatibility. In the past TdxQuoteBody was the Claims object passed to the rego evaluator
    #[serde(flatten)]
    pub(crate) tdx_quote_body: TdxQuoteBody,

    pub(crate) qe_identity: EnclaveIdentity,

    pub(crate) tcb_info: TcbInfo,
}
