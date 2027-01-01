pub mod qe;
pub mod signed_response;
pub mod tcb;

use std::str::FromStr;

use libattest::{
    crypto::{CertificateChain, algorithms::ecdsa::EcdsaCert, chain::crl::Crl},
    error::Context,
};
use reqwest::{Client, IntoUrl, Url};
use serde::Deserialize;
use x509_cert::Certificate;

use crate::{
    TdxQuote,
    certificates::{IntermediateCa, ca::INTEL_CA},
    dcap::types::Fmspc,
    error::TdxError,
    pcs::{qe::EnclaveIdentity, signed_response::ParseSignedResponse, tcb::TcbInfo},
};

const INTEL_PCS: &str = "https://api.trustedservices.intel.com/";
const INTEL_ROOT_CRL: &str = "https://certificates.trustedservices.intel.com/IntelSGXRootCA.der";

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct Pcs {
    base_url: Url,
    client: Client,
}

impl Default for Pcs {
    fn default() -> Self {
        Self {
            base_url: INTEL_PCS.parse().unwrap(),
            client: Client::default(),
        }
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl Pcs {
    #[cfg_attr(target_family = "wasm", wasm_bindgen(constructor))]
    pub fn new(base_url: &str) -> Result<Self, TdxError> {
        let base_url = Url::from_str(base_url)?;
        let client = Client::default();

        Ok(Pcs { base_url, client })
    }

    async fn fetch_crl(&self, intermediate_ca: IntermediateCa) -> Result<Crl, TdxError> {
        let mut url = self.base_url.join("/sgx/certification/v4/pckcrl").unwrap();
        url.query_pairs_mut()
            .append_pair("ca", intermediate_ca.as_str())
            .append_pair("encoding", "der");

        let response = self.client.get(url).send().await?.error_for_status()?;
        let certificate_chain = response
            .headers()
            .get("SGX-PCK-CRL-Issuer-Chain")
            .context("crl response does not contain a certificate chain")?;

        let chain = CertificateChain::<EcdsaCert>::with_anchor(&INTEL_CA)
            .parse_pem_chain(&urlencoding::decode_binary(certificate_chain.as_bytes()))
            .context("failed parsing crl certificate chain")?;

        let issuer = chain
            .leaf()
            .context("missing PCK CRL signing certificate")?;
        let crl = response.bytes().await?;
        let crl = Crl::from_der(issuer, crl).context("failed parsing and verifying crl")?;

        Ok(crl)
    }

    async fn fetch_root_crl(&self) -> Result<Crl, TdxError> {
        let url = if self.base_url.host_str() == Some("api.trustedservices.intel.com") {
            INTEL_ROOT_CRL.parse()?
        } else {
            self.base_url.join("/sgx/certification/v4/rootcacrl")?
        };
        let body = self
            .client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .bytes()
            .await?;
        // PCCS serves hex; Intel's distribution point serves DER.
        let der = hex::decode(&body);
        Crl::from_der(&*INTEL_CA, der.as_deref().unwrap_or(&body))
            .context("failed parsing and verifying Intel root CRL")
    }

    async fn fetch_qe_identity(&self, root_crl: &Crl) -> Result<EnclaveIdentity, TdxError> {
        let mut url = self
            .base_url
            .join("/tdx/certification/v4/qe/identity")
            .unwrap();

        let signed_response = self
            .client
            .get(url)
            .send()
            .await?
            .error_for_status()?
            .parse_signed_response("SGX-Enclave-Identity-Issuer-Chain", "enclaveIdentity")
            .await?;

        let identity: EnclaveIdentity = signed_response
            .verify_signature(root_crl)
            .context("failed to verify pcs response")?;

        Ok(identity)
    }

    async fn fetch_tcb_info(&self, fmspc: Fmspc, root_crl: &Crl) -> Result<TcbInfo, TdxError> {
        let mut url = self.base_url.join("/tdx/certification/v4/tcb").unwrap();

        let signed_response = self
            .client
            .get(url)
            .query(&[("fmspc", fmspc.to_string())])
            .send()
            .await
            .context("failed sending tcb_info request")?
            .error_for_status()
            .context("error returned from tcb info endpoint")?
            .parse_signed_response("TCB-Info-Issuer-Chain", "tcbInfo")
            .await?;

        let tcb_info: TcbInfo = signed_response
            .verify_signature(root_crl)
            .context("failed to verify tcb info signature from pcs")?;

        Ok(tcb_info)
    }

    pub async fn fetch_collateral(&self, quote: &TdxQuote) -> Result<Collateral, TdxError> {
        // extract fmspc from quote
        let fmspc = quote
            .certification()
            .sgx_extensions()
            .context("failed getting sgx extensions from quote")?
            .fmspc()
            .context("sgx extensions do not contain fmspc")?;

        let issuer = quote.certification().leaf_issuer()?;
        let crl = self.fetch_crl(issuer).await?;
        let root_crl = self.fetch_root_crl().await?;

        let tcb_info = self.fetch_tcb_info(fmspc, &root_crl).await?;
        let qe_identity = self.fetch_qe_identity(&root_crl).await?;

        Ok(Collateral {
            crl,
            root_crl,
            qe_identity,
            tcb_info,
        })
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct Collateral {
    pub(crate) crl: Crl,
    pub(crate) root_crl: Crl,
    pub(crate) qe_identity: EnclaveIdentity,
    pub(crate) tcb_info: TcbInfo,
}

#[cfg(test)]
mod test {
    use crate::pcs::Pcs;
    use libattest::error::Context;

    const QUOTE: &[u8] = include_bytes!("../tests/tdx_quote");

    #[tokio::test]
    async fn qe_identity() -> anyhow::Result<()> {
        // let input = std::fs::read("./examples/tdx_quote").unwrap();
        // let quote = Quote::from_bytes(&input)?;

        let pcs = Pcs::new("https://pccs.prem.io")?;

        pcs.fetch_qe_identity(&pcs.fetch_root_crl().await?)
            .await
            .context("failed fetching qe identity")?;

        Ok(())
    }

    #[tokio::test]
    async fn crl() -> anyhow::Result<()> {
        // let input = std::fs::read("./examples/tdx_quote").unwrap();
        // let quote = Quote::from_bytes(&input)?;

        let pcs = Pcs::new("https://pccs.prem.io")?;

        pcs.fetch_crl(crate::certificates::IntermediateCa::Platform)
            .await
            .context("failed fetching crl")?;

        Ok(())
    }
}
