pub mod builder;
pub mod gateway;

use attestation_protocol::{
    bind::Bind,
    modules::{CpuModule, GpuModule, ModulesBuilder},
    report::{CpuReport, CvmNonce, GpuReport, manifest::PodManifest},
};
use azure_attest::collateral::ReportVerifierBuilder;
use libattest::{
    error::{AttestationError, Context, Expose},
    quote::QuoteVerifier,
    validation::{Validator, Verifiable},
};
use nvidia_attest::{EATToken, keychain::KeyChain, verifier::NvidiaVerifier};
use reqwest::{Url, header::HeaderMap};
use serde::Serialize;
use snp_attest::{kds::Kds, verify::SevQuoteVerifier};
use tdx_attest::{TdxQuote, pcs::Pcs, verify::TdxQuoteVerifier};

#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;
#[cfg(target_family = "wasm")]
use web_sys::AbortSignal;
#[cfg(target_family = "wasm")]
mod cancellation;

use crate::{
    AttestResponse, AttestResult, ResponseHeaders, httpclient::SafeHttp, query::QueryParams,
};

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct Client {
    /// base url
    url: Url,
    headers: HeaderMap,
    pub(super) query_params: QueryParams,
    /// Re-usable client with settings such as timeout
    /// and possiby retries and traceability
    pub(super) http_client: SafeHttp,
    /// Sev-SNP key storage
    kds: Kds,
    /// Intel key storage
    pcs: Pcs,

    /// Some(validator): means a correct REGO policy validator was
    /// provided when building this reticle Client
    ///
    /// None: means rego policy validation (measurements ecc)
    /// has been called off
    policy_validator: Option<Validator>,
    allow_mock_attestation: bool,
}

impl Client {
    /// Steps:
    /// - Gathers modules to attest from attestation server
    /// - Iterates through each module and performs end-to-end attestation
    /// - Returns the list of attested modules
    pub async fn attest(&self) -> Result<AttestResult, AttestationError> {
        let nonce = CvmNonce::generate();
        let response = self.request_attestation(&nonce).await?;

        self.verify_attestation(response, nonce).await
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
#[cfg(target_family = "wasm")]
impl Client {
    #[wasm_bindgen(js_name = attest)]
    /// Cancellation aware .attest
    pub async fn _js_attest(
        &self,
        signal: Option<AbortSignal>,
    ) -> Result<AttestResult, AttestationError> {
        cancellation::with_abort(signal, self.attest()).await
    }

    #[wasm_bindgen(js_name = request_attestation)]
    /// Requests a unified attestation report, with optional cancellation.
    pub async fn _js_request_attestation(
        &self,
        nonce: &CvmNonce,
        signal: Option<AbortSignal>,
    ) -> Result<AttestResponse, AttestationError> {
        cancellation::with_abort(signal, self.request_attestation(nonce)).await
    }
}

impl Client {
    /// Request unified `CvmReport` attestation from endpoint
    pub async fn request_attestation(
        &self,
        nonce: &CvmNonce,
    ) -> Result<AttestResponse, AttestationError> {
        let url = self.url.join("/attestation/attest").unwrap();
        let query = [("nonce", &nonce.to_hex())];

        let response = self.request(url, &query).await?;

        let response = AttestResponse {
            headers: ResponseHeaders(response.headers().clone()),
            report: response.json().await?,
        };

        Ok(response)
    }

    fn attest_quote<'a, Q: QuoteVerifier>(
        &self,
        verifier: Q,
        manifest: &PodManifest,
        quote: &'a Q::Quote,
        nonce: &Q::Nonce,
        policy: &'static str,
    ) -> Result<<Q::Quote as Verifiable>::Claims<'a>, AttestationError> {
        let claims = verifier
            .verify(quote, nonce)
            .context("Quote verification has failed")
            .expose_error()?;

        #[derive(Serialize)]
        struct Input<M, C> {
            manifest: M,
            claims: C,
        }

        let input = Input {
            manifest,
            claims: &claims,
        };

        if let Some(ref validator) = self.policy_validator {
            validator
                .evaluate(policy, &input)?
                .or_err("quote claims did not match OPA policy")
                .expose_error()?;
        }

        Ok(claims)
    }

    pub(super) async fn verify_attestation(
        &self,
        response: AttestResponse,
        nonce: CvmNonce,
    ) -> Result<AttestResult, AttestationError> {
        let mut modules = ModulesBuilder::new();

        let AttestResponse { report, headers } = response;
        let has_mock =
            matches!(&report.cpu, CpuReport::Mock(_)) || matches!(&report.gpu, GpuReport::Mock(_));
        if has_mock && !self.allow_mock_attestation {
            libattest::bail!(exposed: "mock attestation is not enabled");
        }

        // verify depending on the module
        match &report.cpu {
            CpuReport::Mock(evidence) => {
                let expected = report.manifest.bind::<64>(&*nonce);
                if evidence.as_slice() != &expected[..] {
                    libattest::bail!(exposed: "mock CPU nonce binding mismatch");
                }
                modules = modules.with_cpu(CpuModule::Mock);
            }
            CpuReport::Sev(attestation) => {
                let keychain = self.kds.fetch_certificates(attestation).await?;
                let crl = self.kds.fetch_crl(attestation).await?;

                let verifier = SevQuoteVerifier::new(keychain).with_crl(crl);

                // we ""bind"" the nonce to the manifest depending on what
                // size of nonce our downstream module (in this case sev) needs.
                let nonce = report.manifest.bind(&*nonce).into();

                self.attest_quote(verifier, &report.manifest, attestation, &nonce, "sev.allow")?;
                modules = modules.with_cpu(CpuModule::Sev);
            }
            CpuReport::Tdx(items) => {
                let tdx = TdxQuote::from_bytes(items).context("failed parsing tdx quote")?;
                let collateral = self
                    .pcs
                    .fetch_collateral(&tdx)
                    .await
                    .context("failed fetching collateral from pcs server")
                    .expose_error()?;

                let verifier = TdxQuoteVerifier::new(collateral);
                let nonce = report.manifest.bind(&*nonce).into();

                self.attest_quote(verifier, &report.manifest, &tdx, &nonce, "tdx.allow")?;
                modules = modules.with_cpu(CpuModule::Tdx);
            }
            CpuReport::Azr(azure_quote) => {
                let nonce = report.manifest.bind(&*nonce).into();
                let verifier = ReportVerifierBuilder::default()
                    .sev(async |quote| {
                        let certificates = self.kds.fetch_certificates(quote).await?;
                        let crl = self.kds.fetch_crl(quote).await?;

                        Ok(SevQuoteVerifier::new(certificates).with_crl(crl))
                    })
                    .tdx(async |_| libattest::bail!("TDX attestation is unimplemented for Azure"))
                    .fetch_collateral(azure_quote)
                    .await?;

                self.attest_quote(
                    verifier,
                    &report.manifest,
                    azure_quote,
                    &nonce,
                    "azure.allow",
                )?;
                modules = modules.with_cpu(CpuModule::Azure);
            }
        }

        // attest gpu report
        let attested_gpus = match report.gpu {
            GpuReport::Mock(evidence) => {
                let expected = report.cpu.bind::<32>(&*nonce);
                if evidence.as_slice() != &expected[..] {
                    libattest::bail!(exposed: "mock GPU nonce binding mismatch");
                }
                modules = modules.with_gpu(Some(GpuModule::Mock));
                // mock evidence carries no GPU count; trust the Init-Data
                report.manifest.init_data.gpus as usize
            }
            GpuReport::Absent => 0,
            GpuReport::Nvidia(nvidia) => {
                let quote = EATToken::parse(&nvidia).context("failed parsing nvidia EAT token")?;
                let keychain = KeyChain::fetch_keychain().await?;
                let verifier = NvidiaVerifier::new(keychain);

                let nonce = report.cpu.bind(&*nonce).into();
                let claims =
                    self.attest_quote(verifier, &report.manifest, &quote, &nonce, "nvidia.allow")?;
                modules = modules.with_gpu(Some(GpuModule::Nvidia));
                claims.gpu_claims().len()
            }
        };

        // check for init-data correctness
        if attested_gpus as u64 != report.manifest.init_data.gpus {
            libattest::bail!(exposed: "attested GPU count does not match the workload Init-Data");
        }

        let modules = modules
            .build()
            .context("not enough modules were provided to complete attestation")?;

        Ok(AttestResult {
            attested_url: self.url.clone(),
            manifest: report.manifest,
            modules,
            headers,
        })
    }
}
