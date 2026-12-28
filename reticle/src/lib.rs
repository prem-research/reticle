// pub mod client;
#[cfg(target_family = "wasm")]
pub mod fetch;
pub mod gateway;
pub mod httpclient;
pub mod measurements;
pub mod ohttp;
pub mod query;
pub mod rego;
pub mod sigstore;
pub mod transport;

#[cfg(test)]
mod tests;

use std::collections::HashMap;

use attestation_protocol::{
    bind::Bind,
    modules::{CpuModule, GpuModule, Modules, ModulesBuilder},
    report::{CpuReport, CvmNonce, CvmReport, GpuReport, manifest::PodManifest},
};
use azure_attest::collateral::ReportVerifierBuilder;
use libattest::{
    error::{AttestationError, Context, Expose},
    quote::QuoteVerifier,
    validation::{Validator, Verifiable},
};
pub use nvidia_attest;
use nvidia_attest::{EATToken, keychain::KeyChain, verifier::NvidiaVerifier};
use reqwest::{
    Url,
    header::{HeaderMap, HeaderValue},
};
use serde::Serialize;
pub use snp_attest;
use snp_attest::{kds::Kds, verify::SevQuoteVerifier};
use std::time::Duration;

use tdx_attest::{TdxQuote, pcs::Pcs, verify::TdxQuoteVerifier};

#[cfg(target_family = "wasm")]
use wasm_bindgen::JsValue;
#[cfg(target_family = "wasm")]
use wasm_bindgen::prelude::*;

use crate::{
    gateway::GatewayClient,
    httpclient::{Cancellation, SafeHttp},
    measurements::{MeasurementsProvider, url::UrlMeasurements},
    query::QueryParams,
    rego::{PolicyProvider, UrlPolicies},
};

#[cfg(feature = "debug")]
#[cfg(target_family = "wasm")]
#[wasm_bindgen(start)]
pub fn __prem_rs_start() {
    console_error_panic_hook::set_once();
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
#[derive(Clone, Debug, Serialize)]

pub struct AttestResult {
    #[serde(skip)]
    attested_url: Url,
    manifest: PodManifest,
    modules: Modules,
    headers: ResponseHeaders,
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl AttestResult {
    /// Returns the manifest as serde serialized data. This means that it will
    /// go through JSON representation first. You can expect this to preserve the
    /// same format as the JSON report inside the CVM.
    #[cfg(target_family = "wasm")]
    pub fn pod_report(&self) -> JsValue {
        serde_wasm_bindgen::to_value(&self.manifest)
            .expect("Failed serializing the manifest into a JsValue. This should not ever happen.")
    }

    /// Returns the Modules that the remote party attested.
    pub fn modules(&self) -> Modules {
        self.modules
    }

    /// Returns the response headers returned by the attestation request.
    pub fn headers(&self) -> ResponseHeaders {
        self.headers.clone()
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct ResponseHeaders(HeaderMap);

impl Serialize for ResponseHeaders {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let map: HashMap<_, _> = self
            .0
            .iter()
            .filter_map(|(k, v)| v.to_str().ok().map(|v| (k.as_str(), v)))
            .collect();

        map.serialize(serializer)
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl ResponseHeaders {
    pub fn get(&self, name: &str) -> Option<String> {
        self.0.get(name)?.to_str().ok().map(String::from)
    }

    pub fn keys(&self) -> Vec<String> {
        self.0.keys().map(|k| k.to_string()).collect()
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct AttestResponse {
    report: CvmReport,
    headers: ResponseHeaders,
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct ClientBuilder {
    /// base url for PREM attestation server
    url: String,
    /// base url for sigstore repository
    sigstore_url: String,
    /// intel collateral server
    pcs: Pcs,
    // amd collateral server
    kds: Kds,

    /// Provider for Rego policies
    policies: Box<dyn PolicyProvider + Send>,

    /// PodVM measurements golden reference values
    /// to be injected into the regorous engine for
    /// validation
    measurements: Box<dyn MeasurementsProvider + Send>,

    /// Whether to skip policy and reference measurement validation.
    skip_policies: bool,
    allow_mock_attestation: bool,

    timeout: Duration,
    authorization: Option<HeaderValue>,
    cancellation: Cancellation,
}

const PREM_PCCS: &str = "https://pccs.prem.io/";
const PREM_KCDS: &str = "https://kcds.prem.io";
const PREM_MEASUREMENTS: &str = "https://trustbase.prem.io";

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl ClientBuilder {
    #[cfg_attr(target_family = "wasm", wasm_bindgen(constructor))]
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            pcs: Pcs::new(PREM_PCCS).unwrap(),
            kds: Kds::new(PREM_KCDS).unwrap(),
            policies: Box::new(UrlPolicies::new(PREM_MEASUREMENTS).unwrap()),
            measurements: Box::new(UrlMeasurements::new(PREM_MEASUREMENTS).unwrap()),
            sigstore_url: PREM_MEASUREMENTS.to_string(),
            skip_policies: false,
            allow_mock_attestation: false,
            timeout: Duration::from_secs(10),
            authorization: None,
            cancellation: Cancellation::default(),
        }
    }

    /// Sets `Authorization` on the attestation GET only. HTTP exposes the header.
    pub fn with_authorization(mut self, value: &str) -> Result<Self, AttestationError> {
        if value.trim().is_empty() {
            libattest::bail!(exposed: "empty gateway authorization");
        }
        if !value.is_ascii() {
            libattest::bail!(exposed: "gateway authorization must be ASCII");
        }
        let mut authorization = HeaderValue::from_str(value)?;
        authorization.set_sensitive(true);
        self.authorization = Some(authorization);
        Ok(self)
    }

    /// The signal applies to `build()` and every attestation on this client.
    #[cfg(target_family = "wasm")]
    pub fn with_abort_signal(mut self, signal: web_sys::AbortSignal) -> Self {
        self.cancellation.signal = Some(signal);
        self
    }

    /// Sets custom KDS for AMD collateral server
    pub fn with_kds(mut self, kds: Kds) -> Self {
        self.kds = kds;
        self
    }

    /// Timeout specified in seconds for all outgoing HTTP requests
    /// coming from this Reticle client
    pub fn with_timeout(mut self, timeout: u64) -> Self {
        self.timeout = Duration::from_secs(timeout);
        self
    }

    /// Sets custom PCS for Intel collateral server
    pub fn with_pcs(mut self, pcs: Pcs) -> Self {
        self.pcs = pcs;
        self
    }

    /// sets the confidential policy provider to URL source with the specified url
    pub fn with_policies_url(mut self, url: &str) -> libattest::Result<Self> {
        self.policies = Box::new(UrlPolicies::new(url)?);
        Ok(self)
    }

    /// Sets the Trustbase URL where to look for measurements (golden values)
    pub fn with_measurements_url(self, url: &str) -> libattest::Result<Self> {
        // replace measurements provider
        Ok(Self {
            measurements: Box::new(UrlMeasurements::new(url)?),
            ..self
        })
    }

    /// Skips the creation of the Rego validator and
    /// measurement verification alltogether
    pub fn unsafe_client(self) -> Self {
        Self {
            skip_policies: true,
            ..self
        }
    }

    /// Accepts mock CPU/GPU reports after checking their nonce bindings.
    /// Disabled by default; does not change policy validation.
    pub fn with_mock_attestation(mut self) -> Self {
        self.allow_mock_attestation = true;
        self
    }

    pub async fn build(mut self) -> Result<Client, AttestationError> {
        let url = self
            .url
            .parse::<Url>()
            .context("cannot build client with supplied url because it is invalid")
            .expose_error()?;

        let gateway = GatewayClient::new(&url, self.authorization.take())?;
        let validator = self.cancellation.run(self.build_validator()).await?;

        Ok(Client {
            url,
            kds: self.kds,
            pcs: self.pcs,
            query_params: QueryParams::new(),
            gateway,
            timeout: self.timeout,
            cancellation: self.cancellation,
            policy_validator: validator,
            allow_mock_attestation: self.allow_mock_attestation,
        })
    }
}

impl ClientBuilder {
    /// sets custom url for OPA policies index
    pub fn with_policy_provider(mut self, policy: impl PolicyProvider + Send + 'static) -> Self {
        self.policies = Box::new(policy);
        self
    }

    async fn build_validator(&self) -> libattest::Result<Option<Validator>> {
        if self.skip_policies {
            return Ok(None);
        }

        let sigstore = sigstore::fetch_sigstore(&self.sigstore_url)
            .await
            .context("failed fetching sigstore verifier")?;

        let client = SafeHttp::builder().with_timeout(self.timeout).build();
        let validator = self
            .policies
            .fetch_validator(&client, &sigstore)
            .await
            .context("failed fetching OPA policies from provider")?;

        let measurements = self
            .measurements
            .fetch_measurements(&client, &sigstore)
            .await
            .context("failed fetching measurements from provider")?;

        let validator = validator
            .add_measurements(measurements)?
            .build()
            .context("failed building the rego engine")?;

        Ok(Some(validator))
    }
}

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
pub struct Client {
    /// base url
    url: Url,
    gateway: GatewayClient,
    timeout: Duration,
    cancellation: Cancellation,
    query_params: QueryParams,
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

#[cfg_attr(target_family = "wasm", wasm_bindgen)]
impl Client {
    /// Request unified `CvmReport` attestation from endpoint
    pub async fn request_attestation(
        &self,
        nonce: &CvmNonce,
    ) -> Result<AttestResponse, AttestationError> {
        self.cancellation
            .run(self.fetch_attestation(&self.url, nonce, self.timeout))
            .await
    }

    /// The optional timeout caps the report fetch, excluding verification.
    #[cfg(target_family = "wasm")]
    #[wasm_bindgen(js_name = attest)]
    pub async fn attest_js(&self, get_timeout_ms: Option<u32>) -> libattest::Result<AttestResult> {
        let timeout = get_timeout_ms
            .map(|ms| Duration::from_millis(ms.into()).min(self.timeout))
            .unwrap_or(self.timeout);
        self.attest_with_timeout(timeout).await
    }
}

impl Client {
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

    /// Steps:
    /// - Gathers modules to attest from attestation server
    /// - Iterates through each module and performs end-to-end attestation
    /// - Returns the list of attested modules
    pub async fn attest(&self) -> Result<AttestResult, AttestationError> {
        self.attest_with_timeout(self.timeout).await
    }

    async fn attest_with_timeout(&self, timeout: Duration) -> libattest::Result<AttestResult> {
        self.cancellation
            .run(async {
                let nonce = CvmNonce::generate();
                let response = self.fetch_attestation(&self.url, &nonce, timeout).await?;
                self.verify_attestation(response, nonce).await
            })
            .await
    }

    async fn verify_attestation(
        &self,
        response: AttestResponse,
        nonce: CvmNonce,
    ) -> Result<AttestResult, AttestationError> {
        let AttestResponse { report, headers } = response;
        let modules = self.verify_report(&report, nonce).await?;
        Ok(AttestResult {
            attested_url: self.url.clone(),
            manifest: report.manifest,
            modules,
            headers,
        })
    }

    async fn verify_report(
        &self,
        report: &CvmReport,
        nonce: CvmNonce,
    ) -> Result<Modules, AttestationError> {
        let mut modules = ModulesBuilder::new();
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
        let attested_gpus = match &report.gpu {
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
                let quote = EATToken::parse(nvidia).context("failed parsing nvidia EAT token")?;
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

        modules
            .build()
            .context("not enough modules were provided to complete attestation")
    }
}
