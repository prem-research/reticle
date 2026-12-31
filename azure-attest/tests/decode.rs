use azure_attest::{collateral::ReportVerifierBuilder, nonce::AzureNonce};
use libattest::quote::QuoteVerifier;
use snp_attest::{kds::Kds, verify::SevQuoteVerifier};

const ATTESTATION: &str = include_str!("./attestation.json");

#[test]
fn decode_attestation() {
    let _: azure_attest::AzureQuote = serde_json::from_str(ATTESTATION).unwrap();
}

#[tokio::test]
async fn verify_attestation() {
    let quote: azure_attest::AzureQuote = serde_json::from_str(ATTESTATION).unwrap();

    let kds = Kds::default();

    let verifier = ReportVerifierBuilder::new()
        .sev(async |quote| {
            let chain = kds.fetch_certificates(quote).await?;
            let crl = kds.fetch_crl(quote).await?;
            Ok(SevQuoteVerifier::new(chain).with_crl(crl))
        })
        .tdx(async |_| todo!())
        .fetch_collateral(&quote)
        .await
        .unwrap();

    let nonce = AzureNonce::from([0u8; 32]);
    let claims = verifier.verify(&quote, &nonce).unwrap();

    println!("{claims:?}");
}
