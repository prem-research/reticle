use der::oid::db::rfc5912::ECDSA_WITH_SHA_256;
use der::{Decode, Encode};
use p256::ecdsa::Signature;
use spki::SubjectPublicKeyInfoOwned;
use x509_cert::{crl::CertificateList, der::DecodePem, ext::pkix::KeyUsage};

use crate::crypto::CertificateError;
use crate::crypto::algorithms::{Cert, CertFormat};

pub struct Crl {
    list: CertificateList,
    issuer_key: SubjectPublicKeyInfoOwned,
}

impl Crl {
    pub fn from_pem(
        issuer: &(impl CertFormat + signature::Verifier<Signature>),
        pem: impl AsRef<[u8]>,
    ) -> Result<Self, CertificateError> {
        let list = CertificateList::from_pem(pem)?;
        Self::from_certificate_list(issuer, list)
    }

    pub fn from_der(
        issuer: &(impl CertFormat + signature::Verifier<Signature>),
        der: impl AsRef<[u8]>,
    ) -> Result<Self, CertificateError> {
        let list = CertificateList::from_der(der.as_ref())?;
        Self::from_certificate_list(issuer, list)
    }

    fn is_valid(&self) -> Result<(), CertificateError> {
        let now = crate::time::now();
        let list = &self.list.tbs_cert_list;
        if list
            .next_update
            .ok_or(CertificateError::WrongFormat)?
            .to_system_time()
            <= now
        {
            return Err(CertificateError::Expired);
        }

        if list.this_update.to_system_time() > now {
            return Err(CertificateError::TimeTravel);
        }

        Ok(())
    }

    pub fn from_certificate_list(
        issuer: &(impl CertFormat + signature::Verifier<Signature>),
        list: CertificateList,
    ) -> Result<Self, CertificateError> {
        let issuer_cert = issuer.certificate();
        if issuer_cert.subject() != &list.tbs_cert_list.issuer
            || !issuer_cert
                .get_extension::<KeyUsage>()?
                .is_some_and(|(_, usage)| usage.crl_sign())
        {
            return Err(CertificateError::BadChain);
        }

        if list.signature_algorithm != list.tbs_cert_list.signature {
            return Err(CertificateError::WrongFormat);
        }
        list.signature_algorithm
            .assert_algorithm_oid(ECDSA_WITH_SHA_256)
            .map_err(CertificateError::WrongAlgorithm)?;

        let signature = list
            .signature
            .as_bytes()
            .ok_or(CertificateError::WrongFormat)?;

        let signature = Signature::from_der(signature).map_err(CertificateError::BadSignature)?;
        issuer.verify(&list.tbs_cert_list.to_der()?, &signature)?;

        let crl = Self {
            list,
            issuer_key: issuer_cert.subject_public_key_info().clone(),
        };
        crl.is_valid()?;
        Ok(crl)
    }

    pub fn check_revoked<C: Cert>(&self, cert: &C, issuer: &C) -> Result<(), CertificateError> {
        self.is_valid()?;
        let issuer_cert = issuer.certificate();
        let list = &self.list.tbs_cert_list;
        if cert.certificate().issuer() != &list.issuer
            || issuer_cert.subject() != &list.issuer
            || issuer_cert.subject_public_key_info() != &self.issuer_key
        {
            return Err(CertificateError::BadChain);
        }
        issuer.verify_cert(cert)?;

        let serial_number = cert.certificate().serial_number();
        if list
            .revoked_certificates
            .iter()
            .flatten()
            .any(|entry| &entry.serial_number == serial_number)
        {
            return Err(CertificateError::Revoked {
                serial_number: serial_number.clone(),
            });
        }
        Ok(())
    }
}

// #[cfg(test)]
// mod test {
//     use der::DecodePem;
//     use x509_cert::certificate::CertificateInner;

//     use crate::certificates::{
//         EcdsaCert,
//         crl::{Crl, VerifyCrl},
//     };

//     const FAKE_CA: &str = include_str!("./test/ca_cert.pem");
//     const FAKE_CERTIFICATE: &str = include_str!("./test/revoked_cert.pem");
//     const FAKE_CRL: &str = include_str!("./test/ca_crl.pem");

//     #[test]
//     fn test_revoked() {
//         let fake_ca = EcdsaCert::from_cert(CertificateInner::from_pem(FAKE_CA).unwrap()).unwrap();
//         let fake_revoked =
//             EcdsaCert::from_cert(CertificateInner::from_pem(FAKE_CERTIFICATE).unwrap()).unwrap();

//         let crl = Crl::from_pem(fake_ca, FAKE_CRL).unwrap();
//         crl.check_revoked(&fake_revoked).unwrap_err();
//     }
// }
