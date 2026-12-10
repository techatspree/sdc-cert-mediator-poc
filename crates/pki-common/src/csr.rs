use rcgen::{CertificateParams, DistinguishedName, DnType, Error, KeyPair};
use rustls_pki_types::CertificateSigningRequestDer;
use x509_parser::{
    asn1_rs::{FromDer, Oid as Asn1Oid},
    certification_request::X509CertificationRequest,
    cri_attributes::ParsedCriAttribute,
    oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE,
};

use crate::Oid;

pub struct CsrSpec<'a> {
    pub common_name: &'a str,
    pub extended_key_usages: &'a [Oid],
}

pub fn create_csr(
    spec: &CsrSpec,
    key_pair: &KeyPair,
) -> Result<CertificateSigningRequestDer<'static>, Error> {
    let mut params = CertificateParams::default();

    let extended_key_usages = spec
        .extended_key_usages
        .iter()
        .map(Oid::to_rcgen_eku)
        .collect();
    params.extended_key_usages = extended_key_usages;

    params.distinguished_name = DistinguishedName::new(); // removes rcgen default CN
    params
        .distinguished_name
        .push(DnType::CommonName, spec.common_name.to_string());

    params
        .serialize_request(key_pair)
        .map(CertificateSigningRequestDer::from)
}

#[derive(Debug)]
pub enum CsrError {
    InvalidSignature,
    MissingCommonName,
    AmbiguousCommonName,
    Malformed,
}

impl std::fmt::Display for CsrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSignature => write!(f, "Invalid CSR signature"),
            Self::MissingCommonName => write!(f, "Missing common name"),
            Self::AmbiguousCommonName => write!(f, "Ambiguous common name"),
            Self::Malformed => write!(f, "Malformed CSR"),
        }
    }
}

impl std::error::Error for CsrError {}

#[derive(Debug)]
pub struct ParsedCsr {
    pub common_name: String,
    pub requested_extended_key_usages: Vec<Oid>,
    pub public_key_der: Vec<u8>,
}

pub fn parse_csr(csr: &CertificateSigningRequestDer) -> Result<ParsedCsr, CsrError> {
    let (rest, csr) = X509CertificationRequest::from_der(csr).map_err(|_| CsrError::Malformed)?;

    if !rest.is_empty() {
        return Err(CsrError::Malformed);
    }

    csr.verify_signature()
        .map_err(|_| CsrError::InvalidSignature)?;

    let csr_cns = csr
        .certification_request_info
        .subject
        .iter_common_name()
        .map(|cn| cn.as_str())
        .collect::<Result<Vec<&str>, _>>()
        .map_err(|_| CsrError::Malformed)?;

    // exactly one CN is required
    let common_name = match csr_cns.as_slice() {
        [] => return Err(CsrError::MissingCommonName),
        [cn] => cn.to_string(),
        _ => return Err(CsrError::AmbiguousCommonName),
    };

    let eku_extensions = csr
        .certification_request_info
        .iter_attributes()
        .filter_map(|attr| match attr.parsed_attribute() {
            ParsedCriAttribute::ExtensionRequest(ext) => Some(ext),
            _ => None,
        })
        .flat_map(|req| req.extensions.iter())
        .filter(|ext| ext.oid == OID_X509_EXT_EXTENDED_KEY_USAGE)
        .collect::<Vec<_>>();

    let requested_extended_key_usages = match eku_extensions.as_slice() {
        [] => Vec::new(),
        [ext] => {
            let (rest, oids) =
                Vec::<Asn1Oid>::from_der(ext.value).map_err(|_| CsrError::Malformed)?;
            if !rest.is_empty() {
                return Err(CsrError::Malformed);
            }
            oids
        }
        _ => return Err(CsrError::Malformed),
    }
    .iter()
    .map(|oid| oid.iter().map(|arcs| Oid(arcs.collect())))
    .collect::<Option<Vec<Oid>>>()
    .ok_or(CsrError::Malformed)?;

    let public_key_der = csr.certification_request_info.subject_pki.raw.to_vec();

    Ok(ParsedCsr {
        common_name,
        requested_extended_key_usages,
        public_key_der,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generate_key_pair;

    fn test_ekus() -> [Oid; 2] {
        [Oid(vec![2, 25, 1]), Oid(vec![2, 25, 2])]
    }

    const TEST_COMMON_NAME: &str = "Test Device 1";

    fn create_certificate_signing_request(ekus: &[Oid]) -> CertificateSigningRequestDer<'static> {
        let spec = CsrSpec {
            common_name: TEST_COMMON_NAME,
            extended_key_usages: ekus,
        };
        let key_pair = generate_key_pair(crate::KeyAlgorithm::EcdsaP256)
            .expect("failed to generate keypair for certificate signing request");

        create_csr(&spec, &key_pair).expect("failed creating certificate signing request")
    }

    #[test]
    fn parsed_csr_roundtrips() {
        let csr_der = create_certificate_signing_request(&test_ekus());
        let parsed = parse_csr(&csr_der).expect("csr could not be parsed");
        assert_eq!(parsed.common_name, TEST_COMMON_NAME);
        assert_eq!(parsed.requested_extended_key_usages, test_ekus());
    }

    #[test]
    fn standard_ekus_are_reported() {
        let oids = [Oid(vec![2, 25, 1]), Oid(vec![1, 3, 6, 1, 5, 5, 7, 3, 2])];
        let csr_der = create_certificate_signing_request(&oids);
        let parsed = parse_csr(&csr_der).expect("failed parsing csr");
        assert_eq!(parsed.requested_extended_key_usages, oids);
    }

    #[test]
    fn tampered_csr_is_rejected() {
        let csr_der = create_certificate_signing_request(&test_ekus());
        let mut bytes = csr_der.to_vec();
        *bytes.last_mut().unwrap() ^= 0x01;
        let csr_der_mut = CertificateSigningRequestDer::from(bytes);
        let parsed_result = parse_csr(&csr_der_mut);
        assert!(matches!(parsed_result, Err(CsrError::InvalidSignature)))
    }
}
