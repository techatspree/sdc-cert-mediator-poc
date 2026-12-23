//! Creating and parsing PKCS#10 certificate signing requests (RFC 2986).
//!
//! Parsing uses `x509-parser` instead of `rcgen`, because
//! `rcgen::CertificateSigningRequestParams::from_der` rejects CSRs that
//! request extended key usages it does not know, which includes the SDC
//! participant key purposes.

use rcgen::{CertificateParams, DistinguishedName, DnType, Error, KeyPair};
use rustls_pki_types::CertificateSigningRequestDer;
use x509_parser::{
    asn1_rs::FromDer,
    certification_request::X509CertificationRequest,
    cri_attributes::ParsedCriAttribute,
    oid_registry::{OID_PKCS9_CHALLENGE_PASSWORD, OID_X509_EXT_EXTENDED_KEY_USAGE},
};

use crate::{
    Oid,
    parse::{ParseError, decode_extended_key_usages, single_common_name},
};

/// Contents of a certificate signing request created by [`create_csr`].
pub struct CsrSpec<'a> {
    /// Device identity, written as the only attribute of the subject (CN).
    pub common_name: &'a str,
    /// Extended key usages the requester asks for. The CA decides which of
    /// them it actually grants.
    pub extended_key_usages: &'a [Oid],
}

/// Creates a DER-encoded CSR for `spec`, signed with `key_pair`.
///
/// The subject consists of the common name only. The signature proves
/// possession of the private key belonging to the requested public key.
///
/// # Errors
///
/// Returns the `rcgen` error if encoding or signing fails.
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

    // rcgen's default subject contains the CN "rcgen self signed cert"
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, spec.common_name.to_string());

    params
        .serialize_request(key_pair)
        .map(CertificateSigningRequestDer::from)
}

/// Reasons why [`parse_csr`] rejects a CSR.
#[derive(Debug)]
pub enum CsrError {
    /// The signature does not verify against the public key in the CSR, so
    /// possession of the private key is not proven.
    InvalidSignature,
    /// The subject contains no common name.
    MissingCommonName,
    /// The subject contains more than one common name, so the identity is
    /// not unique.
    AmbiguousCommonName,
    /// The CSR contains a challenge password. EST uses it to bind the CSR to
    /// the TLS connection (`tls-unique`), and a server must verify the value if
    /// it is present (RFC 7030, section 3.5). This is not possible with TLS 1.3,
    /// for which `tls-unique` is not defined (RFC 9266), so the CSR is rejected
    /// instead of ignoring the value.
    UnsupportedChannelBinding,
    /// The CSR is not valid DER, has trailing bytes, contains more than one
    /// extended key usage extension, or uses OID arcs larger than `u64`.
    Malformed,
}

impl std::fmt::Display for CsrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidSignature => write!(f, "Invalid CSR signature"),
            Self::MissingCommonName => write!(f, "Missing common name"),
            Self::AmbiguousCommonName => write!(f, "Ambiguous common name"),
            Self::UnsupportedChannelBinding => write!(f, "Unsupported channel binding"),
            Self::Malformed => write!(f, "Malformed CSR"),
        }
    }
}

impl std::error::Error for CsrError {}

impl From<ParseError> for CsrError {
    fn from(err: ParseError) -> Self {
        match err {
            ParseError::AmbiguousCommonName => CsrError::AmbiguousCommonName,
            ParseError::MissingCommonName => CsrError::MissingCommonName,
            ParseError::Malformed => CsrError::Malformed,
        }
    }
}

/// The parts of a verified CSR that issuance needs.
///
/// The values are what the requester *asks for*. Whether they are granted is
/// decided by the caller before calling [`crate::issue_certificate`].
#[derive(Debug)]
pub struct ParsedCsr {
    /// The single common name of the subject.
    pub common_name: String,
    /// All requested extended key usages, standard and custom alike, in the
    /// order of the CSR. Empty if no extension was requested.
    pub requested_extended_key_usages: Vec<Oid>,
    /// The DER-encoded SubjectPublicKeyInfo of the requester.
    pub public_key_der: Vec<u8>,
}

/// Parses and verifies a DER-encoded CSR.
///
/// Subject attributes other than the common name are ignored.
///
/// # Errors
///
/// See [`CsrError`] for the reasons a CSR is rejected.
pub fn parse_csr(csr_der: &CertificateSigningRequestDer) -> Result<ParsedCsr, CsrError> {
    let (rest, csr) =
        X509CertificationRequest::from_der(csr_der).map_err(|_| CsrError::Malformed)?;

    if !rest.is_empty() {
        return Err(CsrError::Malformed);
    }

    // Proof of possession: without this check a requester could submit
    // someone else's public key (RFC 2986, section 3).
    csr.verify_signature()
        .map_err(|_| CsrError::InvalidSignature)?;

    let common_name = single_common_name(&csr.certification_request_info.subject)?;

    if csr
        .certification_request_info
        .iter_attributes()
        .any(|attr| attr.oid == OID_PKCS9_CHALLENGE_PASSWORD)
    {
        return Err(CsrError::UnsupportedChannelBinding);
    }

    // Collect the EKU extension from the extension request attribute.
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

    // A duplicate extension is rejected, as RFC 5280 (section 4.2) forbids
    // more than one instance of an extension in a certificate.
    let requested_extended_key_usages = match eku_extensions.as_slice() {
        [] => Vec::new(),
        [ext] => decode_extended_key_usages(ext.value)?,
        _ => return Err(CsrError::Malformed),
    };

    let public_key_der = csr.certification_request_info.subject_pki.raw.to_vec();

    Ok(ParsedCsr {
        common_name,
        requested_extended_key_usages,
        public_key_der,
    })
}

#[cfg(test)]
mod tests {
    use der::{
        Encode,
        asn1::{SetOfVec, Utf8StringRef},
    };

    use super::*;
    use crate::generate_key_pair;

    fn test_ekus() -> [Oid; 2] {
        [
            Oid::new(vec![2, 25, 1]).expect("failed generating oid"),
            Oid::new(vec![2, 25, 2]).expect("failed generating oid"),
        ]
    }

    const TEST_COMMON_NAME: &str = "Test Device 1";
    /// `challengePassword` (RFC 2985, section 5.4.1), as arcs for rcgen.
    const CHALLENGE_PASSWORD_OID: &[u64] = &[1, 2, 840, 113549, 1, 9, 7];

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
        // id-kp-clientAuth: x509-parser reports standard EKUs as booleans, not
        // in `other`, so this checks that parse_csr does not drop them
        let oids = [
            Oid::new(vec![2, 25, 1]).expect("failed generating oid"),
            Oid::new(vec![1, 3, 6, 1, 5, 5, 7, 3, 2]).expect("failed generating oid"),
        ];
        let csr_der = create_certificate_signing_request(&oids);
        let parsed = parse_csr(&csr_der).expect("failed parsing csr");
        assert_eq!(parsed.requested_extended_key_usages, oids);
    }

    #[test]
    fn tampered_csr_is_rejected() {
        let csr_der = create_certificate_signing_request(&test_ekus());
        let mut bytes = csr_der.to_vec();
        // The last byte belongs to the signature. Flipping a bit keeps the DER
        // structure valid, so the CSR fails verification, not parsing.
        *bytes.last_mut().unwrap() ^= 0x01;
        let csr_der_mut = CertificateSigningRequestDer::from(bytes);
        let parsed_result = parse_csr(&csr_der_mut);
        assert!(matches!(parsed_result, Err(CsrError::InvalidSignature)))
    }

    #[test]
    fn csr_with_challenge_password_is_rejected() {
        // `create_csr` cannot add attributes, so rcgen is used directly.
        let key_pair =
            generate_key_pair(crate::KeyAlgorithm::EcdsaP256).expect("failed generating key pair");
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, TEST_COMMON_NAME);
        // The values of a CSR attribute are always a SET (RFC 2986, section 4.1).
        let values = SetOfVec::try_from(vec![
            Utf8StringRef::new("test").expect("failed creating UTF-8 string"),
        ])
        .and_then(|values| values.to_der())
        .expect("failed encoding attribute values");
        let challenge_password = rcgen::Attribute {
            oid: CHALLENGE_PASSWORD_OID,
            values,
        };
        let csr_der = params
            .serialize_request_with_attributes(&key_pair, vec![challenge_password])
            .map(CertificateSigningRequestDer::from)
            .expect("failed creating certificate signing request");

        let result = parse_csr(&csr_der);

        assert!(
            matches!(result, Err(CsrError::UnsupportedChannelBinding)),
            "unexpected result: {result:?}"
        );
    }
}
