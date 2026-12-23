//! Certs-only CMS messages (RFC 5652): a `SignedData` structure that carries
//! certificates but neither content nor signatures. EST uses this format to
//! return certificates (RFC 7030, sections 4.1.3 and 4.2.3).

use cms::{
    cert::{CertificateChoices, x509::Certificate},
    content_info::{CmsVersion, ContentInfo},
    signed_data::{CertificateSet, EncapsulatedContentInfo, SignedData, SignerInfos},
};
use der::{
    Any, Decode, Encode,
    asn1::SetOfVec,
    oid::db::rfc5911::{ID_DATA, ID_SIGNED_DATA},
};
use rustls_pki_types::CertificateDer;

/// Reasons why a certs-only message cannot be created or read.
#[derive(Debug)]
pub enum CmsError {
    /// The DER data cannot be read or written.
    Der(der::Error),
    /// The data is valid DER, but no certs-only message.
    NotCertsOnly,
}

impl std::fmt::Display for CmsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Der(e) => write!(f, "invalid DER: {e}"),
            Self::NotCertsOnly => write!(f, "not a certs-only message"),
        }
    }
}

impl std::error::Error for CmsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Der(e) => Some(e),
            Self::NotCertsOnly => None,
        }
    }
}

impl From<der::Error> for CmsError {
    fn from(err: der::Error) -> Self {
        CmsError::Der(err)
    }
}

/// Encodes `certificates` as a DER-encoded certs-only message.
///
/// # Errors
///
/// Returns [`CmsError::Der`] if a certificate cannot be parsed, if two
/// certificates are identical, or if encoding fails.
pub fn encode_certs_only(certificates: &[CertificateDer]) -> Result<Vec<u8>, CmsError> {
    let certificate_choices = certificates
        .iter()
        .map(|certificate| {
            Certificate::from_der(certificate)
                .map(CertificateChoices::Certificate)
                .map_err(CmsError::from)
        })
        .collect::<Result<Vec<_>, CmsError>>()?;

    // Nothing is signed, so everything related to signatures stays empty.
    let signed_data = SignedData {
        version: CmsVersion::V1,
        digest_algorithms: SetOfVec::new(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: ID_DATA,
            econtent: None,
        },
        certificates: Some(CertificateSet(SetOfVec::try_from(certificate_choices)?)),
        crls: None,
        signer_infos: SignerInfos(SetOfVec::new()),
    };

    let content_info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::encode_from(&signed_data)?,
    };

    Ok(content_info.to_der()?)
}

/// Reads the certificates from a DER-encoded certs-only message.
///
/// The certificates are not verified, and their order carries no meaning.
///
/// # Errors
///
/// Returns [`CmsError::Der`] if the message cannot be parsed and
/// [`CmsError::NotCertsOnly`] if it is no `SignedData`, contains no
/// certificates field or holds anything but X.509 certificates in it.
pub fn parse_certs_only(message: &[u8]) -> Result<Vec<CertificateDer<'static>>, CmsError> {
    let content_info = ContentInfo::from_der(message)?;
    if content_info.content_type != ID_SIGNED_DATA {
        return Err(CmsError::NotCertsOnly);
    }

    let signed_data = content_info.content.decode_as::<SignedData>()?;
    let certificate_set = signed_data.certificates.ok_or(CmsError::NotCertsOnly)?;

    certificate_set
        .0
        .iter()
        .map(|choice| match choice {
            CertificateChoices::Certificate(certificate) => {
                Ok(CertificateDer::from(certificate.to_der()?))
            }
            _ => Err(CmsError::NotCertsOnly),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use crate::{KeyAlgorithm, RootCaSpec, create_root_ca, generate_key_pair};

    use super::*;

    fn test_certificate() -> CertificateDer<'static> {
        let key_pair =
            generate_key_pair(KeyAlgorithm::EcdsaP256).expect("failed generating key pair");
        let spec = RootCaSpec {
            country: "DE",
            organization: "Test Organization",
            common_name: "Test Root CA",
            not_before: UNIX_EPOCH + Duration::from_secs(1_769_904_000),
            validity: Duration::from_hours(1),
        };
        create_root_ca(&spec, &key_pair).expect("failed creating certificate")
    }

    #[test]
    fn certs_only_roundtrips() {
        let certificate = test_certificate();

        let message = encode_certs_only(std::slice::from_ref(&certificate))
            .expect("failed encoding certs-only message");
        let parsed = parse_certs_only(&message).expect("failed parsing certs-only message");

        assert_eq!(parsed, vec![certificate]);
    }

    #[test]
    fn garbage_is_no_certs_only_message() {
        let result = parse_certs_only(&[1, 2, 3]);

        assert!(
            matches!(result, Err(CmsError::Der(_))),
            "unexpected result: {result:?}"
        );
    }

    #[test]
    fn other_content_type_is_no_certs_only_message() {
        let content_info = ContentInfo {
            content_type: ID_DATA,
            content: Any::null(),
        };
        let message = content_info.to_der().expect("failed encoding message");

        let result = parse_certs_only(&message);

        assert!(
            matches!(result, Err(CmsError::NotCertsOnly)),
            "unexpected result: {result:?}"
        );
    }
}
