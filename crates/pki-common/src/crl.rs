//! Creating certificate revocation lists (CRLs, RFC 5280, section 5).

use std::time::{Duration, SystemTime};

use rcgen::{Error, Issuer, KeyIdMethod, KeyPair};
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer};
use x509_parser::{
    certificate::X509Certificate, extensions::ParsedExtension,
    oid_registry::OID_X509_EXT_SUBJECT_KEY_IDENTIFIER, prelude::FromDer,
};

/// A revoked certificate as listed in a CRL.
pub struct Revocation {
    /// Serial number of the revoked certificate.
    pub serial_number: u64,
    /// Time the CA processed the revocation. X.509 stores whole seconds,
    /// fractions are dropped.
    pub revocation_time: SystemTime,
}

/// Content of a CRL created by [`create_crl`].
pub struct CrlSpec<'a> {
    /// Sequence number of this CRL. It must increase strictly for each CRL of
    /// the same CA (RFC 5280, section 5.2.3), so relying parties can tell a
    /// newer CRL from an older one. Assigning it is the caller's
    /// responsibility.
    pub crl_number: u64,
    /// Issue time of the CRL. X.509 stores whole seconds, fractions are
    /// dropped.
    pub this_update: SystemTime,
    /// Lifetime of the CRL, starting at `this_update`. Determines
    /// `next_update`.
    pub validity: Duration,
    /// All certificates of the CA revoked at `this_update`. May be empty.
    pub revocations: &'a [Revocation],
}

/// Creates a complete CRL for `spec`, signed by the CA certificate `ca_cert`
/// with its key `signing_key`.
///
/// # Errors
///
/// Returns [`Error::CouldNotParseCertificate`] if `ca_cert` cannot be parsed
/// or has no subject key identifier. Returns the `rcgen` error if `validity`
/// is zero, if `ca_cert` lacks the key usage `cRLSign`, or if encoding or
/// signing fails.
pub fn create_crl(
    spec: &CrlSpec,
    ca_cert: &CertificateDer,
    signing_key: &KeyPair,
) -> Result<CertificateRevocationListDer<'static>, Error> {
    let issuer = Issuer::from_ca_cert_der(ca_cert, signing_key)?;

    let list_params = rcgen::CertificateRevocationListParams {
        crl_number: spec.crl_number.into(),
        this_update: time::OffsetDateTime::from(spec.this_update),
        next_update: time::OffsetDateTime::from(spec.this_update + spec.validity),
        issuing_distribution_point: None,
        revoked_certs: spec
            .revocations
            .iter()
            .map(|revocation| rcgen::RevokedCertParams {
                serial_number: revocation.serial_number.into(),
                revocation_time: time::OffsetDateTime::from(revocation.revocation_time),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::PreSpecified(subject_key_identifier(ca_cert)?),
    };

    list_params
        .signed_by(&issuer)
        .map(CertificateRevocationListDer::from)
}

/// Reads the subject key identifier of `certificate`.
///
/// Unlike rcgen, which computes a replacement if the extension is missing,
/// this fails: a CA certificate without subject key identifier violates
/// RFC 5280 (section 4.2.1.2), and a computed value might match no
/// certificate.
fn subject_key_identifier(certificate: &CertificateDer) -> Result<Vec<u8>, Error> {
    let (_, certificate) =
        X509Certificate::from_der(certificate).map_err(|_| Error::CouldNotParseCertificate)?;

    match certificate
        .get_extension_unique(&OID_X509_EXT_SUBJECT_KEY_IDENTIFIER)
        .map_err(|_| Error::CouldNotParseCertificate)?
        .map(|ext| ext.parsed_extension())
    {
        Some(ParsedExtension::SubjectKeyIdentifier(ski)) => Ok(ski.0.to_vec()),
        _ => Err(Error::CouldNotParseCertificate),
    }
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;
    use x509_parser::revocation_list::CertificateRevocationList;

    use crate::{KeyAlgorithm, RootCaSpec, create_root_ca, generate_key_pair};

    use super::*;

    fn test_time() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_769_904_000)
    }

    #[test]
    fn crl_aki_matches_issuer_ski() {
        let crl_spec = CrlSpec {
            crl_number: 1,
            this_update: test_time(),
            validity: Duration::from_hours(1),
            revocations: &[],
        };
        let root_ca_spec = RootCaSpec {
            country: "DE",
            organization: "Test Organization",
            common_name: "Test Root CA",
            not_before: test_time(),
            validity: Duration::from_hours(365 * 24),
        };
        let signing_key =
            generate_key_pair(KeyAlgorithm::EcdsaP256).expect("failed generating key pair");
        let ca_cert =
            create_root_ca(&root_ca_spec, &signing_key).expect("failed generating ca cert");

        let crl = create_crl(&crl_spec, &ca_cert, &signing_key).expect("failed creating crl");
        let (_, crl_parsed) =
            CertificateRevocationList::from_der(&crl).expect("failed parsing the crl");

        let aki = crl_parsed
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::AuthorityKeyIdentifier(aki) => Some(aki),
                _ => None,
            })
            .expect("CRL has no AKI");

        let (_, ca_cert_parsed) =
            X509Certificate::from_der(&ca_cert).expect("failed parsing ca certificate");
        let ski = ca_cert_parsed
            .extensions()
            .iter()
            .find_map(|ext| match ext.parsed_extension() {
                ParsedExtension::SubjectKeyIdentifier(ski) => Some(ski),
                _ => None,
            })
            .expect("ca cert has no SKI");

        assert_eq!(aki.key_identifier.as_ref().map(|k| k.0), Some(ski.0));
    }
}
