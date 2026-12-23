//! Key generation and issuance of X.509 certificates (RFC 5280).
//!
//! The certificate hierarchy is single-level: a root CA issues end-entity
//! certificates directly, without intermediate CAs.

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, Error, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SanType, SignatureAlgorithm
};
use rustls_pki_types::CertificateDer;
use std::time::{Duration, SystemTime};
use x509_parser::{
    asn1_rs::FromDer, certificate::X509Certificate, oid_registry::OID_X509_EXT_EXTENDED_KEY_USAGE,
};

use crate::{
    Oid,
    parse::{ParseError, decode_extended_key_usages, single_common_name},
};

/// Supported key and signature algorithms.
///
/// The enum keeps `rcgen`'s algorithm types out of the public API and is the
/// single place to add further algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    /// ECDSA on the NIST P-256 curve with SHA-256.
    EcdsaP256,
}

/// Content of a self-signed root CA certificate created by [`create_root_ca`].
pub struct RootCaSpec<'a> {
    /// Subject country, two-letter code.
    pub country: &'a str,
    /// Subject organization.
    pub organization: &'a str,
    /// Subject common name.
    pub common_name: &'a str,
    /// Start of validity. X.509 stores whole seconds, fractions are dropped.
    pub not_before: SystemTime,
    /// Length of validity, starting at `not_before`.
    pub validity: Duration,
}

impl KeyAlgorithm {
    fn to_rcgen_algorithm(self) -> &'static SignatureAlgorithm {
        match self {
            KeyAlgorithm::EcdsaP256 => &PKCS_ECDSA_P256_SHA256,
        }
    }
}

/// Generates a new key pair for `algorithm`.
///
/// # Errors
///
/// Returns an error if the crypto provider fails to generate the key.
pub fn generate_key_pair(algorithm: KeyAlgorithm) -> Result<KeyPair, Error> {
    KeyPair::generate_for(algorithm.to_rcgen_algorithm())
}

/// Creates a self-signed root CA certificate for `root_ca_spec`.
///
/// The certificate is marked as CA (critical basic constraints) and may only
/// sign certificates and CRLs (critical key usage `keyCertSign`, `cRLSign`).
/// The serial number is derived by `rcgen` from the public key.
///
/// # Errors
///
/// Returns the `rcgen` error if encoding or signing fails.
pub fn create_root_ca(
    root_ca_spec: &RootCaSpec,
    key_pair: &KeyPair,
) -> Result<CertificateDer<'static>, Error> {
    let mut params = CertificateParams::default();

    // rcgen's default subject contains the CN "rcgen self signed cert"
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CountryName, root_ca_spec.country.to_string());
    params.distinguished_name.push(
        DnType::OrganizationName,
        root_ca_spec.organization.to_string(),
    );
    params
        .distinguished_name
        .push(DnType::CommonName, root_ca_spec.common_name.to_string());

    // Validity
    let not_after = root_ca_spec.not_before + root_ca_spec.validity;

    params.not_before = time::OffsetDateTime::from(root_ca_spec.not_before);
    params.not_after = time::OffsetDateTime::from(not_after);

    // CA extensions
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];

    // Self-sign certificate
    params.self_signed(key_pair).map(CertificateDer::from)
}

/// Content of an end-entity certificate issued by [`issue_certificate`].
///
/// All values are chosen by the issuer. Requested values from a CSR are only
/// copied here after the caller has decided to grant them.
pub struct EndEntitySpec<'a> {
    /// Subject common name, the identity of the certificate holder.
    pub common_name: &'a str,
    /// Extended key usages to grant.
    pub extended_key_usages: &'a [Oid],
    /// Serial number, which must be unique per issuing CA (RFC 5280,
    /// section 4.1.2.2). Assigning it is the caller's responsibility.
    pub serial_number: u64,
    /// Start of validity. X.509 stores whole seconds, fractions are dropped.
    pub not_before: SystemTime,
    /// Length of validity, starting at `not_before`.
    pub validity: Duration,
    /// URIs of the CRL distribution point.
    pub crl_distribution_point_uris: &'a [&'a str],
    pub dns_names: &'a [&'a str],
}

/// Issues an end-entity certificate for the public key `spki_der`, signed by
/// the CA certificate `ca_cert` with its key `signing_key`.
///
/// # Errors
///
/// Returns the `rcgen` error if `spki_der` or `ca_cert` cannot be parsed, or
/// if encoding or signing fails.
pub fn issue_certificate(
    spec: &EndEntitySpec,
    spki_der: &[u8],
    ca_cert: &CertificateDer,
    signing_key: &KeyPair,
) -> Result<CertificateDer<'static>, Error> {
    let public_key = rcgen::SubjectPublicKeyInfo::from_der(spki_der)?;
    let issuer = Issuer::from_ca_cert_der(ca_cert, signing_key)?;

    let mut params = CertificateParams::default();

    // rcgen's default subject contains the CN "rcgen self signed cert"
    params.distinguished_name = DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, spec.common_name);

    params.subject_alt_names = spec
        .dns_names
        .iter()
        .map(|name| Ok(SanType::DnsName((*name).try_into()?)))
        .collect::<Result<Vec<_>, Error>>()?;

    params.not_before = time::OffsetDateTime::from(spec.not_before);
    params.not_after = time::OffsetDateTime::from(spec.not_before + spec.validity);

    // Writes basic constraints with cA=FALSE instead of omitting them, so the
    // certificate states explicitly that it is no CA.
    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = spec
        .extended_key_usages
        .iter()
        .map(Oid::to_rcgen_eku)
        .collect::<Vec<ExtendedKeyUsagePurpose>>();

    // RFC 5280 (section 4.2.1.1) requires the authority key identifier in all
    // certificates except self-signed CA certificates. rcgen omits it by
    // default.
    params.use_authority_key_identifier_extension = true;
    // Set explicitly: by default rcgen derives the serial from a hash of the
    // public key. A renewal with the same key would then repeat the serial,
    // which violates RFC 5280 and makes revocation by serial ambiguous.
    params.serial_number = Some(spec.serial_number.into());
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

    if !spec.crl_distribution_point_uris.is_empty() {
        params.crl_distribution_points = vec![rcgen::CrlDistributionPoint {
            uris: spec
                .crl_distribution_point_uris
                .iter()
                .map(|uri| uri.to_string())
                .collect(),
        }];
    }

    params
        .signed_by(&public_key, &issuer)
        .map(CertificateDer::from)
}

/// Reasons why [`parse_certificate`] rejects a certificate.
#[derive(Debug)]
pub enum CertificateError {
    /// The subject contains no common name.
    MissingCommonName,
    /// The subject contains more than one common name, so the identity is
    /// not unique.
    AmbiguousCommonName,
    /// The certificate is not valid DER, has trailing bytes, contains more than one
    /// extended key usage extension, or uses OID arcs larger than `u64`.
    Malformed,
}

impl std::fmt::Display for CertificateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingCommonName => write!(f, "missing common name"),
            Self::AmbiguousCommonName => write!(f, "ambiguous common name"),
            Self::Malformed => write!(f, "malformed certificate"),
        }
    }
}

impl std::error::Error for CertificateError {}

impl From<ParseError> for CertificateError {
    fn from(err: ParseError) -> Self {
        match err {
            ParseError::AmbiguousCommonName => CertificateError::AmbiguousCommonName,
            ParseError::MissingCommonName => CertificateError::MissingCommonName,
            ParseError::Malformed => CertificateError::Malformed,
        }
    }
}

/// The parts of a certificate needed by the mediator: the common name as
/// device identity and the extended key usages to look for the enrollment
/// OID.
///
/// Everything else is left out on purpose. Signature, issuer, validity
/// period and CA constraints are checked by chain validation (webpki).
/// Exposing them here as well would create a second source of truth
/// that could disagree with that check. The public key is not needed,
/// since an issued certificate takes its key from the CSR.
///
/// The values are read without verification and are only meaningful
/// after the chain has been validated.
#[derive(Debug)]
pub struct ParsedCertificate {
    /// The single common name of the subject.
    pub common_name: String,
    /// All extended key usages, standard and custom alike.
    /// Empty if the certificate has no extended key usage extension.
    pub extended_key_usages: Vec<Oid>,
}

/// Parses a DER-encoded certificate. The signature is not verified: that is
/// done when validating the chain.
///
/// # Errors
///
/// See [`CertificateError`] for the reasons a certificate is rejected.
pub fn parse_certificate(
    certificate: &CertificateDer,
) -> Result<ParsedCertificate, CertificateError> {
    let (rest, certificate) =
        X509Certificate::from_der(certificate).map_err(|_| CertificateError::Malformed)?;

    if !rest.is_empty() {
        return Err(CertificateError::Malformed);
    }

    let common_name = single_common_name(&certificate.subject)?;

    let extended_key_usages = match certificate
        .get_extension_unique(&OID_X509_EXT_EXTENDED_KEY_USAGE)
        .map_err(|_| CertificateError::Malformed)?
    {
        Some(extension) => decode_extended_key_usages(extension.value)?,
        None => Vec::new(),
    };

    Ok(ParsedCertificate {
        common_name,
        extended_key_usages,
    })
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;
    use ::time::OffsetDateTime;
    use rcgen::PublicKeyData;
    use x509_parser::{
        num_bigint::BigUint, oid_registry::OID_X509_EXT_CRL_DISTRIBUTION_POINTS, prelude::*,
    };

    const TEST_COMMON_NAME: &str = "Test Device 1";
    const TEST_SERIAL: u64 = 42;
    // deliberately shorter than the root's validity, so a mix-up shows in the tests
    const TEST_END_ENTITY_VALIDITY: Duration = Duration::from_secs(30 * 24 * 60 * 60);

    fn test_end_entity_not_before() -> SystemTime {
        // 2026-02-01T00:00:00Z, inside the root's validity and distinct from its not_before
        UNIX_EPOCH + Duration::from_secs(1_769_904_000)
    }

    fn test_ekus() -> [Oid; 2] {
        [
            Oid::new(vec![2, 25, 1]).expect("failed generating oid"),
            Oid::new(vec![2, 25, 2]).expect("failed generating oid"),
        ]
    }

    const TEST_DNS_NAMES: &[&str] = &["mediator.test"];
    const TEST_CRL_URIS: &[&str] = &["http://mediator.local/crl", "http://backup.local/crl"];

    fn generate_root_ca_spec() -> RootCaSpec<'static> {
        RootCaSpec {
            country: "DE",
            organization: "Test Organization",
            common_name: "Test Root CA",
            // 2026-01-01T00:00:00Z, whole seconds because X.509 stores no fractions
            not_before: UNIX_EPOCH + Duration::from_secs(1_767_225_600),
            validity: Duration::from_secs(365 * 24 * 60 * 60),
        }
    }

    fn generate_root_certificate() -> (CertificateDer<'static>, KeyPair) {
        let root_ca_spec = generate_root_ca_spec();
        let key_pair = generate_key_pair(KeyAlgorithm::EcdsaP256).expect("key generation failed");
        (
            create_root_ca(&root_ca_spec, &key_pair).expect("certificate generation failed"),
            key_pair,
        )
    }

    fn issue_test_certificate() -> (CertificateDer<'static>, CertificateDer<'static>) {
        issue_test_certificate_with(&test_ekus(), TEST_DNS_NAMES)
    }

    fn issue_test_certificate_with(
        ekus: &[Oid],
        dns_names: &[&str],
    ) -> (CertificateDer<'static>, CertificateDer<'static>) {
        let (root_certificate, root_key_pair) = generate_root_certificate();
        let spec = EndEntitySpec {
            common_name: TEST_COMMON_NAME,
            extended_key_usages: ekus,
            serial_number: TEST_SERIAL,
            not_before: test_end_entity_not_before(),
            validity: TEST_END_ENTITY_VALIDITY,
            crl_distribution_point_uris: TEST_CRL_URIS,
            dns_names,
        };
        let spki_der = generate_key_pair(KeyAlgorithm::EcdsaP256)
            .expect("failed generating key pair for end certificate")
            .subject_public_key_info();

        let end_entity_certificate =
            issue_certificate(&spec, &spki_der, &root_certificate, &root_key_pair)
                .expect("failed issuing end entity certificate");
        (end_entity_certificate, root_certificate)
    }

    #[test]
    fn root_ca_has_expected_subject() {
        let (root_certificate, _) = generate_root_certificate();
        let (rest, cert) = X509Certificate::from_der(&root_certificate).expect("parse failed");

        assert!(rest.is_empty());
        assert_eq!(
            cert.subject().to_string(),
            "C=DE, O=Test Organization, CN=Test Root CA"
        );
    }

    #[test]
    fn root_ca_is_marked_as_ca() {
        let (root_certificate, _) = generate_root_certificate();
        let (_, cert) = X509Certificate::from_der(&root_certificate).expect("parse failed");

        let constraints = cert
            .basic_constraints()
            .expect("basic constraints duplicate or unparsable")
            .expect("basic constraints missing");

        assert!(constraints.critical);
        assert!(constraints.value.ca);

        let key_usage = cert
            .key_usage()
            .expect("key usage duplicate or unparsable")
            .expect("key usage missing");

        assert!(key_usage.critical);
        // exactly keyCertSign (bit 5) and cRLSign (bit 6), nothing else
        assert_eq!(key_usage.value.flags, (1 << 5) | (1 << 6));
    }

    #[test]
    fn root_ca_validity_matches_spec() {
        let root_spec = generate_root_ca_spec();
        let (root_certificate, _) = generate_root_certificate();
        let (_, cert) = X509Certificate::from_der(&root_certificate).expect("parse failed");

        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();

        let spec_not_before = OffsetDateTime::from(root_spec.not_before).unix_timestamp();
        let spec_not_after =
            OffsetDateTime::from(root_spec.not_before + root_spec.validity).unix_timestamp();

        assert_eq!(not_before, spec_not_before);
        assert_eq!(not_after, spec_not_after);
    }

    #[test]
    fn end_entity_has_requested_fields() {
        let (end_entity_der, _) = issue_test_certificate();
        let (_, cert) =
            X509Certificate::from_der(&end_entity_der).expect("failed parsing end entity der");
        assert_eq!(
            cert.subject().to_string(),
            format!("CN={}", TEST_COMMON_NAME)
        );
        assert_eq!(cert.serial, BigUint::from(TEST_SERIAL));
        let parsed_oids = cert
            .extended_key_usage()
            .expect("EKU extension duplicate or unparsable")
            .expect("EKU extension missing")
            .value
            .other
            .iter()
            .map(|oid| oid.to_id_string())
            .collect::<Vec<_>>();
        let provided_oids = test_ekus()
            .iter()
            .map(|oids| oids.to_string())
            .collect::<Vec<_>>();
        assert_eq!(parsed_oids, provided_oids);
    }

    #[test]
    fn end_entity_is_not_ca() {
        let (end_entity_der, _) = issue_test_certificate();
        let (_, cert) =
            X509Certificate::from_der(&end_entity_der).expect("failed parsing end entity der");

        let constraints = cert
            .basic_constraints()
            .expect("basic constraints duplicate or unparsable")
            .expect("basic constraints missing");

        assert!(!constraints.value.ca);

        let key_usage = cert
            .key_usage()
            .expect("key usage duplicate or unparsable")
            .expect("key usage missing");

        assert!(key_usage.critical);
        // digitalSignature (bit 0) only
        assert_eq!(key_usage.value.flags, 1 << 0);
    }

    #[test]
    fn end_entity_issuer_matches_root() {
        let (end_entity_der, root_der) = issue_test_certificate();
        let (_, end_entity_cert) =
            X509Certificate::from_der(&end_entity_der).expect("failed parsing end entity der");
        let (_, root_cert) = X509Certificate::from_der(&root_der).expect("failed parsing root der");

        assert_eq!(
            end_entity_cert.issuer().to_string(),
            root_cert.subject().to_string()
        );
    }

    #[test]
    fn end_entity_validity_matches_spec() {
        let (end_entity_der, _) = issue_test_certificate();
        let (_, cert) =
            X509Certificate::from_der(&end_entity_der).expect("failed parsing end entity der");

        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();

        let spec_not_before = OffsetDateTime::from(test_end_entity_not_before()).unix_timestamp();
        let spec_not_after =
            OffsetDateTime::from(test_end_entity_not_before() + TEST_END_ENTITY_VALIDITY)
                .unix_timestamp();

        assert_eq!(not_before, spec_not_before);
        assert_eq!(not_after, spec_not_after);
    }

    #[test]
    fn end_entity_has_crl_distribution_point() {
        let (end_entity_der, _) = issue_test_certificate();
        let (_, cert) =
            X509Certificate::from_der(&end_entity_der).expect("failed parsing end entity der");

        let extension = cert
            .get_extension_unique(&OID_X509_EXT_CRL_DISTRIBUTION_POINTS)
            .expect("crl distribution points extension duplicate or unparsable")
            .expect("no crl distribution points provided")
            .parsed_extension();
        let points = match extension {
            ParsedExtension::CRLDistributionPoints(dst_points) => dst_points,
            _ => panic!("unexpected extension type"),
        };
        let [point] = points.as_slice() else {
            panic!("expected exactly one distribution point")
        };
        let Some(DistributionPointName::FullName(names)) = &point.distribution_point else {
            panic!("distribution point has no full name");
        };

        assert_eq!(
            names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::URI(uri) => Some(*uri),
                    _ => None,
                })
                .collect::<Vec<_>>(),
            TEST_CRL_URIS
        );
    }

    #[test]
    fn parsed_certificate_roundtrips() {
        let (certificate, _) = issue_test_certificate();
        let parsed = parse_certificate(&certificate).expect("failed parsing certificate");
        assert_eq!(parsed.extended_key_usages, test_ekus());
        assert_eq!(parsed.common_name, TEST_COMMON_NAME);
    }

    #[test]
    fn certificate_without_eku_has_none() {
        let (root_certificate, _) = generate_root_certificate();
        assert!(
            parse_certificate(&root_certificate)
                .expect("failed parsing root certificate")
                .extended_key_usages
                .is_empty()
        );
    }

    #[test]
    fn garbage_certificate_is_malformed() {
        assert!(matches!(
            parse_certificate(&CertificateDer::from(vec![1, 2, 3])),
            Err(CertificateError::Malformed)
        ));
    }

    #[test]
    fn standard_ekus_are_reported() {
        // clientAuth is a standard purpose that x509-parser's
        // `ExtendedKeyUsage` would only expose as a boolean.
        let client_auth = Oid::new(vec![1, 3, 6, 1, 5, 5, 7, 3, 2]).expect("failed creating OID");
        let (certificate, _) =
            issue_test_certificate_with(std::slice::from_ref(&client_auth), TEST_DNS_NAMES);

        assert_eq!(
            parse_certificate(&certificate)
                .expect("failed parsing certificate")
                .extended_key_usages,
            vec![client_auth]
        );
    }

    #[test]
    fn end_entity_has_dns_name() {
        let (end_entity_der, _) = issue_test_certificate();
        let (_, cert) =
            X509Certificate::from_der(&end_entity_der).expect("failed parsing end entity der");

        let san = cert
            .subject_alternative_name()
            .expect("san extension duplicate or unparsable")
            .expect("san extension missing");

        assert_eq!(
            san.value.general_names,
            vec![GeneralName::DNSName("mediator.test")]
        );
    }

    #[test]
    fn end_entity_without_dns_names_has_no_san() {
        let (end_entity_der, _) = issue_test_certificate_with(&test_ekus(), &[]);
        let (_, cert) =
            X509Certificate::from_der(&end_entity_der).expect("failed parsing end entity der");

        let san = cert
            .subject_alternative_name()
            .expect("san extension duplicate or unparsable");

        assert!(san.is_none(), "unexpected san extension: {san:?}");
    }
}
