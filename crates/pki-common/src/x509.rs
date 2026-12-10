use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, Error, ExtendedKeyUsagePurpose,
    IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, SignatureAlgorithm,
};
use rustls_pki_types::CertificateDer;
use std::time::{Duration, SystemTime};

use crate::Oid;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlgorithm {
    EcdsaP256,
}

pub struct RootCaSpec<'a> {
    pub country: &'a str,
    pub organization: &'a str,
    pub common_name: &'a str,
    pub not_before: SystemTime,
    pub validity: Duration,
}
impl KeyAlgorithm {
    fn to_rcgen_algorithm(self) -> &'static SignatureAlgorithm {
        match self {
            KeyAlgorithm::EcdsaP256 => &PKCS_ECDSA_P256_SHA256,
        }
    }
}

pub fn generate_key_pair(algorithm: KeyAlgorithm) -> Result<KeyPair, Error> {
    KeyPair::generate_for(algorithm.to_rcgen_algorithm())
}

pub fn create_root_ca(
    root_ca_spec: &RootCaSpec,
    key_pair: &KeyPair,
) -> Result<CertificateDer<'static>, Error> {
    let mut params = CertificateParams::default();

    params.distinguished_name = DistinguishedName::new(); // removes rcgen default CN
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

pub struct EndEntitySpec<'a> {
    pub common_name: &'a str,
    pub extended_key_usages: &'a [Oid],
    pub serial_number: u64,
    pub not_before: SystemTime,
    pub validity: Duration,
}

pub fn issue_certificate(
    spec: &EndEntitySpec,
    spki_der: &[u8],
    ca_cert: &CertificateDer,
    signing_key: &KeyPair,
) -> Result<CertificateDer<'static>, Error> {
    let public_key = rcgen::SubjectPublicKeyInfo::from_der(spki_der)?;
    let issuer = Issuer::from_ca_cert_der(ca_cert, signing_key)?;

    let mut params = CertificateParams::default();

    params.distinguished_name = DistinguishedName::new(); // removes rcgen default CN
    params
        .distinguished_name
        .push(DnType::CommonName, spec.common_name);

    params.not_before = time::OffsetDateTime::from(spec.not_before);
    params.not_after = time::OffsetDateTime::from(spec.not_before + spec.validity);

    params.is_ca = IsCa::ExplicitNoCa;
    params.extended_key_usages = spec
        .extended_key_usages
        .iter()
        .map(Oid::to_rcgen_eku)
        .collect::<Vec<ExtendedKeyUsagePurpose>>();

    params.use_authority_key_identifier_extension = true;
    params.serial_number = Some(spec.serial_number.into());
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];

    params
        .signed_by(&public_key, &issuer)
        .map(CertificateDer::from)
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use super::*;
    use ::time::OffsetDateTime;
    use x509_parser::prelude::*;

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

    fn generate_root_certificate() -> CertificateDer<'static> {
        let root_ca_spec = generate_root_ca_spec();
        let key_pair = generate_key_pair(KeyAlgorithm::EcdsaP256).expect("key generation failed");
        create_root_ca(&root_ca_spec, &key_pair).expect("certificate generation failed")
    }

    #[test]
    fn root_ca_has_expected_subject() {
        let root_certificate = generate_root_certificate();
        let (rest, cert) = X509Certificate::from_der(&root_certificate).expect("parse failed");

        assert!(rest.is_empty());
        assert_eq!(
            cert.subject().to_string(),
            "C=DE, O=Test Organization, CN=Test Root CA"
        );
    }

    #[test]
    fn root_ca_is_marked_as_ca() {
        let root_certificate = generate_root_certificate();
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
        let root_certificate = generate_root_certificate();
        let (_, cert) = X509Certificate::from_der(&root_certificate).expect("parse failed");

        let not_before = cert.validity().not_before.timestamp();
        let not_after = cert.validity().not_after.timestamp();

        let spec_not_before = OffsetDateTime::from(root_spec.not_before).unix_timestamp();
        let spec_not_after =
            OffsetDateTime::from(root_spec.not_before + root_spec.validity).unix_timestamp();

        assert_eq!(not_before, spec_not_before);
        assert_eq!(not_after, spec_not_after);
    }
}
