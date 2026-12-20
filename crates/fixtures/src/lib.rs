//! Test PKI material for the conformance suite: vendor enrollment CAs and an
//! admin CA that issue certificates and CRLs in memory.
//!
//! Keys are generated fresh on every call, and all times are passed in by the
//! caller so tests can place certificates relative to a `ManualClock`.

use std::{
    sync::atomic::{AtomicU64, Ordering::Relaxed},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use pki_common::{
    CrlSpec, EndEntitySpec, KeyAlgorithm, KeyPair, Oid, PublicKeyData, Revocation, RootCaSpec,
    create_crl, create_root_ca, generate_key_pair, issue_certificate,
};
use rustls_pki_types::{CertificateDer, CertificateRevocationListDer};

/// Fixed start time shared by all tests (2026-02-01 00:00:00 UTC).
///
/// Whole seconds only, so it survives a round trip through RFC 3339 and
/// X.509 time encodings unchanged.
pub fn test_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_769_904_000)
}

/// EKU OID that marks an enrollment certificate.
///
/// Test value only: the OR.NET draft references an enrollment OID but does
/// not assign one (open point OP2 of the thesis). It lies under the UUID arc
/// `2.25` instead of the IEEE 11073 arc so it does not claim foreign number
/// space. The mediator receives the same value through its configuration.
pub fn enrollment_oid() -> Oid {
    Oid::new(vec![2, 25, 1000]).expect("enrollment OID constant should be valid")
}

/// `id-kp-clientAuth` (RFC 5280, 4.2.1.12), used for admin certificates.
pub fn client_auth_oid() -> Oid {
    Oid::new(vec![1, 3, 6, 1, 5, 5, 7, 3, 2]).expect("client auth OID constant should be valid")
}

/// An issued end-entity certificate together with its private key.
pub struct Credential {
    /// The DER-encoded certificate.
    pub certificate: CertificateDer<'static>,
    /// The private key matching the certificate's public key.
    pub key_pair: KeyPair,
    /// Serial number of the certificate, kept so tests can revoke it via
    /// [`TestCa::crl`] without parsing the DER again.
    pub serial_number: u64,
}

/// A single-level test CA (root only, no intermediates) that stands in for a
/// vendor enrollment CA or for the hospital's admin CA.
///
/// The counters are atomic so all methods take `&self` and a CA can be shared
/// between test tasks.
pub struct TestCa {
    certificate: CertificateDer<'static>,
    key_pair: KeyPair,
    next_serial: AtomicU64,
    next_crl_number: AtomicU64,
}

impl TestCa {
    /// Creates a self-signed root CA named `"<organization> Root CA"`.
    ///
    /// # Panics
    ///
    /// Panics if key generation or signing fails.
    pub fn new(organization: &str, not_before: SystemTime, validity: Duration) -> Self {
        let test_ca_spec = RootCaSpec {
            common_name: &format!("{} Root CA", organization),
            country: "DE",
            not_before,
            organization,
            validity,
        };

        let key_pair = generate_key_pair(KeyAlgorithm::EcdsaP256)
            .expect("failed to generate key pair for test ca");

        let certificate = create_root_ca(&test_ca_spec, &key_pair)
            .expect("failed to generate root ca for test ca");

        Self {
            certificate,
            key_pair,
            next_serial: AtomicU64::new(1), // RFC 5280 requirement: positive serial numbers
            next_crl_number: AtomicU64::new(1),
        }
    }

    /// Returns the root certificate, e.g. for the administrator to trust it
    /// as an enrollment root (UC2).
    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    /// Issues an end-entity certificate with a fresh key pair and the next
    /// serial number.
    ///
    /// The certificate carries no CRL distribution point, because the mediator
    /// never fetches vendor CRLs. Pass an empty `extended_key_usages` slice to
    /// get a certificate without the enrollment OID (UC3-A3).
    ///
    /// # Panics
    ///
    /// Panics if key generation or signing fails.
    pub fn issue(
        &self,
        common_name: &str,
        extended_key_usages: &[Oid],
        not_before: SystemTime,
        validity: Duration,
    ) -> Credential {
        let key_pair =
            generate_key_pair(KeyAlgorithm::EcdsaP256).expect("failed to generate key pair");

        let spec = EndEntitySpec {
            common_name,
            crl_distribution_point_uris: &[],
            extended_key_usages,
            not_before,
            serial_number: self.next_serial.fetch_add(1, Relaxed),
            validity,
        };

        let certificate = issue_certificate(
            &spec,
            &key_pair.subject_public_key_info(),
            self.certificate(),
            &self.key_pair,
        )
        .expect("failed to issue certificate");

        Credential {
            certificate,
            key_pair,
            serial_number: spec.serial_number,
        }
    }

    /// Creates a CRL with the next CRL number that lists `revoked_serials`,
    /// each revoked at `this_update`.
    ///
    /// # Panics
    ///
    /// Panics if signing fails.
    pub fn crl(
        &self,
        revoked_serials: &[u64],
        this_update: SystemTime,
        validity: Duration,
    ) -> CertificateRevocationListDer<'static> {
        let crl_spec = CrlSpec {
            crl_number: self.next_crl_number.fetch_add(1, Relaxed),
            revocations: &revoked_serials
                .iter()
                .map(|serial| Revocation {
                    serial_number: *serial,
                    revocation_time: this_update,
                })
                .collect::<Vec<_>>(),
            this_update,
            validity,
        };

        create_crl(&crl_spec, self.certificate(), &self.key_pair).expect("failed to create crl")
    }
}

#[cfg(test)]
mod tests {
    use x509_parser::{
        asn1_rs::FromDer, certificate::X509Certificate, num_bigint::BigUint,
        revocation_list::CertificateRevocationList,
    };

    use super::*;

    #[test]
    fn serials_are_unique() {
        let root_ca = TestCa::new("Test Organization", test_time(), Duration::from_hours(1));
        let cert1 = root_ca.issue("Test Cert 1", &[], test_time(), Duration::from_hours(1));
        let cert2 = root_ca.issue("Test Cert 2", &[], test_time(), Duration::from_hours(1));

        assert_ne!(cert1.serial_number, cert2.serial_number);

        let (_, cert1_parsed) =
            X509Certificate::from_der(&cert1.certificate).expect("failed parsing test certificate");
        let (_, cert2_parsed) =
            X509Certificate::from_der(&cert2.certificate).expect("failed parsing test certificate");

        assert_eq!(cert1_parsed.serial, BigUint::from(cert1.serial_number));
        assert_eq!(cert2_parsed.serial, BigUint::from(cert2.serial_number));
    }

    #[test]
    fn crl_numbers_increase() {
        let root_ca = TestCa::new("Test Organization", test_time(), Duration::from_hours(1));
        let crl1 = root_ca.crl(&[], test_time(), Duration::from_hours(1));
        let crl2 = root_ca.crl(&[], test_time(), Duration::from_hours(1));

        let (_, crl1_parsed) =
            CertificateRevocationList::from_der(&crl1).expect("failed parsing test crl");
        let (_, crl2_parsed) =
            CertificateRevocationList::from_der(&crl2).expect("failed parsing test crl");
        assert_eq!(
            crl1_parsed.crl_number().expect("failed getting crl number"),
            &BigUint::from(1u64)
        );
        assert_eq!(
            crl2_parsed.crl_number().expect("failed getting crl number"),
            &BigUint::from(2u64)
        );
    }
}
