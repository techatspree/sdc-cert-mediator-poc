//! Shared setup for the unit tests of this crate.

use std::{path::Path, time::Duration};

use fixtures::{TestCa, enrollment_oid, test_time};
use pki_common::{
    KeyAlgorithm, KeyPair, ManualClock, Oid, RootCaSpec, create_root_ca, generate_key_pair,
};
use rustls_pki_types::CertificateDer;
use tempfile::TempDir;

use crate::{
    audit::Actor,
    decision::{self, MediatorRootConfig},
    enrollment::EnrollmentConfig,
    store::{KnownIdentity, Store},
};

/// A fresh store in its own temporary directory and a clock set to
/// [`test_time`]. Every test creates its own, so tests share no state.
pub(crate) struct TestEnv {
    // Fields are dropped in declaration order: the database is closed before
    // the directory is deleted.
    pub store: Store,
    pub clock: ManualClock,
    dir: TempDir,
}

impl TestEnv {
    pub fn new() -> Self {
        let dir = tempfile::tempdir().expect("failed creating temp dir");
        let store = Store::open(dir.path()).expect("failed opening store");
        Self {
            store,
            clock: ManualClock::new(test_time()),
            dir,
        }
    }

    /// Closes the store and opens it again on the same directory, like a
    /// restart of the mediator.
    pub fn reopen(self) -> Self {
        let Self { store, clock, dir } = self;
        drop(store);
        let store = Store::open(dir.path()).expect("failed reopening store");
        Self { store, clock, dir }
    }

    /// The data directory of the store.
    pub fn data_dir(&self) -> &Path {
        self.dir.path()
    }

    /// Stores a fresh self-signed root as enrollment root and returns its id.
    pub fn create_enrollment_root(&self) -> i64 {
        let (certificate, _) = self_signed_root();
        self.store
            .add_enrollment_root("Test Enrollment Root", &certificate)
            .expect("failed adding enrollment root")
    }

    /// Stores `identity` as approved under a fresh enrollment root.
    pub fn create_approved_identity(&self, identity: &str) -> KnownIdentity {
        let root_id = self.create_enrollment_root();
        let identity = KnownIdentity {
            enrollment_root_id: root_id,
            identity: identity.to_string(),
            approved: true,
        };

        self.store
            .create_or_approve_identity(&identity.identity, root_id)
            .expect("failed creating approved identity");

        identity
    }

    /// Trusts the root of `ca` as enrollment root, as an administrator would, and
    /// returns its id. This also writes an audit record.
    pub fn trust(&self, ca: &TestCa) -> i64 {
        decision::trust_enrollment_root(
            &self.store,
            "Test Manufacturer",
            ca.certificate(),
            &self.clock,
            administrator(),
        )
        .expect("failed trusting enrollment root certificate")
    }
}

/// The administrator used as actor in the tests.
pub(crate) fn administrator() -> Actor {
    Actor::Administrator {
        name: "Alice".to_string(),
    }
}

/// Settings for the mediator root.
pub(crate) fn mediator_root_config() -> MediatorRootConfig {
    MediatorRootConfig {
        organization: "Test Organization".to_string(),
        common_name: "Test Mediator".to_string(),
        validity: Duration::from_hours(365 * 24),
    }
}

/// An enrollment CA of a manufacturer, valid from [`test_time`].
pub(crate) fn manufacturer_ca() -> TestCa {
    TestCa::new("Test Manufacturer", test_time(), Duration::from_hours(1))
}

/// A self-signed root certificate with its key. A new key on every call, so
/// two calls give two different certificates.
pub(crate) fn self_signed_root() -> (CertificateDer<'static>, KeyPair) {
    let key_pair = generate_key_pair(KeyAlgorithm::EcdsaP256).expect("failed generating key pair");
    let spec = RootCaSpec {
        country: "DE",
        organization: "Test Organization",
        common_name: "Test Root CA",
        not_before: test_time(),
        validity: Duration::from_hours(365 * 24),
    };
    let certificate = create_root_ca(&spec, &key_pair).expect("failed creating root certificate");
    (certificate, key_pair)
}

/// Bytes that are no X.509 certificate.
pub(crate) fn garbage_certificate() -> CertificateDer<'static> {
    CertificateDer::from(vec![1, 2, 3])
}

/// Extended key usage the mediator knows and may grant (R29). Test value only.
pub(crate) fn known_eku() -> Oid {
    Oid::new(vec![2, 25, 2000]).expect("known EKU constant should be valid")
}

/// Settings for enrollment. [`known_eku`] is the only extended key usage the
/// mediator grants.
pub(crate) fn enrollment_config() -> EnrollmentConfig {
    EnrollmentConfig {
        enrollment_oid: enrollment_oid(),
        known_extended_key_usages: vec![known_eku()],
        certificate_validity: Duration::from_hours(1),
        crl_distribution_point_uris: vec!["http://mediator.test/crl".to_string()],
    }
}
