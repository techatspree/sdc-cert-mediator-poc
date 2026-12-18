//! Domain logic of the mediator. Every decision is made here, `store` only
//! persists its results.

use std::time::Duration;

use pki_common::{Clock, KeyPair, RootCaSpec, create_root_ca, generate_key_pair};
use rustls_pki_types::CertificateDer;

use crate::store::{Store, StoreError};

/// Settings for creating the mediator root on first start.
pub struct MediatorRootConfig {
    /// Subject organization, typically the operating hospital.
    pub organization: String,
    /// Subject common name of the mediator root.
    pub common_name: String,
    /// Validity of the mediator root, starting at creation time.
    pub validity: Duration,
}

/// The mediator's own root CA, which signs all SDC certificates and CRLs.
pub struct MediatorRoot {
    /// The self-signed root certificate.
    pub certificate: CertificateDer<'static>,
    /// The root's private key.
    pub key_pair: KeyPair,
}

/// Reasons why a decision could not be carried out.
#[derive(Debug)]
pub enum DecisionError {
    /// Reading or writing the persisted state failed.
    Store(StoreError),
    /// Generating a key or signing failed.
    Pki(pki_common::Error),
    /// A certificate could not be parsed as an X.509 trust anchor.
    InvalidCertificate(webpki::Error),
}

impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(_) => write!(f, "store error"),
            Self::Pki(_) => write!(f, "pki error"),
            Self::InvalidCertificate(_) => write!(f, "invalid certificate error"),
        }
    }
}

impl std::error::Error for DecisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(e) => Some(e),
            Self::Pki(e) => Some(e),
            Self::InvalidCertificate(e) => Some(e),
        }
    }
}

impl From<StoreError> for DecisionError {
    fn from(err: StoreError) -> Self {
        DecisionError::Store(err)
    }
}

impl From<pki_common::Error> for DecisionError {
    fn from(err: pki_common::Error) -> Self {
        DecisionError::Pki(err)
    }
}

/// Returns the mediator root, creating it on first start.
///
/// If the store holds a root, it is loaded unchanged. Otherwise a new ECDSA
/// P-256 key and a self-signed root valid from `clock.now()` are created and
/// persisted, so every later start reuses the same root and the SDC
/// certificates issued under it stay valid.
///
/// # Errors
///
/// Returns [`DecisionError::Store`] if the persisted state cannot be read or
/// written, including an inconsistent state (certificate without key or vice
/// versa), and [`DecisionError::Pki`] if key generation or signing fails.
pub fn load_or_create_mediator_root(
    store: &Store,
    clock: &dyn Clock,
    config: &MediatorRootConfig,
) -> Result<MediatorRoot, DecisionError> {
    let mediator_root = store.load_mediator_root()?;

    match mediator_root {
        Some((certificate, key_pair)) => Ok(MediatorRoot {
            certificate,
            key_pair,
        }),
        None => {
            let key_pair = generate_key_pair(pki_common::KeyAlgorithm::EcdsaP256)?;
            let root_ca_spec = RootCaSpec {
                common_name: &config.common_name,
                country: "DE",
                not_before: clock.now(),
                organization: &config.organization,
                validity: config.validity,
            };

            let certificate = create_root_ca(&root_ca_spec, &key_pair)?;
            store.save_mediator_root(&certificate, &key_pair)?;
            Ok(MediatorRoot {
                certificate,
                key_pair,
            })
        }
    }
}

/// Adds `certificate` to the enrollment root certificates the mediator trusts
/// and returns the identifier under which it is stored.
///
/// `label` is a human-readable name, typically the manufacturer.
///
/// The certificate is only checked for being parseable as a trust anchor. The
/// CA flag (basic constraints), the validity period and the origin are not
/// checked
///
/// # Errors
///
/// Returns [`DecisionError::InvalidCertificate`] if the certificate cannot be
/// parsed, and [`DecisionError::Store`] with [`StoreError::AlreadyExists`] if
/// it is already trusted or with another variant if storing fails.
pub fn trust_enrollment_root(
    store: &Store,
    label: &str,
    certificate: &CertificateDer,
) -> Result<i64, DecisionError> {
    webpki::anchor_from_trusted_cert(certificate).map_err(DecisionError::InvalidCertificate)?;
    Ok(store.add_enrollment_root(label, certificate)?)
}

#[cfg(test)]
mod tests {
    use std::time::{SystemTime, UNIX_EPOCH};
    use pki_common::ManualClock;
    use super::*;

    fn test_time() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_769_904_000)
    }

    #[test]
    fn root_survives_restart() {
        let tmp_dir = tempfile::tempdir().expect("failed creating tmp dir");
        let clock = ManualClock::new(test_time());
        let config = MediatorRootConfig {
            organization: "Test Organization".to_string(),
            common_name: "Test Mediator".to_string(),
            validity: Duration::from_hours(365 * 24),
        };
        let store = Store::open(tmp_dir.path()).expect("failed opening store");
        let created = load_or_create_mediator_root(&store, &clock, &config)
            .expect("failed loading or creating mediator root")
            .certificate;

        drop(store); // closes the database = "shutdown"
        let store = Store::open(tmp_dir.path()).expect("failed reopening store");

        let loaded = load_or_create_mediator_root(&store, &clock, &config)
            .expect("failed loading or creating mediator root")
            .certificate;

        assert_eq!(created, loaded);
    }
}
