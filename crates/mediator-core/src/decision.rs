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
}

impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(_) => write!(f, "store error"),
            Self::Pki(_) => write!(f, "pki error"),
        }
    }
}

impl std::error::Error for DecisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(e) => Some(e),
            Self::Pki(e) => Some(e),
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

#[cfg(test)]
mod tests {
    #[test]
    fn root_survives_restart() {
        todo!()
    }
}
