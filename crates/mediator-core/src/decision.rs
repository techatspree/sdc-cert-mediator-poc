use std::time::Duration;

use pki_common::{Clock, KeyPair, RootCaSpec, create_root_ca, generate_key_pair};
use rustls_pki_types::CertificateDer;

use crate::store::{Store, StoreError};

pub struct MediatorRootConfig {
    pub organization: String,
    pub common_name: String,
    pub validity: Duration,
}

pub struct MediatorRoot {
    pub certificate: CertificateDer<'static>,
    pub key_pair: KeyPair,
}

#[derive(Debug)]
pub enum DecisionError {
    Store(StoreError),
    Pki(pki_common::Error),
}

impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "store error: {error}"),
            Self::Pki(error) => write!(f, "pki error: {error}"),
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

pub fn load_or_create_mediator(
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
