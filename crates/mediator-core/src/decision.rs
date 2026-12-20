//! Domain logic of the mediator. Every decision is made here, `store` only
//! persists its results.

use std::time::Duration;

use pki_common::{Clock, KeyPair, RootCaSpec, create_root_ca, generate_key_pair};
use rustls_pki_types::CertificateDer;
use time::OffsetDateTime;

use crate::{
    audit::{Actor, AuditEvent, AuditRecord},
    store::{Store, StoreError},
};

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
/// certificates issued under it stay valid. Creating a root is recorded in
/// the audit log as [`AuditEvent::MediatorRootCreated`]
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
            audit(
                store,
                clock,
                Actor::Mediator,
                AuditEvent::MediatorRootCreated,
            )?;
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
/// checked. Checking authenticity is left to the administrator, as in the
/// OR.NET draft.
///
/// Both outcomes of the decision are recorded in the audit log: acceptance as
/// [`AuditEvent::EnrollmentRootTrusted`], rejection of an unparseable or
/// already trusted certificate as [`AuditEvent::EnrollmentRootRejected`].
/// Operational failures, such as a database error, are no decision and are
/// only returned. The decision takes effect first and is logged afterwards,
/// so if logging fails an error is returned although the root is already
/// trusted.
///
/// # Errors
///
/// Returns [`DecisionError::InvalidCertificate`] if the certificate cannot be
/// parsed, and [`DecisionError::Store`] with [`StoreError::AlreadyExists`] if
/// it is already trusted or with another variant if storing or logging
/// fails.
pub fn trust_enrollment_root(
    store: &Store,
    label: &str,
    certificate: &CertificateDer,
    clock: &dyn Clock,
    actor: Actor,
) -> Result<i64, DecisionError> {
    let result: Result<i64, DecisionError> = (|| {
        webpki::anchor_from_trusted_cert(certificate).map_err(DecisionError::InvalidCertificate)?;
        Ok(store.add_enrollment_root(label, certificate)?)
    })();

    match result {
        Ok(id) => {
            audit(
                store,
                clock,
                actor,
                AuditEvent::EnrollmentRootTrusted {
                    id,
                    label: label.to_string(),
                },
            )?;
            Ok(id)
        }
        Err(
            e @ (DecisionError::InvalidCertificate(_)
            | DecisionError::Store(StoreError::AlreadyExists(_))),
        ) => {
            audit(
                store,
                clock,
                actor,
                AuditEvent::EnrollmentRootRejected {
                    label: label.to_string(),
                    reason: e.to_string(),
                },
            )?;
            Err(e)
        }
        Err(e) => Err(e),
    }
}

fn audit(
    store: &Store,
    clock: &dyn Clock,
    actor: Actor,
    event: AuditEvent,
) -> Result<(), StoreError> {
    store.append_audit(&AuditRecord {
        actor,
        at: OffsetDateTime::from(clock.now()),
        event,
    })
}

#[cfg(test)]
mod tests {
    use crate::store::EnrollmentRoot;

    use super::*;
    use fixtures::TestCa;
    use pki_common::ManualClock;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn test_time() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_769_904_000)
    }

    fn actor() -> Actor {
        Actor::Administrator {
            name: String::from("Alice"),
        }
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

    #[test]
    fn garbage_is_not_trusted() {
        let tmp_dir = tempfile::tempdir().expect("failed creating tmp dir");
        let store = Store::open(tmp_dir.path()).expect("failed opening store");
        let clock = ManualClock::new(test_time());

        assert!(matches!(
            trust_enrollment_root(
                &store,
                "Test Manufacturer",
                &CertificateDer::from(vec![1, 2, 3]),
                &clock,
                Actor::Administrator {
                    name: String::from("Test Administrator")
                }
            ),
            Err(DecisionError::InvalidCertificate(_))
        ));
        assert!(
            store
                .list_enrollment_roots()
                .expect("failed loading enrollment roots")
                .is_empty()
        );
    }

    #[test]
    fn trusted_root_survives_restart() {
        let tmp_dir = tempfile::tempdir().expect("failed creating tmp dir");
        let store = Store::open(tmp_dir.path()).expect("failed opening store");
        let clock = ManualClock::new(test_time());

        let organization_label = "Test Manufacturer";
        let test_ca = TestCa::new(organization_label, clock.now(), Duration::from_hours(1));

        let test_ca_cert = test_ca.certificate();
        let created = EnrollmentRoot {
            certificate: test_ca_cert.clone(),
            id: trust_enrollment_root(
                &store,
                organization_label,
                test_ca_cert,
                &clock,
                Actor::Administrator {
                    name: String::from("Test Administrator"),
                },
            )
            .expect("failed trusting certificate"),
            label: organization_label.to_string(),
        };

        drop(store); // closes the database = "shutdown"

        let store = Store::open(tmp_dir.path()).expect("failed reopening store");
        let loaded = store
            .list_enrollment_roots()
            .expect("failed loading enrollment roots");

        assert_eq!(loaded, vec![created]);
    }

    #[test]
    fn end_entity_certificate_is_accepted() {
        let tmp_dir = tempfile::tempdir().expect("failed creating tmp dir");
        let store = Store::open(tmp_dir.path()).expect("failed opening store");
        let clock = ManualClock::new(test_time());

        let organization_label = "Test Manufacturer";
        let test_ca = TestCa::new(organization_label, clock.now(), Duration::from_hours(1));

        let credential = test_ca.issue(
            "Test End Certificate",
            &[],
            clock.now(),
            Duration::from_hours(1),
        );

        // Accepted by design: the OR.NET draft leaves the authenticity check
        // to the administrator (R5) and the prototype adds no own
        // countermeasures (chapter 12). Kept as a visible gap for the abuse
        // cases.
        trust_enrollment_root(
            &store,
            "End Certificate",
            &credential.certificate,
            &clock,
            Actor::Administrator {
                name: String::from("Test Administrator"),
            },
        )
        .expect("trusting certificates should work");
    }

    #[test]
    fn creating_root_is_audited() {
        let tmp_dir = tempfile::tempdir().expect("failed creating tmp dir");
        let clock = ManualClock::new(test_time());
        let config = MediatorRootConfig {
            organization: "Test Organization".to_string(),
            common_name: "Test Mediator".to_string(),
            validity: Duration::from_hours(365 * 24),
        };
        let store = Store::open(tmp_dir.path()).expect("failed opening store");
        load_or_create_mediator_root(&store, &clock, &config)
            .expect("failed loading or creating mediator root");

        let audit_log = store.read_audit_log().expect("failed loading log");

        let expected = vec![AuditRecord {
            actor: Actor::Mediator,
            at: OffsetDateTime::from(clock.now()),
            event: AuditEvent::MediatorRootCreated,
        }];

        assert_eq!(audit_log, expected);

        load_or_create_mediator_root(&store, &clock, &config)
            .expect("failed loading or creating mediator root");

        let audit_log_2 = store.read_audit_log().expect("failed loading log");

        assert_eq!(audit_log_2, expected);
    }

    #[test]
    fn trusting_root_is_audited() {
        let tmp_dir = tempfile::tempdir().expect("failed creating tmp dir");
        let clock = ManualClock::new(test_time());
        let store = Store::open(tmp_dir.path()).expect("failed opening store");
        let test_ca = TestCa::new("Test Manufacturer", clock.now(), Duration::from_hours(1));
        let label = "Test Manufacturer Enrollment Root";
        let id = trust_enrollment_root(&store, label, test_ca.certificate(), &clock, actor())
            .expect("failed trusting enrollment root");

        let audit_log = store.read_audit_log().expect("failed loading log");

        let expected = vec![AuditRecord {
            actor: actor(),
            at: OffsetDateTime::from(clock.now()),
            event: AuditEvent::EnrollmentRootTrusted {
                id,
                label: label.to_string(),
            },
        }];

        assert_eq!(audit_log, expected);
    }

    #[test]
    fn rejected_root_is_audited() {
        let tmp_dir = tempfile::tempdir().expect("failed creating tmp dir");
        let clock = ManualClock::new(test_time());
        let store = Store::open(tmp_dir.path()).expect("failed opening store");
        let label = "Test Manufacturer Enrollment Root";

        let garbage_err = trust_enrollment_root(
            &store,
            label,
            &CertificateDer::from(vec![1, 2, 3]),
            &clock,
            actor(),
        )
        .expect_err("garbage must be rejected");

        assert!(matches!(garbage_err, DecisionError::InvalidCertificate(_)));

        let test_ca = TestCa::new("Test Manufacturer", clock.now(), Duration::from_hours(1));
        let id = trust_enrollment_root(&store, label, test_ca.certificate(), &clock, actor())
            .expect("failed adding trusted root certificate");
        let duplicate_err =
            trust_enrollment_root(&store, label, test_ca.certificate(), &clock, actor())
                .expect_err("duplicate must be rejected");

        assert!(matches!(
            duplicate_err,
            DecisionError::Store(StoreError::AlreadyExists(_))
        ));

        let at = OffsetDateTime::from(clock.now());
        let expected = vec![
            AuditRecord {
                at,
                actor: actor(),
                event: AuditEvent::EnrollmentRootRejected {
                    label: label.to_string(),
                    reason: garbage_err.to_string(),
                },
            },
            AuditRecord {
                at,
                actor: actor(),
                event: AuditEvent::EnrollmentRootTrusted {
                    id,
                    label: label.to_string(),
                },
            },
            AuditRecord {
                at,
                actor: actor(),
                event: AuditEvent::EnrollmentRootRejected {
                    label: label.to_string(),
                    reason: duplicate_err.to_string(),
                },
            },
        ];
        assert_eq!(
            store.read_audit_log().expect("failed loading log"),
            expected
        );
    }
}
