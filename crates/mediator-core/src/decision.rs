//! Domain logic of the mediator. Every decision is made here, `store` only
//! persists its results.

use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};

use pki_common::{
    CertificateError, Clock, CsrError, EndEntitySpec, KeyPair, Oid, RootCaSpec, create_root_ca,
    generate_key_pair, issue_certificate, parse_certificate, parse_csr,
};
use rustls_pki_types::{CertificateDer, CertificateSigningRequestDer, UnixTime};
use time::OffsetDateTime;

use crate::{
    audit::{Actor, AuditEvent, AuditRecord},
    store::{KnownIdentity, Store, StoreError},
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
    ClockBeforeEpoch(SystemTimeError),
}

impl std::fmt::Display for DecisionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(_) => write!(f, "store error"),
            Self::Pki(_) => write!(f, "pki error"),
            Self::InvalidCertificate(_) => write!(f, "invalid certificate error"),
            Self::ClockBeforeEpoch(_) => write!(f, "clock before epoch"),
        }
    }
}

impl std::error::Error for DecisionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Store(e) => Some(e),
            Self::Pki(e) => Some(e),
            Self::InvalidCertificate(e) => Some(e),
            Self::ClockBeforeEpoch(e) => Some(e),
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

/// Approves `identity` for enrollment, bound to the enrollment root
/// `enrollment_root_id` (R9, E13), and records the decision in the audit
/// trail. A known but not approved identity is approved again.
///
/// A rejection is recorded as well and still returned as an error, so the
/// caller learns why the identity was not added.
///
/// # Errors
///
/// Returns [`DecisionError::Store`] with [`StoreError::AlreadyExists`] if the
/// identity is already approved, with [`StoreError::NotFound`] if the
/// enrollment root does not exist, and with another variant if storing or
/// logging fails.
pub fn create_or_approve_identity(
    store: &Store,
    identity: &str,
    enrollment_root_id: i64,
    clock: &dyn Clock,
    actor: Actor,
) -> Result<(), DecisionError> {
    match store.create_or_approve_identity(identity, enrollment_root_id) {
        Ok(()) => {
            audit(
                store,
                clock,
                actor,
                AuditEvent::IdentityApproved {
                    identity: identity.to_string(),
                    enrollment_root_id,
                },
            )?;
            Ok(())
        }
        Err(e @ (StoreError::AlreadyExists(_) | StoreError::NotFound(_))) => {
            audit(
                store,
                clock,
                actor,
                AuditEvent::IdentityApprovalRejected {
                    identity: identity.to_string(),
                    reason: e.to_string(),
                },
            )?;
            Err(e.into())
        }
        Err(e) => Err(e.into()),
    }
}

/// Withdraws the approval of `identity` (R9) and records the
/// decision in the audit trail. The identity stays known as not approved,
/// so later enrollment requests are rejected without a pending state.
///
/// Returns `false` if the identity was unknown or already not approved.
/// Nothing was decided then, so nothing is recorded.
///
/// # Errors
///
/// Returns [`DecisionError::Store`] if withdrawing or logging fails.
pub fn withdraw_identity_approval(
    store: &Store,
    identity: &str,
    clock: &dyn Clock,
    actor: Actor,
) -> Result<bool, DecisionError> {
    let withdrawn = store.withdraw_identity_approval(identity)?;
    if withdrawn {
        audit(
            store,
            clock,
            actor,
            AuditEvent::IdentityApprovalWithdrawn {
                identity: identity.to_string(),
            },
        )?;
    }
    Ok(withdrawn)
}

pub struct EnrollmentConfig {
    pub enrollment_oid: Oid,
    pub known_extended_key_usages: Vec<Oid>, // R29
    pub certificate_validity: Duration,
    pub crl_distribution_point_uris: Vec<String>, // N4
}

#[derive(Debug)]
pub enum EnrollmentOutcome {
    Issued(CertificateDer<'static>),
    Pending, // R23, UC3-A1
    Rejected(EnrollmentRejectionReason),
}

#[derive(Debug)]
pub enum EnrollmentRejectionReason {
    EmptyChain,
    InvalidCertificate(CertificateError), // before authentication
    InvalidChain(webpki::Error),          // R19, UC3-A3, before authentication
    MissingEnrollmentOid,                 // R19, UC3-A3
    IdentityNotApproved,                  // R20, UC3-A2 (OP4)
    WrongEnrollmentRoot,                  // E13
    InvalidCsr(CsrError),
    IdentityMismatch, // R21, UC3-A4
}

impl std::fmt::Display for EnrollmentRejectionReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyChain => write!(f, "empty chain"),
            Self::IdentityMismatch => write!(f, "identity mismatch"),
            Self::IdentityNotApproved => write!(f, "identity not approved"),
            Self::InvalidCertificate(e) => write!(f, "invalid certificate: {e}"),
            Self::InvalidChain(e) => write!(f, "invalid chain: {e}"),
            Self::InvalidCsr(e) => write!(f, "invalid csr: {e}"),
            Self::MissingEnrollmentOid => write!(f, "missing enrollment oid"),
            Self::WrongEnrollmentRoot => write!(f, "wrong enrollment root"),
        }
    }
}

struct EnrollmentDecision {
    common_name: Option<String>,
    authenticated: bool,
    result: EnrollmentDecisionResult,
}

impl EnrollmentDecision {
    fn rejected(
        common_name: Option<String>,
        authenticated: bool,
        reason: EnrollmentRejectionReason,
    ) -> Self {
        Self {
            common_name,
            authenticated,
            result: EnrollmentDecisionResult::Rejected(reason),
        }
    }
}

enum EnrollmentDecisionResult {
    Issued {
        certificate: CertificateDer<'static>,
        serial: u64,
        requested_extended_key_usages: Vec<Oid>,
    },
    Pending,
    Rejected(EnrollmentRejectionReason),
}

pub fn enroll(
    store: &Store,
    clock: &dyn Clock,
    mediator_root: &MediatorRoot,
    enrollment_config: &EnrollmentConfig,
    client_chain: &[CertificateDer],
    csr: &CertificateSigningRequestDer,
) -> Result<EnrollmentOutcome, DecisionError> {
    let decision = decide_enrollment(
        store,
        clock,
        mediator_root,
        enrollment_config,
        client_chain,
        csr,
    )?;
    let audit_actor = Actor::Participant {
        common_name: decision.common_name,
        authenticated: decision.authenticated,
    };

    let (audit_event, outcome) = match decision.result {
        EnrollmentDecisionResult::Issued {
            certificate,
            serial,
            requested_extended_key_usages,
        } => {
            let audit_event = AuditEvent::CertificateIssued {
                serial,
                requested_extended_key_usages,
            };
            (audit_event, EnrollmentOutcome::Issued(certificate))
        }
        EnrollmentDecisionResult::Pending => {
            let audit_event = AuditEvent::EnrollmentPending;
            (audit_event, EnrollmentOutcome::Pending)
        }
        EnrollmentDecisionResult::Rejected(reason) => {
            let audit_event = AuditEvent::EnrollmentRejected {
                reason: reason.to_string(),
            };
            (audit_event, EnrollmentOutcome::Rejected(reason))
        }
    };

    audit(store, clock, audit_actor, audit_event)?;
    Ok(outcome)
}

struct AnyEku;

impl webpki::ExtendedKeyUsageValidator for AnyEku {
    fn validate(&self, _: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

fn decide_enrollment(
    store: &Store,
    clock: &dyn Clock,
    mediator_root: &MediatorRoot,
    enrollment_config: &EnrollmentConfig,
    client_chain: &[CertificateDer],
    csr_der: &CertificateSigningRequestDer,
) -> Result<EnrollmentDecision, DecisionError> {
    let Some((end_entity_der, intermediates)) = client_chain.split_first() else {
        return Ok(EnrollmentDecision::rejected(
            None,
            false,
            EnrollmentRejectionReason::EmptyChain,
        ));
    };

    let end_entity = match parse_certificate(end_entity_der) {
        Ok(parsed) => parsed,
        Err(e) => {
            return Ok(EnrollmentDecision::rejected(
                None,
                false,
                EnrollmentRejectionReason::InvalidCertificate(e),
            ));
        }
    };

    let roots = store.list_enrollment_roots()?;
    let id_anchor_tuple = roots
        .iter()
        .map(|root| {
            webpki::anchor_from_trusted_cert(&root.certificate)
                .map(|anchor| (root.id, anchor.to_owned()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(DecisionError::InvalidCertificate)?;

    let cert = match webpki::EndEntityCert::try_from(end_entity_der) {
        Ok(cert) => cert,
        Err(e) => {
            return Ok(EnrollmentDecision::rejected(
                Some(end_entity.common_name.clone()),
                false,
                EnrollmentRejectionReason::InvalidChain(e),
            ));
        }
    };

    let trust_anchors: Vec<_> = id_anchor_tuple
        .iter()
        .map(|(_, anchor)| anchor.clone())
        .collect();

    let now = clock.now();
    let verification_time = UnixTime::since_unix_epoch(
        now.duration_since(UNIX_EPOCH)
            .map_err(DecisionError::ClockBeforeEpoch)?,
    );

    let path = match cert.verify_for_usage(
        webpki::ALL_VERIFICATION_ALGS,
        &trust_anchors,
        intermediates,
        verification_time,
        &AnyEku,
        None, // no revocation check of the enrollment chain (OP11, AC6)
        None,
    ) {
        Ok(path) => path,
        Err(e) => {
            return Ok(EnrollmentDecision::rejected(
                Some(end_entity.common_name.clone()),
                false,
                EnrollmentRejectionReason::InvalidChain(e),
            ));
        }
    };

    if !end_entity
        .extended_key_usages
        .contains(&enrollment_config.enrollment_oid)
    {
        return Ok(EnrollmentDecision::rejected(
            Some(end_entity.common_name),
            true,
            EnrollmentRejectionReason::MissingEnrollmentOid,
        ));
    }

    let (identity, authenticated) = match store.find_identity(&end_entity.common_name) {
        Ok(Some(KnownIdentity {
            approved: false,
            identity,
            enrollment_root_id: _,
        })) => {
            return Ok(EnrollmentDecision {
                common_name: Some(identity),
                authenticated: true,
                result: EnrollmentDecisionResult::Rejected(
                    EnrollmentRejectionReason::IdentityNotApproved,
                ),
            });
        }
        Ok(None) => {
            return Ok(EnrollmentDecision {
                authenticated: true,
                common_name: Some(end_entity.common_name),
                result: EnrollmentDecisionResult::Pending,
            });
        }
        Ok(Some(known_identity)) => (known_identity, true),
        Err(e) => return Err(DecisionError::Store(e)),
    };

    let bound_to_path_root = id_anchor_tuple
        .iter()
        .any(|(id, anchor)| *id == identity.enrollment_root_id && anchor == path.anchor());

    if !bound_to_path_root {
        return Ok(EnrollmentDecision::rejected(
            Some(identity.identity),
            authenticated,
            EnrollmentRejectionReason::WrongEnrollmentRoot,
        ));
    }

    let csr = match parse_csr(csr_der) {
        Ok(csr) => csr,
        Err(e) => {
            return Ok(EnrollmentDecision::rejected(
                Some(identity.identity),
                authenticated,
                EnrollmentRejectionReason::InvalidCsr(e),
            ));
        }
    };

    if csr.common_name != identity.identity {
        return Ok(EnrollmentDecision::rejected(
            Some(identity.identity),
            authenticated,
            EnrollmentRejectionReason::IdentityMismatch,
        ));
    }

    let mut granted: Vec<Oid> = Vec::new();
    for eku in &csr.requested_extended_key_usages {
        if enrollment_config.known_extended_key_usages.contains(eku) && !granted.contains(eku) {
            granted.push(eku.clone());
        }
    }

    let crl_uris: Vec<&str> = enrollment_config
        .crl_distribution_point_uris
        .iter()
        .map(String::as_str)
        .collect();

    let spec = EndEntitySpec {
        common_name: &identity.identity,
        extended_key_usages: &granted,
        serial_number: store.next_serial()?,
        not_before: SystemTime::from(now),
        validity: enrollment_config.certificate_validity,
        crl_distribution_point_uris: &crl_uris,
    };

    let issued_certificate = issue_certificate(
        &spec,
        &csr.public_key_der,
        &mediator_root.certificate,
        &mediator_root.key_pair,
    )?;

    store.save_issued_certificate(spec.serial_number, &identity.identity, &issued_certificate)?;

    Ok(EnrollmentDecision {
        common_name: Some(identity.identity.clone()),
        authenticated,
        result: EnrollmentDecisionResult::Issued {
            certificate: issued_certificate,
            serial: spec.serial_number,
            requested_extended_key_usages: csr.requested_extended_key_usages,
        },
    })
}

fn audit(
    store: &Store,
    clock: &dyn Clock,
    actor: Actor,
    event: AuditEvent,
) -> Result<(), StoreError> {
    store.append_audit_record(&AuditRecord {
        actor,
        at: OffsetDateTime::from(clock.now()),
        event,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        store::EnrollmentRoot,
        test_support::{
            TestEnv, administrator, garbage_certificate, manufacturer_ca, mediator_root_config,
        },
    };

    #[test]
    fn mediator_root_survives_restart() {
        let env = TestEnv::new();
        let created = load_or_create_mediator_root(&env.store, &env.clock, &mediator_root_config())
            .expect("failed creating mediator root")
            .certificate;

        let env = env.reopen();
        let loaded = load_or_create_mediator_root(&env.store, &env.clock, &mediator_root_config())
            .expect("failed loading mediator root")
            .certificate;

        assert_eq!(created, loaded);
    }

    #[test]
    fn garbage_is_not_trusted() {
        let env = TestEnv::new();

        assert!(matches!(
            trust_enrollment_root(
                &env.store,
                "Test Manufacturer",
                &garbage_certificate(),
                &env.clock,
                administrator(),
            ),
            Err(DecisionError::InvalidCertificate(_))
        ));
        assert!(
            env.store
                .list_enrollment_roots()
                .expect("failed loading enrollment roots")
                .is_empty()
        );
    }

    #[test]
    fn trusted_enrollment_root_survives_restart() {
        let env = TestEnv::new();
        let ca = manufacturer_ca();
        let label = "Test Manufacturer";

        let id = trust_enrollment_root(
            &env.store,
            label,
            ca.certificate(),
            &env.clock,
            administrator(),
        )
        .expect("failed trusting certificate");

        let env = env.reopen();

        assert_eq!(
            env.store
                .list_enrollment_roots()
                .expect("failed loading enrollment roots"),
            vec![EnrollmentRoot {
                id,
                label: label.to_string(),
                certificate: ca.certificate().clone(),
            }]
        );
    }

    #[test]
    fn end_entity_certificate_is_accepted() {
        let env = TestEnv::new();
        let credential = manufacturer_ca().issue(
            "Test End Certificate",
            &[],
            env.clock.now(),
            Duration::from_hours(1),
        );

        // Accepted by design: the OR.NET draft leaves the authenticity check
        // to the administrator (R5) and the prototype adds no own
        // countermeasures (chapter 12). Kept as a visible gap for the abuse
        // cases.
        trust_enrollment_root(
            &env.store,
            "End Certificate",
            &credential.certificate,
            &env.clock,
            administrator(),
        )
        .expect("trusting certificates should work");
    }

    #[test]
    fn creating_mediator_root_is_audited() {
        let env = TestEnv::new();
        load_or_create_mediator_root(&env.store, &env.clock, &mediator_root_config())
            .expect("failed creating mediator root");

        let expected = vec![AuditRecord {
            actor: Actor::Mediator,
            at: OffsetDateTime::from(env.clock.now()),
            event: AuditEvent::MediatorRootCreated,
        }];
        assert_eq!(
            env.store.read_audit_records().expect("failed loading log"),
            expected
        );

        // Loading the existing root is no decision and adds no record.
        load_or_create_mediator_root(&env.store, &env.clock, &mediator_root_config())
            .expect("failed loading mediator root");
        assert_eq!(
            env.store.read_audit_records().expect("failed loading log"),
            expected
        );
    }

    #[test]
    fn trusting_enrollment_root_is_audited() {
        let env = TestEnv::new();
        let label = "Test Manufacturer Enrollment Root";

        let id = trust_enrollment_root(
            &env.store,
            label,
            manufacturer_ca().certificate(),
            &env.clock,
            administrator(),
        )
        .expect("failed trusting enrollment root");

        assert_eq!(
            env.store.read_audit_records().expect("failed loading log"),
            vec![AuditRecord {
                actor: administrator(),
                at: OffsetDateTime::from(env.clock.now()),
                event: AuditEvent::EnrollmentRootTrusted {
                    id,
                    label: label.to_string(),
                },
            }]
        );
    }

    #[test]
    fn rejected_enrollment_root_is_audited() {
        let env = TestEnv::new();
        let ca = manufacturer_ca();
        let label = "Test Manufacturer Enrollment Root";
        let trust = |certificate: &CertificateDer| {
            trust_enrollment_root(&env.store, label, certificate, &env.clock, administrator())
        };

        let garbage_err = trust(&garbage_certificate()).expect_err("garbage must be rejected");
        assert!(matches!(garbage_err, DecisionError::InvalidCertificate(_)));

        let id = trust(ca.certificate()).expect("failed adding trusted root certificate");
        let duplicate_err = trust(ca.certificate()).expect_err("duplicate must be rejected");
        assert!(matches!(
            duplicate_err,
            DecisionError::Store(StoreError::AlreadyExists(_))
        ));

        let at = OffsetDateTime::from(env.clock.now());
        let expected = vec![
            AuditRecord {
                at,
                actor: administrator(),
                event: AuditEvent::EnrollmentRootRejected {
                    label: label.to_string(),
                    reason: garbage_err.to_string(),
                },
            },
            AuditRecord {
                at,
                actor: administrator(),
                event: AuditEvent::EnrollmentRootTrusted {
                    id,
                    label: label.to_string(),
                },
            },
            AuditRecord {
                at,
                actor: administrator(),
                event: AuditEvent::EnrollmentRootRejected {
                    label: label.to_string(),
                    reason: duplicate_err.to_string(),
                },
            },
        ];
        assert_eq!(
            env.store.read_audit_records().expect("failed loading log"),
            expected
        );
    }

    #[test]
    fn creating_approved_identity_is_audited() {
        let env = TestEnv::new();
        let root_id = env.create_enrollment_root();
        let identity = "device-01";
        create_or_approve_identity(&env.store, identity, root_id, &env.clock, administrator())
            .expect("failed approving identity");

        let audit_record = AuditRecord {
            actor: administrator(),
            at: OffsetDateTime::from(env.clock.now()),
            event: AuditEvent::IdentityApproved {
                identity: identity.to_string(),
                enrollment_root_id: root_id,
            },
        };

        assert_eq!(
            env.store
                .read_audit_records()
                .expect("failed reading audit log"),
            vec![audit_record]
        );
    }

    #[test]
    fn withdrawing_identity_approval_is_audited() {
        let env = TestEnv::new();
        let known = env.create_approved_identity("device-01");

        withdraw_identity_approval(&env.store, &known.identity, &env.clock, administrator())
            .expect("failed withdrawing identity approval");

        let audit_record = AuditRecord {
            actor: administrator(),
            at: OffsetDateTime::from(env.clock.now()),
            event: AuditEvent::IdentityApprovalWithdrawn {
                identity: known.identity,
            },
        };

        assert_eq!(
            env.store
                .read_audit_records()
                .expect("failed reading audit log"),
            vec![audit_record]
        );
    }

    #[test]
    fn withdrawing_unknown_identity_is_not_audited() {
        let env = TestEnv::new();

        let approval_withdrawn =
            withdraw_identity_approval(&env.store, "garbage", &env.clock, administrator())
                .expect("failed withdrawing identity approval");

        assert!(!approval_withdrawn);

        assert!(
            env.store
                .read_audit_records()
                .expect("failed reading audit log")
                .is_empty()
        );
    }

    #[test]
    fn withdrawing_withdrawn_identity_is_not_audited() {
        let env = TestEnv::new();
        let known = env.create_approved_identity("device-01");
        env.store
            .withdraw_identity_approval(&known.identity)
            .expect("failed withdrawing identity approval");

        let approval_withdrawn =
            withdraw_identity_approval(&env.store, &known.identity, &env.clock, administrator())
                .expect("failed withdrawing identity approval");

        assert!(!approval_withdrawn);
        assert!(
            env.store
                .read_audit_records()
                .expect("failed reading audit log")
                .is_empty()
        );
    }

    #[test]
    fn reapproving_withdrawn_identity_is_audited() {
        let env = TestEnv::new();
        let known = env.create_approved_identity("device-01");
        env.store
            .withdraw_identity_approval(&known.identity)
            .expect("failed withdrawing identity approval");

        create_or_approve_identity(
            &env.store,
            &known.identity,
            known.enrollment_root_id,
            &env.clock,
            administrator(),
        )
        .expect("failed approving identity again");

        assert_eq!(
            env.store
                .read_audit_records()
                .expect("failed reading audit log"),
            vec![AuditRecord {
                actor: administrator(),
                at: OffsetDateTime::from(env.clock.now()),
                event: AuditEvent::IdentityApproved {
                    identity: known.identity,
                    enrollment_root_id: known.enrollment_root_id,
                },
            }]
        );
    }

    #[test]
    fn rejected_identity_is_audited() {
        let env = TestEnv::new();

        let identity = "device-01";
        let root_id = 42;

        let audit_record = AuditRecord {
            actor: administrator(),
            at: OffsetDateTime::from(env.clock.now()),
            event: AuditEvent::IdentityApprovalRejected {
                identity: identity.to_string(),
                reason: format!("not found: enrollment root id not found (id: {root_id})"),
            },
        };

        assert!(matches!(
            create_or_approve_identity(&env.store, identity, root_id, &env.clock, administrator()),
            Err(DecisionError::Store(StoreError::NotFound(_)))
        ));

        assert_eq!(
            env.store
                .read_audit_records()
                .expect("failed reading audit log"),
            vec![audit_record]
        );
    }
}
