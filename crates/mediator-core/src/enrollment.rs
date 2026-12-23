//! Enrollment decision: authenticates the client chain, matches the identity
//! and issues the SDC certificate.
//!
//! A request passes these steps in order. The first one that fails decides the
//! outcome:
//!
//! 1. Parse the client certificate.
//! 2. Verify the client chain against the trusted enrollment roots (R19). From
//!    here on the client is authenticated.
//! 3. Check that the client certificate carries the enrollment OID (R19).
//! 4. Look up the identity: pending if no administrator has added it (R23),
//!    rejected if it is not approved (R20).
//! 5. Check that the chain ends at the enrollment root the identity is bound to
//!    (E13).
//! 6. Parse the CSR and check that its common name is the authenticated one
//!    (R21).
//! 7. Drop the requested extended key usages the mediator does not know (R29).
//! 8. Issue the certificate and store it under the next serial number.
//!
//! The functions below refer to these steps by number.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pki_common::{
    CertificateError, Clock, CsrError, EndEntitySpec, Oid, ParsedCertificate, ParsedCsr,
    issue_certificate, parse_certificate, parse_csr,
};
use rustls_pki_types::{CertificateDer, CertificateSigningRequestDer, TrustAnchor, UnixTime};

use crate::{
    decision::{DecisionError, MediatorRoot},
    store::Store,
};

/// Settings for enrollment.
pub struct EnrollmentConfig {
    /// Extended key usage that marks an enrollment certificate (R19).
    pub enrollment_oid: Oid,
    /// Extended key usages the mediator may grant. Others are dropped from the
    /// issued certificate (R29).
    pub known_extended_key_usages: Vec<Oid>,
    /// Validity of issued certificates, starting at the time of issuance.
    pub certificate_validity: Duration,
    /// Where participants fetch the mediator's CRL, written into every issued
    /// certificate (N4).
    pub crl_distribution_point_uris: Vec<String>,
}

/// Outcome of an enrollment request, as returned to the caller.
#[derive(Debug)]
pub enum EnrollmentOutcome {
    /// The certificate was issued and stored.
    Issued(CertificateDer<'static>),
    /// The client is authenticated, but no administrator has added its identity
    /// yet. It has to be approved first (R23, UC3-A1).
    Pending,
    /// The request was rejected.
    Rejected(EnrollmentRejectionReason),
}

/// Why an enrollment request was rejected. The first three reasons occur
/// before the client is authenticated, the others afterwards.
#[derive(Debug)]
pub enum EnrollmentRejectionReason {
    /// The client presented no certificate.
    EmptyChain,
    /// The client certificate cannot be parsed.
    InvalidCertificate(CertificateError),
    /// The client chain does not verify against any trusted enrollment root,
    /// or a certificate in it is not valid at the time (R19, UC3-A3). The
    /// validity of the enrollment root itself is not checked.
    InvalidChain(webpki::Error),
    /// The client certificate is no enrollment certificate: it lacks
    /// [`EnrollmentConfig::enrollment_oid`] (R19, UC3-A3).
    MissingEnrollmentOid,
    /// The identity is known but not approved (R20, UC3-A2).
    IdentityNotApproved,
    /// The client chain ends at another enrollment root than the one the
    /// identity is bound to (E13).
    WrongEnrollmentRoot,
    /// The CSR cannot be accepted.
    InvalidCsr(CsrError),
    /// The common name of the CSR differs from the authenticated one (R21,
    /// UC3-A4).
    IdentityMismatch,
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

/// A decision together with what is known about the client, for the audit
/// trail.
pub(crate) struct EnrollmentDecision {
    /// Common name of the client certificate, `None` if it could not be read.
    pub common_name: Option<String>,
    /// Whether the client chain was verified. If not, `common_name` is only
    /// claimed.
    pub authenticated: bool,
    /// What was decided.
    pub result: EnrollmentDecisionResult,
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

/// Result of the decision with everything the audit trail needs. Callers
/// outside the crate get the reduced [`EnrollmentOutcome`] instead.
pub(crate) enum EnrollmentDecisionResult {
    Issued {
        certificate: CertificateDer<'static>,
        serial: u64,
        requested_extended_key_usages: Vec<Oid>,
    },
    Pending,
    Rejected(EnrollmentRejectionReason),
}

/// A client whose chain was verified against the trusted enrollment roots.
/// Only build it after [`verify_client_chain`] succeeded.
struct AuthenticatedClient {
    common_name: String,
    extended_key_usages: Vec<Oid>,
    /// Ids of the enrollment roots the verified chain ends at (E13).
    enrollment_root_ids: Vec<i64>,
}

/// Accepts any extended key usage, so that step 2 validates the chain as
/// RFC 5280 defines it.
///
/// During chain validation, webpki also checks the extended key usages of
/// intermediate CAs, as a limit on what they may issue. This is common
/// practice, but not part of path validation in RFC 5280 (section 6), which EST
/// requires (RFC 7030, section 3.3.2). The OR.NET draft demands the enrollment
/// OID only in the client certificate (R19). With webpki's check, a chain would
/// be rejected if an intermediate CA lists other usages but not the enrollment
/// OID. The OID of the client certificate is therefore checked separately in
/// step 3.
struct AnyEku;

impl webpki::ExtendedKeyUsageValidator for AnyEku {
    fn validate(&self, _: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

/// Decides on an enrollment request (steps 1 to 8).
///
/// A rejection is a regular result. An error means that the mediator itself
/// could not decide. A certificate is already stored when this returns, but
/// nothing is recorded in the audit trail: that is left to the caller.
pub(crate) fn decide_enrollment(
    store: &Store,
    clock: &dyn Clock,
    mediator_root: &MediatorRoot,
    enrollment_config: &EnrollmentConfig,
    client_chain: &[CertificateDer],
    csr_der: &CertificateSigningRequestDer,
) -> Result<EnrollmentDecision, DecisionError> {
    let now = clock.now();

    let client_certificate = match parse_client_certificate(client_chain) {
        Ok(certificate) => certificate,
        Err(reason) => return Ok(EnrollmentDecision::rejected(None, false, reason)),
    };

    let anchors_with_ids = load_trust_anchors(store)?;

    let enrollment_root_ids =
        match verify_client_chain(client_chain, &anchors_with_ids, unix_time(now)?) {
            Ok(ids) => ids,
            Err(reason) => {
                return Ok(EnrollmentDecision::rejected(
                    Some(client_certificate.common_name),
                    false,
                    reason,
                ));
            }
        };

    let client = AuthenticatedClient {
        common_name: client_certificate.common_name,
        enrollment_root_ids,
        extended_key_usages: client_certificate.extended_key_usages,
    };

    let result = decide_authenticated(
        store,
        now,
        mediator_root,
        enrollment_config,
        &client,
        csr_der,
    )?;

    Ok(EnrollmentDecision {
        common_name: Some(client.common_name),
        authenticated: true,
        result,
    })
}

/// Step 1: parses the first certificate of the chain, i.e. the client's own.
/// Nothing is verified yet, so its content is only claimed.
fn parse_client_certificate(
    client_chain: &[CertificateDer],
) -> Result<ParsedCertificate, EnrollmentRejectionReason> {
    let Some((end_entity_der, _)) = client_chain.split_first() else {
        return Err(EnrollmentRejectionReason::EmptyChain);
    };

    parse_certificate(end_entity_der).map_err(EnrollmentRejectionReason::InvalidCertificate)
}

/// For step 2: loads the trusted enrollment roots as trust anchors with their
/// ids.
fn load_trust_anchors(store: &Store) -> Result<Vec<(i64, TrustAnchor<'static>)>, DecisionError> {
    let roots = store.list_enrollment_roots()?;
    roots
        .iter()
        .map(|root| {
            webpki::anchor_from_trusted_cert(&root.certificate)
                .map(|anchor| (root.id, anchor.to_owned()))
        })
        .collect::<Result<Vec<_>, _>>()
        .map_err(DecisionError::InvalidCertificate)
}

/// For step 2: converts `now` into the time type webpki expects.
fn unix_time(now: SystemTime) -> Result<UnixTime, DecisionError> {
    match now.duration_since(UNIX_EPOCH) {
        Ok(time) => Ok(UnixTime::since_unix_epoch(time)),
        Err(e) => Err(DecisionError::ClockBeforeEpoch(e)),
    }
}

/// Step 2: verifies the client chain against the trusted enrollment roots (R19)
/// and returns the ids of the roots it ends at, needed in step 5. Several ids
/// are possible if roots share the same subject and key.
fn verify_client_chain(
    client_chain: &[CertificateDer],
    anchors: &[(i64, TrustAnchor<'static>)],
    time: UnixTime,
) -> Result<Vec<i64>, EnrollmentRejectionReason> {
    let Some((end_entity_der, intermediates)) = client_chain.split_first() else {
        return Err(EnrollmentRejectionReason::EmptyChain);
    };
    let trust_anchors: Vec<_> = anchors.iter().map(|(_, anchor)| anchor.clone()).collect();

    let cert = webpki::EndEntityCert::try_from(end_entity_der)
        .map_err(EnrollmentRejectionReason::InvalidChain)?;

    let path = cert
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &trust_anchors,
            intermediates,
            time,
            &AnyEku,
            None, // no revocation check of the enrollment chain (OP11, AC6)
            None,
        )
        .map_err(EnrollmentRejectionReason::InvalidChain)?;

    Ok(anchors
        .iter()
        .filter(|(_, anchor)| anchor == path.anchor())
        .map(|(id, _)| *id)
        .collect())
}

/// Steps 3 to 6: decides for a client whose chain is verified, and continues
/// with [`issue`] if all checks hold.
fn decide_authenticated(
    store: &Store,
    now: SystemTime,
    mediator_root: &MediatorRoot,
    enrollment_config: &EnrollmentConfig,
    client: &AuthenticatedClient,
    csr_der: &CertificateSigningRequestDer,
) -> Result<EnrollmentDecisionResult, DecisionError> {
    // Step 3: the client certificate must carry the enrollment OID
    if !client
        .extended_key_usages
        .contains(&enrollment_config.enrollment_oid)
    {
        return Ok(EnrollmentDecisionResult::Rejected(
            EnrollmentRejectionReason::MissingEnrollmentOid,
        ));
    }

    // Step 4: the identity must be known and approved
    let Some(identity) = store.find_identity(&client.common_name)? else {
        return Ok(EnrollmentDecisionResult::Pending);
    };
    if !identity.approved {
        return Ok(EnrollmentDecisionResult::Rejected(
            EnrollmentRejectionReason::IdentityNotApproved,
        ));
    }

    // Step 5: the chain must end at the enrollment root bound to the identity
    if !client
        .enrollment_root_ids
        .contains(&identity.enrollment_root_id)
    {
        return Ok(EnrollmentDecisionResult::Rejected(
            EnrollmentRejectionReason::WrongEnrollmentRoot,
        ));
    }

    // Step 6: the CSR must be valid and name the authenticated client
    let csr = match parse_csr(csr_der) {
        Ok(csr) => csr,
        Err(e) => {
            return Ok(EnrollmentDecisionResult::Rejected(
                EnrollmentRejectionReason::InvalidCsr(e),
            ));
        }
    };

    if csr.common_name != identity.identity {
        return Ok(EnrollmentDecisionResult::Rejected(
            EnrollmentRejectionReason::IdentityMismatch,
        ));
    }

    issue(store, now, mediator_root, enrollment_config, csr)
}

/// Steps 7 and 8: issues and stores the certificate for `csr`. The caller must
/// have checked that the common name of the CSR is the authenticated, approved
/// identity (steps 4 to 6).
fn issue(
    store: &Store,
    now: SystemTime,
    mediator_root: &MediatorRoot,
    enrollment_config: &EnrollmentConfig,
    csr: ParsedCsr,
) -> Result<EnrollmentDecisionResult, DecisionError> {
    let granted_ekus = granted_extended_key_usages(
        &csr.requested_extended_key_usages,
        &enrollment_config.known_extended_key_usages,
    );

    let crl_uris: Vec<&str> = enrollment_config
        .crl_distribution_point_uris
        .iter()
        .map(String::as_str)
        .collect();

    let spec = EndEntitySpec {
        common_name: &csr.common_name,
        extended_key_usages: &granted_ekus,
        serial_number: store.next_serial()?,
        not_before: now,
        validity: enrollment_config.certificate_validity,
        crl_distribution_point_uris: &crl_uris,
        dns_names: &[],
    };

    let issued_certificate = issue_certificate(
        &spec,
        &csr.public_key_der,
        &mediator_root.certificate,
        &mediator_root.key_pair,
    )?;

    store.save_issued_certificate(spec.serial_number, &csr.common_name, &issued_certificate)?;

    Ok(EnrollmentDecisionResult::Issued {
        certificate: issued_certificate,
        serial: spec.serial_number,
        requested_extended_key_usages: csr.requested_extended_key_usages,
    })
}

/// Step 7: keeps the requested extended key usages the mediator knows (R29), in
/// the order of the CSR and without duplicates. The result may be empty. The
/// certificate is then issued without the extension.
fn granted_extended_key_usages(requested: &[Oid], known: &[Oid]) -> Vec<Oid> {
    let mut granted: Vec<Oid> = Vec::new();
    for eku in requested {
        if known.contains(eku) && !granted.contains(eku) {
            granted.push(eku.clone());
        }
    }
    granted
}

#[cfg(test)]
mod tests {

    use fixtures::{Credential, TestCa, enrollment_oid, test_time};
    use pki_common::{CsrSpec, create_csr};

    use crate::{
        audit::{Actor, AuditEvent},
        decision::{
            create_or_approve_identity, enroll, load_or_create_mediator_root,
            withdraw_identity_approval,
        },
        test_support::{
            TestEnv, administrator, enrollment_config, garbage_certificate, known_eku,
            manufacturer_ca, mediator_root_config,
        },
    };

    use super::*;

    const DEVICE_NAME: &str = "device-01";

    fn setup() -> (TestEnv, MediatorRoot, TestCa) {
        let env = TestEnv::new();
        let mediator_root =
            load_or_create_mediator_root(&env.store, &env.clock, &mediator_root_config())
                .expect("failed creating mediator root");

        let test_ca = manufacturer_ca();

        let root_id = env.trust(&test_ca);
        create_or_approve_identity(
            &env.store,
            DEVICE_NAME,
            root_id,
            &env.clock,
            administrator(),
        )
        .expect("failed creating identity");

        (env, mediator_root, test_ca)
    }

    fn enroll_with(
        env: &TestEnv,
        mediator_root: &MediatorRoot,
        csr_common_name: &str,
        csr_extended_key_usages: &[Oid],
        enrollment_credential: Credential,
    ) -> EnrollmentOutcome {
        let csr_spec = CsrSpec {
            common_name: csr_common_name,
            extended_key_usages: csr_extended_key_usages,
        };

        let csr =
            create_csr(&csr_spec, &enrollment_credential.key_pair).expect("failed creating csr");

        enroll(
            &env.store,
            &env.clock,
            mediator_root,
            &enrollment_config(),
            &[enrollment_credential.certificate],
            &csr,
        )
        .expect("failed to enroll")
    }

    fn enrollment_credential(test_ca: &TestCa, common_name: &str) -> Credential {
        test_ca.issue(
            common_name,
            &[enrollment_oid()],
            test_time(),
            Duration::from_hours(1),
        )
    }

    #[test]
    fn approved_identity_gets_certificate() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        let EnrollmentOutcome::Issued(certificate) = &result else {
            panic!("unexpected outcome: {result:?}");
        };
        let certificate = parse_certificate(certificate).expect("failed parsing certificate");
        assert_eq!(certificate.common_name, DEVICE_NAME);
        assert_eq!(certificate.extended_key_usages, vec![known_eku()]);
    }

    #[test]
    fn unknown_identity_is_pending() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = enrollment_credential(&test_ca, "device-02");

        let result = enroll_with(
            &env,
            &mediator_root,
            "device-02",
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(result, EnrollmentOutcome::Pending),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn withdrawn_identity_is_rejected() {
        let (env, mediator_root, test_ca) = setup();

        withdraw_identity_approval(&env.store, DEVICE_NAME, &env.clock, administrator())
            .expect("failed withdrawing approval");

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::IdentityNotApproved)
            ),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn untrusted_manufacturer_is_rejected() {
        let (env, mediator_root, _) = setup();

        let test_ca = TestCa::new(
            "Untrusted Manufacturer",
            test_time(),
            Duration::from_hours(1),
        );

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::InvalidChain(
                    webpki::Error::UnknownIssuer,
                ))
            ),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn expired_enrollment_certificate_is_rejected() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = test_ca.issue(
            DEVICE_NAME,
            &[enrollment_oid()],
            test_time() - Duration::from_hours(2),
            Duration::from_hours(1),
        );

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::InvalidChain(
                    webpki::Error::CertExpired { .. },
                ))
            ),
            "unexpected outcome: {result:?}"
        );
    }

    /// RFC 5280 (section 6.1) does not count the self-signed root as part of the
    /// validated path, so only the client certificate has to be valid (UC3-A3).
    #[test]
    fn expired_enrollment_root_is_accepted() {
        let (env, mediator_root, test_ca) = setup();

        // Outlives the root, which is valid for one hour.
        let enrollment_credential = test_ca.issue(
            DEVICE_NAME,
            &[enrollment_oid()],
            test_time(),
            Duration::from_hours(3),
        );
        env.clock.advance(Duration::from_hours(2));

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(result, EnrollmentOutcome::Issued(_)),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn certificate_without_enrollment_oid_is_rejected() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential =
            test_ca.issue(DEVICE_NAME, &[], test_time(), Duration::from_hours(1));

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::MissingEnrollmentOid)
            ),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn garbage_certificate_is_rejected() {
        let (env, mediator_root, test_ca) = setup();

        let garbage_credential = Credential {
            certificate: garbage_certificate(),
            ..enrollment_credential(&test_ca, DEVICE_NAME)
        };

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            garbage_credential,
        );

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::InvalidCertificate(
                    CertificateError::Malformed,
                ))
            ),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn chain_to_other_root_is_rejected() {
        let (env, mediator_root, _) = setup();

        let other_ca = manufacturer_ca();
        env.trust(&other_ca);

        let enrollment_credential = other_ca.issue(
            DEVICE_NAME,
            &[enrollment_oid()],
            test_time(),
            Duration::from_hours(1),
        );

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::WrongEnrollmentRoot)
            ),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn garbage_csr_is_rejected() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll(
            &env.store,
            &env.clock,
            &mediator_root,
            &enrollment_config(),
            &[enrollment_credential.certificate],
            &CertificateSigningRequestDer::from(vec![1, 2, 3]),
        )
        .expect("failed to enroll");

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::InvalidCsr(
                    CsrError::Malformed
                ))
            ),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn csr_with_other_identity_is_rejected() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll_with(
            &env,
            &mediator_root,
            "device-02",
            &[known_eku()],
            enrollment_credential,
        );

        assert!(
            matches!(
                result,
                EnrollmentOutcome::Rejected(EnrollmentRejectionReason::IdentityMismatch)
            ),
            "unexpected outcome: {result:?}"
        );
    }

    #[test]
    fn unknown_ekus_are_dropped() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[
                known_eku(),
                known_eku(),
                Oid::new(vec![2, 25, 42]).expect("failed creating oid"),
            ],
            enrollment_credential,
        );

        let EnrollmentOutcome::Issued(certificate) = &result else {
            panic!("unexpected outcome: {result:?}");
        };
        let certificate = parse_certificate(certificate).expect("failed parsing certificate");
        assert_eq!(certificate.extended_key_usages, vec![known_eku()]);
    }

    #[test]
    fn only_unknown_ekus_give_certificate_without_eku() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[Oid::new(vec![2, 25, 42]).expect("failed creating oid")],
            enrollment_credential,
        );

        let EnrollmentOutcome::Issued(certificate) = &result else {
            panic!("unexpected outcome: {result:?}");
        };
        let certificate = parse_certificate(certificate).expect("failed parsing certificate");
        assert_eq!(certificate.extended_key_usages, vec![]);
    }

    #[test]
    fn issued_certificate_chains_to_mediator_root() {
        let (env, mediator_root, test_ca) = setup();

        let enrollment_credential = enrollment_credential(&test_ca, DEVICE_NAME);

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential,
        );

        let EnrollmentOutcome::Issued(certificate) = result else {
            panic!("unexpected outcome: {result:?}");
        };
        let anchor = webpki::anchor_from_trusted_cert(&mediator_root.certificate)
            .expect("failed reading mediator root")
            .to_owned();
        let time = unix_time(test_time()).expect("test time should be after 1970");

        // The id is arbitrary, it only has to come back.
        let ids = verify_client_chain(&[certificate], &[(1, anchor)], time)
            .expect("certificate should chain to the mediator root");

        assert_eq!(ids, vec![1]);
    }

    #[test]
    fn serials_increase() {
        let (env, mediator_root, test_ca) = setup();

        let issue_and_read_serial = || {
            let result = enroll_with(
                &env,
                &mediator_root,
                DEVICE_NAME,
                &[known_eku()],
                enrollment_credential(&test_ca, DEVICE_NAME),
            );
            let EnrollmentOutcome::Issued(certificate) = result else {
                panic!("unexpected outcome: {result:?}");
            };
            webpki::EndEntityCert::try_from(&certificate)
                .expect("failed reading certificate")
                .serial()
                .to_vec()
        };

        assert_eq!(issue_and_read_serial(), [1]);
        assert_eq!(issue_and_read_serial(), [2]);
    }

    #[test]
    fn issued_certificate_is_audited() {
        let (env, mediator_root, test_ca) = setup();

        // The unknown usage is not granted, but still recorded as requested.
        let requested = vec![
            known_eku(),
            Oid::new(vec![2, 25, 42]).expect("failed creating oid"),
        ];

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &requested,
            enrollment_credential(&test_ca, DEVICE_NAME),
        );

        assert!(
            matches!(result, EnrollmentOutcome::Issued(_)),
            "unexpected outcome: {result:?}"
        );

        let records = env
            .store
            .read_audit_records()
            .expect("failed reading audit records");
        let record = records.last().expect("issuance should be recorded");
        assert_eq!(
            record.actor,
            Actor::Participant {
                common_name: Some(DEVICE_NAME.to_string()),
                authenticated: true,
            }
        );
        assert_eq!(
            record.event,
            AuditEvent::CertificateIssued {
                serial: 1,
                requested_extended_key_usages: requested,
            }
        );
    }

    #[test]
    fn pending_enrollment_is_audited() {
        let (env, mediator_root, test_ca) = setup();

        let result = enroll_with(
            &env,
            &mediator_root,
            "device-02",
            &[known_eku()],
            enrollment_credential(&test_ca, "device-02"),
        );

        assert!(
            matches!(result, EnrollmentOutcome::Pending),
            "unexpected outcome: {result:?}"
        );

        let records = env
            .store
            .read_audit_records()
            .expect("failed reading audit records");
        let record = records
            .last()
            .expect("pending enrollment should be recorded");
        assert_eq!(
            record.actor,
            Actor::Participant {
                common_name: Some("device-02".to_string()),
                authenticated: true,
            }
        );
        assert_eq!(record.event, AuditEvent::EnrollmentPending);
    }

    #[test]
    fn chain_rejection_logs_claimed_name() {
        let (env, mediator_root, _) = setup();
        let untrusted_ca = manufacturer_ca();

        let result = enroll_with(
            &env,
            &mediator_root,
            DEVICE_NAME,
            &[known_eku()],
            enrollment_credential(&untrusted_ca, DEVICE_NAME),
        );

        let EnrollmentOutcome::Rejected(reason @ EnrollmentRejectionReason::InvalidChain(_)) =
            &result
        else {
            panic!("unexpected outcome: {result:?}");
        };

        let records = env
            .store
            .read_audit_records()
            .expect("failed reading audit records");
        let record = records.last().expect("rejection should be recorded");
        assert_eq!(
            record.actor,
            Actor::Participant {
                common_name: Some(DEVICE_NAME.to_string()),
                authenticated: false,
            }
        );
        assert_eq!(
            record.event,
            AuditEvent::EnrollmentRejected {
                reason: reason.to_string(),
            }
        );
    }

    #[test]
    fn empty_chain_logs_no_name() {
        let (env, mediator_root, test_ca) = setup();

        // The CSR names the device, but without a client certificate that name
        // must not reach the audit trail.
        let csr_spec = CsrSpec {
            common_name: DEVICE_NAME,
            extended_key_usages: &[known_eku()],
        };
        let key_pair = enrollment_credential(&test_ca, DEVICE_NAME).key_pair;
        let csr = create_csr(&csr_spec, &key_pair).expect("failed creating csr");

        let result = enroll(
            &env.store,
            &env.clock,
            &mediator_root,
            &enrollment_config(),
            &[],
            &csr,
        )
        .expect("failed to enroll");

        let EnrollmentOutcome::Rejected(reason @ EnrollmentRejectionReason::EmptyChain) = &result
        else {
            panic!("unexpected outcome: {result:?}");
        };

        let records = env
            .store
            .read_audit_records()
            .expect("failed reading audit records");
        let record = records.last().expect("rejection should be recorded");
        assert_eq!(
            record.actor,
            Actor::Participant {
                common_name: None,
                authenticated: false,
            }
        );
        assert_eq!(
            record.event,
            AuditEvent::EnrollmentRejected {
                reason: reason.to_string(),
            }
        );
    }
}
