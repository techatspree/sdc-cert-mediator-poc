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

pub(crate) struct EnrollmentDecision {
    pub common_name: Option<String>,
    pub authenticated: bool,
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

pub(crate) enum EnrollmentDecisionResult {
    Issued {
        certificate: CertificateDer<'static>,
        serial: u64,
        requested_extended_key_usages: Vec<Oid>,
    },
    Pending,
    Rejected(EnrollmentRejectionReason),
}

struct AuthenticatedClient {
    common_name: String,
    extended_key_usages: Vec<Oid>,
    /// Ids of the enrollment roots the verified chain ends at (E13).
    enrollment_root_ids: Vec<i64>,
}

struct AnyEku;

impl webpki::ExtendedKeyUsageValidator for AnyEku {
    fn validate(&self, _: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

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

fn parse_client_certificate(
    client_chain: &[CertificateDer],
) -> Result<ParsedCertificate, EnrollmentRejectionReason> {
    let Some((end_entity_der, _)) = client_chain.split_first() else {
        return Err(EnrollmentRejectionReason::EmptyChain);
    };

    parse_certificate(end_entity_der).map_err(|e| EnrollmentRejectionReason::InvalidCertificate(e))
}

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

fn unix_time(now: SystemTime) -> Result<UnixTime, DecisionError> {
    match now.duration_since(UNIX_EPOCH) {
        Ok(time) => Ok(UnixTime::since_unix_epoch(time)),
        Err(e) => Err(DecisionError::ClockBeforeEpoch(e)),
    }
}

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

fn decide_authenticated(
    store: &Store,
    now: SystemTime,
    mediator_root: &MediatorRoot,
    enrollment_config: &EnrollmentConfig,
    client: &AuthenticatedClient,
    csr_der: &CertificateSigningRequestDer,
) -> Result<EnrollmentDecisionResult, DecisionError> {
    if !client
        .extended_key_usages
        .contains(&enrollment_config.enrollment_oid)
    {
        return Ok(EnrollmentDecisionResult::Rejected(
            EnrollmentRejectionReason::MissingEnrollmentOid,
        ));
    }

    let Some(identity) = store.find_identity(&client.common_name)? else {
        return Ok(EnrollmentDecisionResult::Pending);
    };
    if !identity.approved {
        return Ok(EnrollmentDecisionResult::Rejected(
            EnrollmentRejectionReason::IdentityNotApproved,
        ));
    }

    if !client
        .enrollment_root_ids
        .contains(&identity.enrollment_root_id)
    {
        return Ok(EnrollmentDecisionResult::Rejected(
            EnrollmentRejectionReason::WrongEnrollmentRoot,
        ));
    }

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

fn granted_extended_key_usages(requested: &[Oid], known: &[Oid]) -> Vec<Oid> {
    let mut granted: Vec<Oid> = Vec::new();
    for eku in requested {
        if known.contains(eku) && !granted.contains(eku) {
            granted.push(eku.clone());
        }
    }
    granted
}
