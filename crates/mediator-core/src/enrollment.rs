use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pki_common::{
    CertificateError, Clock, CsrError, EndEntitySpec, Oid, issue_certificate, parse_certificate,
    parse_csr,
};
use rustls_pki_types::{CertificateDer, CertificateSigningRequestDer, UnixTime};

use crate::{
    decision::{DecisionError, MediatorRoot},
    store::{KnownIdentity, Store},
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
