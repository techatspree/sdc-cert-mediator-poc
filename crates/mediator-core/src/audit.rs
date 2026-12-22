//! Audit trail of the mediator (E4): every decision with its time, the
//! identity that caused it and its outcome. Stored as JSON lines by `store`.

use pki_common::Oid;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// The identity that caused a decision.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Actor {
    /// The mediator itself, e.g. when creating its root on first start.
    Mediator,
    /// An administrator.
    Administrator {
        /// Name of the administrator.
        name: String,
    },
    /// A participant requesting a certificate.
    Participant {
        /// Common name of the enrollment certificate, `None` if it could not
        /// be read.
        common_name: Option<String>,
        /// Whether the certificate chain was verified. If not, `common_name`
        /// is only claimed.
        authenticated: bool,
    },
}

/// A decision of the mediator.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEvent {
    /// The mediator root was created.
    MediatorRootCreated,
    /// An enrollment root certificate was added to the trusted ones.
    EnrollmentRootTrusted {
        /// Identifier under which the root is stored.
        id: i64,
        /// Human-readable name of the root, typically the manufacturer.
        label: String,
    },
    /// An enrollment root certificate was rejected.
    EnrollmentRootRejected {
        /// Human-readable name given for the root.
        label: String,
        /// Why the root was rejected.
        reason: String,
    },
    /// An identity was approved: newly added or approved again (R9).
    IdentityApproved {
        /// The approved identity, i.e. the common name of the participant.
        identity: String,
        /// The enrollment root the identity's chain must end at (E13).
        enrollment_root_id: i64,
    },
    /// The approval of an identity was withdrawn (R9). It stays
    /// known as not approved.
    IdentityApprovalWithdrawn {
        /// The identity whose approval was withdrawn.
        identity: String,
    },
    /// Approving an identity was rejected.
    IdentityApprovalRejected {
        /// The identity that was to be added.
        identity: String,
        /// Why the identity was rejected.
        reason: String,
    },
    /// An SDC certificate was issued to a participant.
    CertificateIssued {
        /// Serial number of the certificate, under which it is stored.
        serial: u64,
        /// The extended key usages requested in the CSR, including those
        /// dropped by R29. The granted ones can be read from the certificate
        /// stored under `serial`. The CSR itself is not stored, so only this
        /// field keeps what was requested, and both together show what the
        /// filter removed, down to an empty result.
        requested_extended_key_usages: Vec<Oid>,
    },
    /// A participant with a verified certificate chain requested a certificate,
    /// but no administrator has added its identity yet (R23).
    EnrollmentPending,
    /// An enrollment request was rejected.
    EnrollmentRejected {
        /// Why the request was rejected.
        reason: String,
    },
}

/// One entry of the audit trail.
#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct AuditRecord {
    /// When the decision was made, written as RFC 3339.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Who caused the decision.
    pub actor: Actor,
    /// What was decided.
    pub event: AuditEvent,
}
