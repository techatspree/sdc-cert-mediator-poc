use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Actor {
    Mediator,
    Administrator { name: String },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEvent {
    MediatorRootCreated,
    EnrollmentRootTrusted { id: i64, label: String },
    EnrollmentRootRejected { label: String, reason: String },
}

#[derive(Serialize, Deserialize, Debug, PartialEq)]
pub struct AuditRecord {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub actor: Actor,
    pub event: AuditEvent,
}
