//! Persistence of the mediator state: SQLite for certificates and lists,
//! PEM files in the data directory for private keys.
//!
//! Keys are stored unencrypted. This is a simplification of the proof of
//! concept and not suitable for production use.

use std::{
    fs::OpenOptions,
    io::Write,
    // Unix-only: sets file permissions on creation. The prototype runs on
    // macOS and Linux containers, so no Windows fallback is provided.
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use pki_common::KeyPair;
use rusqlite::{Connection, OptionalExtension, Row};
use rustls_pki_types::CertificateDer;

use crate::audit::AuditRecord;

/// Reasons why reading or writing the persisted state failed.
#[derive(Debug)]
pub enum StoreError {
    /// The SQLite database returned an error.
    Sqlite(rusqlite::Error),
    /// A file in the data directory could not be read or written.
    Io(std::io::Error),
    /// A stored private key could not be parsed.
    Key(pki_common::Error),
    /// Data that belongs together is only partly present, e.g. a certificate
    /// without its key.
    Inconsistent(&'static str),
    /// An entry that must be unique is already stored.
    AlreadyExists(String),
    /// An audit record could not be serialized or parsed.
    Json(serde_json::Error),
    /// An entry that another entry refers to does not exist.
    NotFound(String),
}

// Display names only this layer's failure. The underlying error is exposed
// through `source()`, so a report that walks the chain shows it exactly once.
// `DecisionError` follows the same convention.
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(_) => write!(f, "database error"),
            Self::Io(_) => write!(f, "io error"),
            Self::Key(_) => write!(f, "key error"),
            Self::Inconsistent(msg) => write!(f, "inconsistency error: {msg}"),
            Self::AlreadyExists(msg) => write!(f, "duplication error: {msg}"),
            Self::Json(_) => write!(f, "logging error"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Key(e) => Some(e),
            Self::Json(e) => Some(e),
            Self::AlreadyExists(_) => None,
            Self::Inconsistent(_) => None,
            Self::NotFound(_) => None,
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        StoreError::Sqlite(err)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(err: serde_json::Error) -> Self {
        StoreError::Json(err)
    }
}

impl From<std::io::Error> for StoreError {
    fn from(err: std::io::Error) -> Self {
        StoreError::Io(err)
    }
}

impl From<pki_common::Error> for StoreError {
    fn from(err: pki_common::Error) -> Self {
        StoreError::Key(err)
    }
}

/// An enrollment root certificate of a manufacturer that the mediator trusts.
#[derive(PartialEq, Debug)]
pub struct EnrollmentRoot {
    /// Identifier assigned on storage. `i64` because SQLite has no unsigned
    /// integers.
    pub id: i64,
    /// Human-readable name, typically the manufacturer.
    pub label: String,
    /// The DER-encoded root certificate.
    pub certificate: CertificateDer<'static>,
}

/// An identity on the list of known identities, bound to one enrollment
/// root (E13).
///
/// The approved entries form the list of approved identities (R8, R9). An
/// identity whose approval is withdrawn stays known as not approved, so the mediator
/// rejects it without a pending state (UC3-A2).
#[derive(Debug, PartialEq, Clone)]
pub struct KnownIdentity {
    /// The identity, i.e. the common name of the participant.
    pub identity: String,
    /// The enrollment root the identity's chain must end at.
    pub enrollment_root_id: i64,
    /// Whether the identity is approved for enrollment.
    pub approved: bool,
}

/// Access to the persisted state in one data directory.
pub struct Store {
    conn: Connection,
    data_dir: PathBuf,
}

impl Store {
    const ROOT_KEY_FILE: &str = "mediator-root.key.pem";
    const AUDIT_LOG_FILE: &str = "audit.jsonl";

    /// Opens the store in `data_dir`, creating the directory, the database
    /// and its tables if they do not exist yet.
    ///
    /// # Errors
    ///
    /// Returns an error if the directory cannot be created or the database
    /// cannot be opened or initialised.
    pub fn open(data_dir: &Path) -> Result<Self, StoreError> {
        std::fs::create_dir_all(data_dir)?;
        let conn = Connection::open(data_dir.join("mediator.db"))?;

        conn.execute_batch(
            r"
            PRAGMA foreign_keys = ON;

            -- single row: there is only one mediator root
            CREATE TABLE IF NOT EXISTS mediator_root (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                certificate BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS enrollment_root (
                id          INTEGER PRIMARY KEY,
                label       TEXT NOT NULL,
                certificate BLOB NOT NULL UNIQUE
            );
            CREATE TABLE IF NOT EXISTS known_identity (
                identity           TEXT PRIMARY KEY,
                enrollment_root_id INTEGER NOT NULL REFERENCES enrollment_root(id),
                -- boolean: whether the identity is approved
                approved           INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS issued_certificate (
                serial      INTEGER PRIMARY KEY CHECK (serial > 0),
                identity    TEXT NOT NULL,
                certificate BLOB NOT NULL
            );
            ",
        )?;

        Ok(Self {
            conn,
            data_dir: data_dir.to_path_buf(),
        })
    }

    /// Persists the mediator root: the key as a PEM file readable only by the
    /// owner, the certificate in the database.
    ///
    /// The key is written first. If saving is interrupted in between, a key
    /// without certificate remains, which [`Store::load_mediator_root`]
    /// reports as inconsistent. The reverse order could leave a certificate
    /// whose key is lost.
    ///
    /// # Errors
    ///
    /// Returns an error if a key file already exists, so an existing key is
    /// never overwritten, or if writing the file or the database fails.
    pub fn save_mediator_root(
        &self,
        certificate: &CertificateDer,
        key_pair: &KeyPair,
    ) -> Result<(), StoreError> {
        let key_path = self.data_dir.join(Self::ROOT_KEY_FILE);

        let mut file = OpenOptions::new()
            .write(true) // open for writing
            .create_new(true) // create; error if the file already exists
            .mode(0o600) // permissions: owner may read/write, nobody else
            .open(&key_path)?;

        file.write_all(key_pair.serialize_pem().as_bytes())?;

        self.conn.execute(
            "INSERT INTO mediator_root (id, certificate) VALUES (1, ?1)",
            rusqlite::params![certificate.as_ref()],
        )?;

        Ok(())
    }

    /// Loads the mediator root, or `None` if none has been saved yet.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Inconsistent`] if only the certificate or only
    /// the key is present, and other variants if reading or parsing fails.
    pub fn load_mediator_root(
        &self,
    ) -> Result<Option<(CertificateDer<'static>, KeyPair)>, StoreError> {
        let certificate = self
            .conn
            .query_row(
                "SELECT certificate FROM mediator_root WHERE id = 1",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let key_pem = match std::fs::read_to_string(self.data_dir.join(Self::ROOT_KEY_FILE)) {
            Ok(pem) => Some(pem),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };

        match (certificate, key_pem) {
            (Some(certificate), Some(key_pem)) => Ok(Some((
                CertificateDer::from(certificate),
                KeyPair::from_pem(&key_pem)?,
            ))),
            (None, None) => Ok(None),
            (Some(_), None) => Err(StoreError::Inconsistent(
                "mediator root certificate without key file",
            )),
            (None, Some(_)) => Err(StoreError::Inconsistent(
                "key file without mediator root certificate",
            )),
        }
    }

    /// Stores an enrollment root certificate and returns its identifier.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] if the same certificate is
    /// already stored, and [`StoreError::Sqlite`] if writing fails.
    pub fn add_enrollment_root(
        &self,
        label: &str,
        certificate: &CertificateDer,
    ) -> Result<i64, StoreError> {
        match self.conn.execute(
            "INSERT INTO enrollment_root (label, certificate) VALUES (?1, ?2)",
            rusqlite::params![label, certificate.as_ref()],
        ) {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::ConstraintViolation =>
            {
                Err(StoreError::AlreadyExists(format!(
                    "enrollment root certificate already stored (label: {label})"
                )))
            }
            Err(e) => Err(e.into()),
            Ok(_) => Ok(self.conn.last_insert_rowid()),
        }
    }

    /// Returns all stored enrollment root certificates in insertion order.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if reading fails.
    pub fn list_enrollment_roots(&self) -> Result<Vec<EnrollmentRoot>, StoreError> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, label, certificate FROM enrollment_root ORDER BY id")?;
        let roots = stmt
            .query_map([], |row| {
                Ok(EnrollmentRoot {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    certificate: CertificateDer::from(row.get::<_, Vec<u8>>(2)?),
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(roots)
    }

    /// Withdraws the approval of `identity`. It stays known as not
    /// approved. Returns `true` if it was approved before, `false` if
    /// it was unknown or already not approved.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if writing fails.
    pub fn withdraw_identity_approval(&self, identity: &str) -> Result<bool, StoreError> {
        let withdrawn = self.conn.execute(
            "UPDATE known_identity SET approved = 0 WHERE identity = ?1 AND approved = 1",
            [identity],
        )?;
        Ok(withdrawn > 0)
    }

    /// Returns the known identity `identity`, approved or not, or `None` if
    /// it is unknown.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if reading fails.
    pub fn find_identity(&self, identity: &str) -> Result<Option<KnownIdentity>, StoreError> {
        self.conn
            .query_row(
                "SELECT identity, enrollment_root_id, approved FROM known_identity WHERE identity = ?1",
                [identity],
                identity_from_row,
            )
            .optional()
            .map_err(StoreError::Sqlite)
    }

    /// Returns all approved identities, sorted by identity (R8).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if reading fails.
    pub fn list_approved_identities(&self) -> Result<Vec<KnownIdentity>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT identity, enrollment_root_id, approved FROM known_identity WHERE approved = 1 ORDER BY identity",
        )?;
        let identities = stmt
            .query_map([], identity_from_row)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(identities)
    }

    /// Approves `identity` for enrollment, bound to the enrollment root
    /// `enrollment_root_id`. A new identity is added, a known but not
    /// approved one is approved again.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] if the identity is already
    /// approved, [`StoreError::NotFound`] if no enrollment root with that id
    /// exists, and [`StoreError::Sqlite`] if writing fails.
    pub fn create_or_approve_identity(
        &self,
        identity: &str,
        enrollment_root_id: i64,
    ) -> Result<(), StoreError> {
        // Upsert: insert a new identity, or approve a known one again. The
        // WHERE clause skips the update if the identity is already approved,
        // so no row changes and `execute` returns 0.
        let changed = self.conn.execute(
            "INSERT INTO known_identity (identity, enrollment_root_id, approved)
             VALUES (?1, ?2, 1)
             ON CONFLICT(identity) DO UPDATE
                 SET approved = 1,
                     enrollment_root_id = excluded.enrollment_root_id
                 WHERE approved = 0",
            rusqlite::params![identity, enrollment_root_id],
        );

        match changed {
            Ok(0) => Err(StoreError::AlreadyExists(format!(
                "identity already approved (identity: {identity})"
            ))),
            Ok(_) => Ok(()),
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_FOREIGNKEY =>
            {
                Err(StoreError::NotFound(format!(
                    "enrollment root id not found (id: {enrollment_root_id})"
                )))
            }
            Err(e) => Err(e.into()),
        }
    }

    /// Returns the serial number for the next certificate: one more than the
    /// highest stored, starting at 1. The number is not reserved, it is only
    /// taken once [`Store::save_issued_certificate`] stored the certificate.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] if the database cannot be read.
    pub fn next_serial(&self) -> Result<u64, StoreError> {
        // No race between this read and `save_issued_certificate`: `Store`
        // holds a single connection and is not `Sync`, so the server (M3) has
        // to put it behind a mutex anyway. Should that change, the primary
        // key still rejects a duplicate serial with `AlreadyExists`.
        self.conn
            .query_row(
                "SELECT COALESCE(MAX(serial), 0) + 1 FROM issued_certificate",
                [],
                |row| row.get::<_, u64>(0),
            )
            .map_err(StoreError::Sqlite)
    }

    /// Stores a certificate issued to `identity` under its serial number.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::AlreadyExists`] if the serial number is already
    /// taken and [`StoreError::Sqlite`] if the database cannot be written.
    pub fn save_issued_certificate(
        &self,
        serial: u64,
        identity: &str,
        certificate: &CertificateDer,
    ) -> Result<(), StoreError> {
        match self.conn.execute(
            "INSERT INTO issued_certificate (serial, identity, certificate) VALUES (?1, ?2, ?3)",
            rusqlite::params![serial, identity, certificate.as_ref()],
        ) {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_PRIMARYKEY =>
            {
                Err(StoreError::AlreadyExists(format!(
                    "certificate serial already stored (serial: {serial})"
                )))
            }
            Err(e) => Err(e.into()),
            Ok(_) => Ok(()),
        }
    }

    /// Appends `record` as one JSON line to the audit log file.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Json`] if the record cannot be serialized and
    /// [`StoreError::Io`] if the file cannot be opened or written.
    pub fn append_audit_record(&self, record: &AuditRecord) -> Result<(), StoreError> {
        let mut log_file = OpenOptions::new()
            .append(true)
            .create(true)
            .open(self.data_dir.join(Self::AUDIT_LOG_FILE))?;
        let mut record_string = serde_json::to_string(record)?;
        record_string.push('\n');
        log_file.write_all(record_string.as_bytes())?;
        Ok(())
    }

    /// Returns all audit records in the order they were written. A missing
    /// log file means that nothing has been recorded yet and yields an empty
    /// list.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Io`] if the file cannot be read and
    /// [`StoreError::Json`] if a line is not a valid record.
    pub fn read_audit_records(&self) -> Result<Vec<AuditRecord>, StoreError> {
        let content = match std::fs::read_to_string(self.data_dir.join(Self::AUDIT_LOG_FILE)) {
            Ok(res) => res,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(e) => return Err(e.into()),
        };
        let records = content
            .lines()
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(records)
    }
}

/// Maps a row of `SELECT identity, enrollment_root_id, approved` to a
/// [`KnownIdentity`].
fn identity_from_row(row: &Row) -> rusqlite::Result<KnownIdentity> {
    Ok(KnownIdentity {
        identity: row.get(0)?,
        enrollment_root_id: row.get(1)?,
        approved: row.get(2)?,
    })
}

#[cfg(test)]
mod tests {
    use fixtures::test_time;
    use time::OffsetDateTime;

    use super::*;
    use crate::{
        audit::{Actor, AuditEvent},
        test_support::{TestEnv, administrator, garbage_certificate, self_signed_root},
    };

    #[test]
    fn empty_store_has_no_mediator_root() {
        let env = TestEnv::new();
        assert!(
            env.store
                .load_mediator_root()
                .expect("failed trying to load the mediator root")
                .is_none()
        );
    }

    #[test]
    fn saved_mediator_root_roundtrips() {
        let env = TestEnv::new();
        let (root_ca_cert, root_key_pair) = self_signed_root();

        env.store
            .save_mediator_root(&root_ca_cert, &root_key_pair)
            .expect("failed saving mediator root");

        let (loaded_cert, loaded_key_pair) = env
            .store
            .load_mediator_root()
            .expect("failed loading mediator root")
            .expect("no certificate found");

        assert_eq!(root_ca_cert, loaded_cert);
        assert_eq!(
            root_key_pair.serialize_pem(),
            loaded_key_pair.serialize_pem()
        );
    }

    #[test]
    fn certificate_without_key_is_inconsistent() {
        let env = TestEnv::new();
        let (root_ca_cert, root_key_pair) = self_signed_root();

        env.store
            .save_mediator_root(&root_ca_cert, &root_key_pair)
            .expect("failed saving mediator root");

        std::fs::remove_file(env.data_dir().join(Store::ROOT_KEY_FILE))
            .expect("failed deleting the pem file");

        assert!(matches!(
            env.store.load_mediator_root(),
            Err(StoreError::Inconsistent(_))
        ));
    }

    #[test]
    fn key_without_certificate_is_inconsistent() {
        let env = TestEnv::new();
        let (_, key_pair) = self_signed_root();

        std::fs::write(
            env.data_dir().join(Store::ROOT_KEY_FILE),
            key_pair.serialize_pem(),
        )
        .expect("failed writing key file");

        assert!(matches!(
            env.store.load_mediator_root(),
            Err(StoreError::Inconsistent(_))
        ));
    }

    #[test]
    fn added_enrollment_roots_are_listed() {
        let env = TestEnv::new();
        let (root_ca_cert_1, _) = self_signed_root();
        let (root_ca_cert_2, _) = self_signed_root();

        let label_1 = "Test Root Certificate 1";
        let label_2 = "Test Root Certificate 2";

        let root_1_id = env
            .store
            .add_enrollment_root(label_1, &root_ca_cert_1)
            .expect("failed adding enrollment root");
        let root_2_id = env
            .store
            .add_enrollment_root(label_2, &root_ca_cert_2)
            .expect("failed adding enrollment root");

        assert_eq!(
            env.store
                .list_enrollment_roots()
                .expect("failed getting enrollment roots"),
            vec![
                EnrollmentRoot {
                    certificate: root_ca_cert_1,
                    id: root_1_id,
                    label: label_1.to_string()
                },
                EnrollmentRoot {
                    certificate: root_ca_cert_2,
                    id: root_2_id,
                    label: label_2.to_string()
                }
            ]
        );
    }

    #[test]
    fn duplicate_enrollment_root_is_rejected() {
        let env = TestEnv::new();
        let (root_ca_cert, _) = self_signed_root();
        let label = "Test Root Certificate";

        env.store
            .add_enrollment_root(label, &root_ca_cert)
            .expect("failed adding enrollment root");

        assert!(matches!(
            env.store.add_enrollment_root(label, &root_ca_cert),
            Err(StoreError::AlreadyExists(_))
        ));
    }

    #[test]
    fn audit_log_roundtrips() {
        let env = TestEnv::new();
        let at = OffsetDateTime::from(test_time());

        let root_created = AuditRecord {
            at,
            actor: Actor::Mediator,
            event: AuditEvent::MediatorRootCreated,
        };
        let root_trusted = AuditRecord {
            at,
            actor: administrator(),
            event: AuditEvent::EnrollmentRootTrusted {
                id: 1,
                label: "Test Root".to_string(),
            },
        };

        env.store
            .append_audit_record(&root_created)
            .expect("failed appending first record");
        env.store
            .append_audit_record(&root_trusted)
            .expect("failed appending second record");

        assert_eq!(
            env.store
                .read_audit_records()
                .expect("failed reading audit log"),
            vec![root_created, root_trusted]
        );
    }

    #[test]
    fn missing_audit_log_is_empty() {
        let env = TestEnv::new();
        let log = env
            .store
            .read_audit_records()
            .expect("failed reading audit log");
        assert!(log.is_empty());
    }

    #[test]
    fn known_identity_roundtrips() {
        let env = TestEnv::new();

        let known_2 = env.create_approved_identity("device-02");
        let known_1 = env.create_approved_identity("device-01");

        assert_eq!(
            env.store
                .find_identity(&known_1.identity)
                .expect("failed finding identity"),
            Some(known_1.clone())
        );
        assert_eq!(
            env.store
                .find_identity(&known_2.identity)
                .expect("failed finding identity"),
            Some(known_2.clone())
        );

        assert_eq!(
            env.store
                .list_approved_identities()
                .expect("failed listing approved identities"),
            vec![known_1, known_2]
        );
    }

    #[test]
    fn duplicate_identity_is_rejected() {
        let env = TestEnv::new();
        let known = env.create_approved_identity("device-01");

        assert!(matches!(
            env.store
                .create_or_approve_identity(&known.identity, known.enrollment_root_id),
            Err(StoreError::AlreadyExists(_))
        ));
    }

    #[test]
    fn identity_needs_existing_root() {
        let env = TestEnv::new();
        assert!(matches!(
            env.store.create_or_approve_identity("device-01", 42),
            Err(StoreError::NotFound(_))
        ));
    }

    #[test]
    fn unknown_identity_is_not_found() {
        let env = TestEnv::new();
        assert_eq!(
            env.store
                .find_identity("device-01")
                .expect("failed finding identity"),
            None
        );
    }

    #[test]
    fn withdrawn_identity_stays_known() {
        let env = TestEnv::new();
        let known = env.create_approved_identity("device-01");

        let withdrawn = env
            .store
            .withdraw_identity_approval(&known.identity)
            .expect("failed withdrawing identity approval");

        assert!(withdrawn);
        assert!(
            env.store
                .list_approved_identities()
                .expect("failed listing approved identities")
                .is_empty()
        );
        assert_eq!(
            env.store
                .find_identity(&known.identity)
                .expect("failed finding identity"),
            Some(KnownIdentity {
                approved: false,
                ..known
            })
        );
    }

    #[test]
    fn withdrawn_identity_can_be_approved_again() {
        let env = TestEnv::new();
        let known = env.create_approved_identity("device-01");
        env.store
            .withdraw_identity_approval(&known.identity)
            .expect("failed withdrawing identity approval");

        env.store
            .create_or_approve_identity(&known.identity, known.enrollment_root_id)
            .expect("failed approving identity again");

        assert_eq!(
            env.store
                .find_identity(&known.identity)
                .expect("failed finding identity"),
            Some(known.clone())
        );
        assert_eq!(
            env.store
                .list_approved_identities()
                .expect("failed listing approved identities"),
            vec![known]
        );
    }

    #[test]
    fn saving_certificate_advances_serial() {
        let env = TestEnv::new();
        let serial = env.store.next_serial().expect("failed getting next serial");

        assert_eq!(serial, 1);

        env.store
            .save_issued_certificate(serial, "garbage", &garbage_certificate())
            .expect("failed saving issued certificate");

        assert_eq!(
            env.store.next_serial().expect("failed getting next serial"),
            2
        );
    }

    #[test]
    fn duplicate_serial_is_rejected() {
        let env = TestEnv::new();
        // The store does not inspect the certificate.
        env.store
            .save_issued_certificate(1, "device-01", &garbage_certificate())
            .expect("failed saving issued certificate");

        assert!(matches!(
            env.store
                .save_issued_certificate(1, "device-02", &garbage_certificate()),
            Err(StoreError::AlreadyExists(_))
        ));
    }
}
