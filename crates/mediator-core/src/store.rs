//! Persistence of the mediator state: SQLite for certificates and lists,
//! PEM files in the data directory for private keys.
//!
//! Keys are stored unencrypted. This is a simplification of the proof of
//! concept and not suitable for production use.

use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use pki_common::KeyPair;
use rusqlite::{Connection, OptionalExtension};
use rustls_pki_types::CertificateDer;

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
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Key(e) => Some(e),
            Self::Inconsistent(_) => None,
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(err: rusqlite::Error) -> Self {
        StoreError::Sqlite(err)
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

/// Access to the persisted state in one data directory.
pub struct Store {
    conn: Connection,
    data_dir: PathBuf,
}

impl Store {
    const PEM_FILE_NAME: &str = "mediator-root.key.pem";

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
        // single row: there is only one mediator root
        conn.execute_batch(
            r"CREATE TABLE IF NOT EXISTS mediator_root (
                id          INTEGER PRIMARY KEY CHECK (id = 1),
                certificate BLOB NOT NULL
            );",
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
        let key_path = self.data_dir.join(Self::PEM_FILE_NAME);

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
        let cert = self
            .conn
            .query_row(
                "SELECT certificate FROM mediator_root WHERE id = 1",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        let key_pem = match std::fs::read_to_string(self.data_dir.join(Self::PEM_FILE_NAME)) {
            Ok(pem) => Some(pem),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };

        match (cert, key_pem) {
            (Some(cert), Some(key_pem)) => Ok(Some((
                CertificateDer::from(cert),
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
}

#[cfg(test)]
mod tests {

    #[test]
    fn empty_store_has_no_root() {
        todo!()
    }

    #[test]
    fn saved_root_roundtrips() {
        todo!()
    }

    #[test]
    fn certificate_without_key_is_inconsistent() {
        todo!()
    }
}
