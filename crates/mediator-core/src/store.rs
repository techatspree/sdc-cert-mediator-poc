use std::{
    fs::OpenOptions,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
};

use pki_common::KeyPair;
use rusqlite::{Connection, OptionalExtension};
use rustls_pki_types::CertificateDer;

#[derive(Debug)]
pub enum StoreError {
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
    Key(pki_common::Error),
    Inconsistent(&'static str),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(error) => write!(f, "database error: {error}"),
            Self::Io(error) => write!(f, "io error: {error}"),
            Self::Key(error) => write!(f, "key error: {error}"),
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

pub struct Store {
    conn: Connection,
    data_dir: PathBuf,
}

impl Store {
    const PEM_FILE_NAME: &str = "mediator-root.key.pem";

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
