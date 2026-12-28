//! Sealed payload blobs. Each run has its own random data key, stored only wrapped by
//! the master key in `run_keys`; every blob is XChaCha20-Poly1305 under its run's data
//! key with the run id and blob id as associated data, so a blob moved to another row
//! fails to open.
//! Deleting a run's `run_keys` row shreds its payloads: the ciphertext stays and no key
//! opens it.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use tw_model::{BlobRef, MasterKey, RunId};
use zeroize::Zeroizing;

use crate::{Store, StoreError, corrupt};

const NONCE_LEN: usize = 24;

/// A blob as read back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blob {
    Data(Vec<u8>),
    /// The run's data key was deleted; the payload cannot be read again.
    Shredded,
}

impl Store {
    /// Seals `data` under `run`'s data key, creating that key on the run's first blob.
    pub fn put_blob(&mut self, run: &RunId, data: &[u8]) -> Result<BlobRef, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let blob = insert_blob(&tx, &self.master, run, data)?;
        tx.commit()?;
        Ok(blob)
    }

    /// `None` when `blob` does not exist or belongs to another run.
    pub fn get_blob(&self, run: &RunId, blob: BlobRef) -> Result<Option<Blob>, StoreError> {
        read_blob(&self.conn, &self.master, run, blob)
    }

    /// Deletes `run`'s data key, so none of its blobs can be read again; events and
    /// ledger rows stay. True when a key was deleted by this call. Fails with
    /// [`StoreError::CheckpointBusy`] while a reader keeps the WAL, which may still hold
    /// the wrapped key's old page; calling again retries until it is gone.
    pub fn shred_run(&mut self, run: &RunId) -> Result<bool, StoreError> {
        let deleted = self
            .conn
            .execute("DELETE FROM run_keys WHERE run = ?1", params![run.as_str()])?;
        if !checkpoint(&self.conn)? {
            return Err(StoreError::CheckpointBusy);
        }
        Ok(deleted > 0)
    }
}

/// [`Store::get_blob`] in the caller's transaction.
pub(crate) fn read_blob(
    conn: &Connection,
    master: &MasterKey,
    run: &RunId,
    blob: BlobRef,
) -> Result<Option<Blob>, StoreError> {
    let sealed: Option<Vec<u8>> = conn
        .query_row(
            "SELECT data FROM blobs WHERE id = ?1 AND run = ?2",
            params![blob.get(), run.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    let Some(sealed) = sealed else {
        return Ok(None);
    };
    let Some(dek) = run_key(conn, master, run, false)? else {
        return Ok(Some(Blob::Shredded));
    };
    let data = open(&dek, &blob_aad(run, blob.get()), &sealed)
        .ok_or_else(|| corrupt("blob", blob.get()))?;
    Ok(Some(Blob::Data(data)))
}

/// The work of [`Store::put_blob`] in the caller's transaction.
pub(crate) fn insert_blob(
    conn: &Connection,
    master: &MasterKey,
    run: &RunId,
    data: &[u8],
) -> Result<BlobRef, StoreError> {
    let dek = run_key(conn, master, run, true)?.ok_or_else(|| shredded(run))?;
    // The id is fixed before sealing so the ciphertext binds to its own row.
    let id: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM blobs", [], |row| {
        row.get(0)
    })?;
    conn.execute(
        "INSERT INTO blobs (id, run, data) VALUES (?1, ?2, ?3)",
        params![id, run.as_str(), seal(&dek, &blob_aad(run, id), data)?],
    )?;
    Ok(BlobRef::new(id))
}

/// The run's data key. With `create`, a run that has no key and no blobs gets a new
/// one; a run with blobs but no key was shredded and gets none.
fn run_key(
    conn: &Connection,
    master: &MasterKey,
    run: &RunId,
    create: bool,
) -> Result<Option<Zeroizing<[u8; 32]>>, StoreError> {
    let wrapped: Option<Vec<u8>> = conn
        .query_row(
            "SELECT wrapped_dek FROM run_keys WHERE run = ?1",
            params![run.as_str()],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(wrapped) = wrapped {
        let dek = open(master.as_bytes(), &key_aad(run), &wrapped)
            .and_then(|dek| <[u8; 32]>::try_from(Zeroizing::new(dek).as_slice()).ok())
            .ok_or_else(|| corrupt("run key of run", run))?;
        return Ok(Some(Zeroizing::new(dek)));
    }
    let has_blobs: bool = conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM blobs WHERE run = ?1)",
        params![run.as_str()],
        |row| row.get(0),
    )?;
    if !create || has_blobs {
        return Ok(None);
    }
    new_run_key(conn, master, run).map(Some)
}

fn new_run_key(
    conn: &Connection,
    master: &MasterKey,
    run: &RunId,
) -> Result<Zeroizing<[u8; 32]>, StoreError> {
    let mut dek = Zeroizing::new([0u8; 32]);
    random(dek.as_mut())?;
    conn.execute(
        "INSERT INTO run_keys (run, wrapped_dek) VALUES (?1, ?2)",
        params![
            run.as_str(),
            seal(master.as_bytes(), &key_aad(run), dek.as_slice())?
        ],
    )?;
    Ok(dek)
}

/// Seals every plaintext blob a schema-1 store holds, in place, inside the caller's
/// migration transaction.
pub(crate) fn seal_plaintext(conn: &Connection, master: &MasterKey) -> Result<(), StoreError> {
    let rows: Vec<(i64, String, Vec<u8>)> = conn
        .prepare("SELECT id, run, data FROM blobs ORDER BY id")?
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<_, _>>()?;
    for (id, run, data) in rows {
        let run = RunId::parse(&run).map_err(|_| corrupt("blob run", &run))?;
        let dek = match run_key(conn, master, &run, false)? {
            Some(dek) => dek,
            None => new_run_key(conn, master, &run)?,
        };
        conn.execute(
            "UPDATE blobs SET data = ?1 WHERE id = ?2",
            params![seal(&dek, &blob_aad(&run, id), &data)?, id],
        )?;
    }
    Ok(())
}

/// Copies the WAL into the database and truncates it, so pages that held plaintext or a
/// deleted key leave the WAL file. False when a reader kept some frames in place.
pub(crate) fn checkpoint(conn: &Connection) -> Result<bool, StoreError> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
    Ok(busy == 0)
}

fn key_aad(run: &RunId) -> Vec<u8> {
    [b"tw.run_key\0".as_slice(), run.as_str().as_bytes()].concat()
}

fn blob_aad(run: &RunId, id: i64) -> Vec<u8> {
    [
        b"tw.blob\0".as_slice(),
        &id.to_be_bytes(),
        run.as_str().as_bytes(),
    ]
    .concat()
}

/// `nonce || ciphertext` with a random 24-byte nonce.
fn seal(key: &[u8; 32], aad: &[u8], data: &[u8]) -> Result<Vec<u8>, StoreError> {
    let mut nonce = [0u8; NONCE_LEN];
    random(&mut nonce)?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    let sealed = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: data, aad })
        .map_err(|_| StoreError::Seal)?;
    Ok([nonce.as_slice(), &sealed].concat())
}

fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, ciphertext) = sealed.split_at_checked(NONCE_LEN)?;
    let nonce: [u8; NONCE_LEN] = nonce.try_into().ok()?;
    let cipher = XChaCha20Poly1305::new(&Key::from(*key));
    cipher
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .ok()
}

fn random(buf: &mut [u8]) -> Result<(), StoreError> {
    getrandom::fill(buf).map_err(|err| StoreError::Random(err.to_string()))
}

fn shredded(run: &RunId) -> StoreError {
    StoreError::Shredded(run.clone())
}
