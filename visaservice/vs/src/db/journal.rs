//! Redis/ValKey keys of the control journal (`docs/VS_CONTROL_JOURNAL.md`,
//! "What the journal holds and what it does not").
//!
//! - `journal:position` -- string: the log position of the last committed
//!   operation. Absent before the first one.
//! - `journal:outcome:<id>` -- string: JSON [Committed], the outcome record of
//!   the operation with identity `<id>`. It expires [OUTCOME_RETENTION_SECS]
//!   after its commit.
//! - `journal:applier` -- string: the token of the process whose applier
//!   may commit, claimed when its journal loads (`Journal::load`). Every
//!   commit is fenced on it, so of two processes sharing the instance lock's
//!   identity only the last loaded commits.
//! - `journal:summaries` -- hash: log position -> JSON [JournalEntry], the
//!   summaries of the last [SUMMARIES_KEPT] operations.
//!
//! Every one but `journal:applier` is written only in an operation's commit, by the
//! journal's applier, in the same transaction as the keys the operation
//! changes ([commit_ops]).

use std::sync::Arc;

use admin_api_types::JournalEntry;

use crate::db::{DbConnection, DbOp};
use crate::error::StoreError;
use crate::journal::{Committed, OpId};

/// The key of the log position.
pub const KEY_POSITION: &str = "journal:position";
const KEY_OUTCOME: &str = "journal:outcome";
/// The key of the applier token.
pub const KEY_APPLIER: &str = "journal:applier";
const KEY_SUMMARIES: &str = "journal:summaries";

/// How long an outcome record is kept: longer than any caller keeps
/// retrying the same operation. A node retries a VS-API call within its RPC
/// timeout (10 s), an administrator within minutes.
pub const OUTCOME_RETENTION_SECS: u64 = 600;

/// How many operation summaries are kept. Each commit adds one and, once
/// there are this many, deletes the oldest.
pub const SUMMARIES_KEPT: u64 = 1000;

/// Reads of the journal's keys. Writes happen only through [commit_ops].
pub struct JournalRepo {
    db: Arc<dyn DbConnection>,
}

impl JournalRepo {
    /// A repository over `db`.
    pub fn new(db: Arc<dyn DbConnection>) -> Self {
        JournalRepo { db }
    }

    /// The last committed log position (0 before the first operation) and the
    /// kept summaries, oldest first: what the journal starts from.
    ///
    /// ## Errors
    /// A store error, or `InvalidData` if a key does not decode.
    pub async fn load(&self) -> Result<(u64, Vec<JournalEntry>), StoreError> {
        let position = match self.db.get(KEY_POSITION).await? {
            None => 0,
            Some(text) => text.parse().map_err(|e| {
                StoreError::InvalidData(format!("{KEY_POSITION} does not parse: {e}"))
            })?,
        };
        let mut summaries = self
            .db
            .hgetall(KEY_SUMMARIES.to_string())
            .await?
            .into_values()
            .map(|json| serde_json::from_str::<JournalEntry>(&json))
            .collect::<Result<Vec<_>, _>>()?;
        summaries.sort_by_key(|entry| entry.position);
        Ok((position, summaries))
    }

    /// Claim the applier for the process holding `token`: from now on only
    /// its commits pass the fence.
    ///
    /// ## Errors
    /// A store error.
    pub async fn claim_applier(&self, token: &str) -> Result<(), StoreError> {
        Ok(self.db.set(KEY_APPLIER, token).await?)
    }

    /// The summary committed at `position`, if it is still kept.
    ///
    /// ## Errors
    /// A store error, or `InvalidData` if the summary does not decode.
    pub async fn summary(&self, position: u64) -> Result<Option<JournalEntry>, StoreError> {
        match self.db.hget(KEY_SUMMARIES, &position.to_string()).await? {
            None => Ok(None),
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
        }
    }

    /// The outcome record of the operation `id`, if it committed within the
    /// retention.
    ///
    /// ## Errors
    /// A store error, or `InvalidData` if the record does not decode.
    pub async fn outcome(&self, id: &OpId) -> Result<Option<Committed>, StoreError> {
        match self.db.get(&outcome_key(id)).await? {
            None => Ok(None),
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
        }
    }
}

/// The ops that commit operation `id` at `committed.position`, alongside the
/// keys the operation itself changes: the new position, the outcome record
/// and the summary, with the summary [SUMMARIES_KEPT] positions back removed.
///
/// ## Errors
/// A serialization error.
pub fn commit_ops(
    id: &OpId,
    committed: &Committed,
    summary: &JournalEntry,
) -> Result<Vec<DbOp>, StoreError> {
    let position = committed.position;
    let mut ops = vec![
        DbOp::SetBin {
            key: KEY_POSITION.to_string(),
            value: position.to_string().into_bytes(),
        },
        DbOp::SetBin {
            key: outcome_key(id),
            value: serde_json::to_vec(committed)?,
        },
        DbOp::ExpireAt {
            key: outcome_key(id),
            at: std::time::SystemTime::now()
                + std::time::Duration::from_secs(OUTCOME_RETENTION_SECS),
        },
        DbOp::HSet {
            hash_key: KEY_SUMMARIES.to_string(),
            field: position.to_string(),
            value: serde_json::to_string(summary)?,
        },
    ];
    if position > SUMMARIES_KEPT {
        ops.push(DbOp::HDel {
            hash_key: KEY_SUMMARIES.to_string(),
            field: (position - SUMMARIES_KEPT).to_string(),
        });
    }
    Ok(ops)
}

/// The key of the outcome record of operation `id`.
fn outcome_key(id: &OpId) -> String {
    format!("{KEY_OUTCOME}:{id}")
}
