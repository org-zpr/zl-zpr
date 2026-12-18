//! Redis/ValKey operations for pending re-authentication obligations
//! (zipline#123).
//!
//! A policy install records the obligation `(V, T)`: every connected actor
//! must re-authenticate under policy generation `V` (its `zpr.vinst` must
//! reach `V`) by deadline `T` or be revoked. The obligations persist in the
//! same state DB as the rest of VS state so a VS restart does not forget
//! them:
//!
//! - `reauth:pending` is a hash mapping the vinst (decimal string) to the
//!   deadline as unix milliseconds (decimal string). Milliseconds, not
//!   seconds: a deadline truncated to whole seconds could fire up to a
//!   second early.
//!
//! An install writes its obligation in its own commit, with the policy
//! (`journal::install`). An entry every connected actor has met, or one that
//! does not parse, is removed in the commit of the housekeeper's prune
//! operation (`journal::PruneReauth`); this module writes nothing itself.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::db::{DbConnection, DbOp};
use crate::error::StoreError;

const KEY_REAUTH_PENDING: &str = "reauth:pending";

/// A pending re-authentication obligation: actors whose `zpr.vinst` is below
/// `vinst` must re-authenticate by `deadline` or be revoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReauthObligation {
    pub vinst: u64,
    pub deadline: SystemTime,
}

pub struct ReauthRepo {
    db: Arc<dyn DbConnection>,
}

impl ReauthRepo {
    pub fn new(db: Arc<dyn DbConnection>) -> Self {
        ReauthRepo { db }
    }

    /// The store op that records the obligation `(vinst, deadline)`, for the
    /// commit of the policy install that creates it (`journal::install`): one
    /// install per vinst, so it is written once, whole or not at all, with
    /// the policy it belongs to.
    ///
    /// ## Errors
    /// The deadline is before the Unix epoch, or too far beyond it.
    pub fn obligation_op(ob: &ReauthObligation) -> Result<DbOp, StoreError> {
        Ok(DbOp::HSet {
            hash_key: KEY_REAUTH_PENDING.to_string(),
            field: ob.vinst.to_string(),
            value: deadline_millis(ob.deadline)?.to_string(),
        })
    }

    /// Record the obligation `(vinst, deadline)` outside any install.
    /// Test-only: sets an obligation up for a test.
    #[cfg(test)]
    pub async fn add_obligation(&self, ob: &ReauthObligation) -> Result<(), StoreError> {
        self.db.atomic_pipeline(&[Self::obligation_op(ob)?]).await?;
        Ok(())
    }

    /// All pending obligations, unordered, and the fields of the entries that
    /// do not parse, which are logged: the housekeeper has them removed
    /// rather than wedge every pass on one bad record.
    pub async fn read_obligations(
        &self,
    ) -> Result<(Vec<ReauthObligation>, Vec<String>), StoreError> {
        let map = self.db.hgetall(KEY_REAUTH_PENDING.to_string()).await?;
        let mut obligations = Vec::with_capacity(map.len());
        let mut unparseable = Vec::new();
        for (vinst_str, deadline_str) in map {
            let (Ok(vinst), Ok(deadline_ms)) =
                (vinst_str.parse::<u64>(), deadline_str.parse::<u64>())
            else {
                tracing::error!(
                    "unparseable reauth obligation, to be removed: vinst={vinst_str} deadline={deadline_str}"
                );
                unparseable.push(vinst_str);
                continue;
            };
            obligations.push(ReauthObligation {
                vinst,
                deadline: UNIX_EPOCH + Duration::from_millis(deadline_ms),
            });
        }
        Ok((obligations, unparseable))
    }

    /// All pending obligations that parse, unordered. Test-only: lets a test
    /// read what is stored.
    #[cfg(test)]
    pub async fn list_obligations(&self) -> Result<Vec<ReauthObligation>, StoreError> {
        Ok(self.read_obligations().await?.0)
    }

    /// The store op that removes the entry with field `field` (an
    /// obligation's vinst, or an unparseable field), for the commit of the
    /// housekeeper's prune. Removing an absent entry is a no-op.
    pub fn removal_op(field: &str) -> DbOp {
        DbOp::HDel {
            hash_key: KEY_REAUTH_PENDING.to_string(),
            field: field.to_string(),
        }
    }

    /// Remove the obligation for `vinst` outside any operation. Test-only:
    /// sets the store up for a test.
    #[cfg(test)]
    pub async fn remove_obligation(&self, vinst: u64) -> Result<(), StoreError> {
        self.db
            .atomic_pipeline(&[Self::removal_op(&vinst.to_string())])
            .await?;
        Ok(())
    }
}

/// A deadline as whole Unix milliseconds, rounded up so that the stored
/// deadline is never earlier than the one asked for.
fn deadline_millis(deadline: SystemTime) -> Result<u64, StoreError> {
    let since_epoch = deadline
        .duration_since(UNIX_EPOCH)
        .map_err(|_| StoreError::InvalidData("reauth deadline predates the epoch".into()))?;
    let millis = since_epoch.as_nanos().div_ceil(1_000_000);
    u64::try_from(millis)
        .map_err(|_| StoreError::InvalidData("reauth deadline out of range".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::FakeDb;

    fn t(secs_from_epoch: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs_from_epoch)
    }

    /// A deadline is kept to the millisecond (a J0 finding): stored in whole
    /// seconds it was truncated, so it could fire up to a second early. The
    /// listed deadline must never be earlier than the one recorded.
    #[tokio::test]
    async fn test_a_deadline_never_fires_early() {
        let repo = ReauthRepo::new(Arc::new(FakeDb::new()));
        let deadline = UNIX_EPOCH + Duration::from_millis(1_000_000_999);
        repo.add_obligation(&ReauthObligation { vinst: 4, deadline })
            .await
            .unwrap();
        let listed = repo.list_obligations().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(
            listed[0].deadline >= deadline,
            "the stored deadline {:?} is earlier than the recorded {:?}",
            listed[0].deadline,
            deadline
        );
        assert_eq!(listed[0].deadline, deadline, "kept to the millisecond");
    }

    /// Obligations round-trip through the store: what was added is listed
    /// back with second precision, and removal prunes exactly one entry.
    #[tokio::test]
    async fn test_obligations_roundtrip_and_remove() {
        let repo = ReauthRepo::new(Arc::new(FakeDb::new()));
        assert!(repo.list_obligations().await.unwrap().is_empty());

        let ob1 = ReauthObligation {
            vinst: 2,
            deadline: t(1_000_000),
        };
        let ob2 = ReauthObligation {
            vinst: 3,
            deadline: t(1_000_300),
        };
        repo.add_obligation(&ob1).await.unwrap();
        repo.add_obligation(&ob2).await.unwrap();

        let mut got = repo.list_obligations().await.unwrap();
        got.sort_by_key(|o| o.vinst);
        assert_eq!(got, vec![ob1, ob2]);

        repo.remove_obligation(2).await.unwrap();
        let got = repo.list_obligations().await.unwrap();
        assert_eq!(got, vec![ob2]);

        // Removing an absent entry is a no-op.
        repo.remove_obligation(99).await.unwrap();
        assert_eq!(repo.list_obligations().await.unwrap(), vec![ob2]);
    }
}
