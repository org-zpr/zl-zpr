//! The bootstrap-key denylist (zipline#136): the bootstrap authentication
//! roots an administrator revoked, by CN.
//!
//! An administrative revocation (`POST /admin/authrevoke/{cn}`) puts the CN
//! here. Every admission of a bootstrap-authenticated actor (a node's join, a
//! connect, a renewal) is refused while its CN is on the list, even while a
//! stale policy still carries the key.
//!
//! Unlike the admin actor disconnects, entries deliberately **persist across
//! policy installs** (operator decision on zipline#136, Q1): a compromised key
//! is not un-compromised by an install. An entry lives until explicitly
//! removed (`DELETE /admin/authrevoke/{id}`) or the list is cleared
//! (`POST /admin/authrevoke/clear`).
//!
//! The list is control state (`docs/VS_CONTROL_JOURNAL.md`): it is held in
//! memory, loaded from the store at startup, and changed only by the
//! journal's denylist operations, which write the store in their commit and
//! then apply the change here (`journal::denylist`). So an admission, planned
//! on the same applier, reads it in log order: an add and an admission are
//! ordered one after the other, whichever came first.
//!
//! Storage, in the same state DB as the rest of VS state so a VS restart does
//! not forget revocations:
//!
//! - `authrevoke:bootstrap` is a hash mapping the revoked CN to its numeric
//!   entry id (decimal string). The id is what the admin API lists and keys
//!   removal by.
//! - `authrevoke:bootstrap:next-id` is the id counter, a string, moved on by
//!   INCR outside any commit ([BootstrapDenylist::reserve_id]).

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

use libeval::actor::Actor;
use libeval::attribute::key;
use tracing::error;

use crate::config;
use crate::db::{DbConnection, DbOp};
use crate::error::StoreError;

const KEY_DENYLIST: &str = "authrevoke:bootstrap";
const KEY_NEXT_ID: &str = "authrevoke:bootstrap:next-id";

/// The denylist, in memory. Read by anyone; written only by the journal's
/// applier, once a denylist operation's commit has landed.
pub struct BootstrapDenylist {
    /// Each denylisted CN with its entry id, or `None` for a stored entry
    /// whose id does not parse: it still refuses its CN, but cannot be listed
    /// or removed by id, only cleared.
    entries: RwLock<HashMap<String, Option<u64>>>,
}

impl BootstrapDenylist {
    /// The denylist the store holds. An entry whose id does not parse is
    /// kept, so it still refuses its CN, and logged.
    ///
    /// ## Errors
    /// A store error.
    pub async fn load(db: &dyn DbConnection) -> Result<Self, StoreError> {
        let stored = db.hgetall(KEY_DENYLIST.to_string()).await?;
        let entries = stored
            .into_iter()
            .map(|(cn, id)| {
                let parsed = id.parse::<u64>().ok();
                if parsed.is_none() {
                    error!("denylist entry for cn {cn} has an id that does not parse ({id}); it refuses the cn, and only a clear removes it");
                }
                (cn, parsed)
            })
            .collect();
        Ok(BootstrapDenylist {
            entries: RwLock::new(entries),
        })
    }

    /// An empty denylist, for an assembly built without a store to load.
    #[cfg(test)]
    pub fn empty() -> Self {
        BootstrapDenylist {
            entries: RwLock::new(HashMap::new()),
        }
    }

    /// Whether `cn` is denylisted.
    pub fn contains(&self, cn: &str) -> bool {
        self.read().contains_key(cn)
    }

    /// Whether the denylist refuses `actor`, with the visa service at
    /// `vs_addr`: an actor its bootstrap key admitted whose CN is denylisted
    /// ([Self::admitted_by]).
    pub fn refuses(&self, actor: &Actor, vs_addr: IpAddr) -> bool {
        Self::admitted_by(actor, vs_addr).is_some_and(|cn| self.contains(cn))
    }

    /// The CN whose bootstrap key admitted `actor`, with the visa service at
    /// `vs_addr`: only an actor whose device authority is `zpr-bootstrap` has
    /// one. The CN of an actor that authenticated otherwise (an OIDC-only
    /// actor) is a display label, not a key binding. The visa service's own
    /// actor has none: the denylist never refuses it.
    pub fn admitted_by(actor: &Actor, vs_addr: IpAddr) -> Option<&str> {
        let bootstrap_admitted = actor
            .get_attribute(key::DEVICE_AUTHORITY)
            .and_then(|a| a.get_single_value().ok())
            .is_some_and(|method| method == key::AUTHORITY_METHOD_BOOTSTRAP);
        let cn = actor.get_cn()?;
        let vs_itself = cn == config::VS_CN && actor.get_zpr_addr() == Some(&vs_addr);
        (bootstrap_admitted && !vs_itself).then_some(cn)
    }

    /// The id of `cn`'s entry, if it is denylisted under a usable id.
    pub fn id_of(&self, cn: &str) -> Option<u64> {
        self.read().get(cn).copied().flatten()
    }

    /// Every entry with a usable id, as `(id, cn)`, in id order.
    pub fn list(&self) -> Vec<(u64, String)> {
        let mut entries: Vec<(u64, String)> = self
            .read()
            .iter()
            .filter_map(|(cn, id)| id.map(|id| (id, cn.clone())))
            .collect();
        entries.sort();
        entries
    }

    /// The CN behind entry `id`, if any.
    pub fn cn_by_id(&self, id: u64) -> Option<String> {
        self.read()
            .iter()
            .find(|(_, entry)| **entry == Some(id))
            .map(|(cn, _)| cn.clone())
    }

    /// Reserve the id of a new entry: INCR of the id counter. Called by the
    /// applier before an add's plan, never inside a commit. An id an add does
    /// not use is a harmless gap.
    ///
    /// ## Errors
    /// A store error.
    pub async fn reserve_id(db: &dyn DbConnection) -> Result<u64, StoreError> {
        Ok(db.incr(KEY_NEXT_ID, 1).await?)
    }

    /// The store op that puts `cn` on the list as entry `id`, replacing an
    /// entry for it whose id does not parse.
    pub fn add_op(cn: &str, id: u64) -> DbOp {
        DbOp::HSet {
            hash_key: KEY_DENYLIST.to_string(),
            field: cn.to_string(),
            value: id.to_string(),
        }
    }

    /// The store op that takes `cn` off the list.
    pub fn remove_op(cn: &str) -> DbOp {
        DbOp::HDel {
            hash_key: KEY_DENYLIST.to_string(),
            field: cn.to_string(),
        }
    }

    /// The store op that empties the list, entries whose id does not parse
    /// included (PR #42 review, P2: removal by id cannot reach them).
    pub fn clear_op() -> DbOp {
        DbOp::Del(KEY_DENYLIST.to_string())
    }

    /// Put `cn` on the list as entry `id`, once the commit of [Self::add_op]
    /// has landed. Only the applier calls this.
    pub fn apply_add(&self, cn: &str, id: u64) {
        self.write().insert(cn.to_string(), Some(id));
    }

    /// Take `cn` off the list, once the commit of [Self::remove_op] has
    /// landed. Only the applier calls this.
    pub fn apply_remove(&self, cn: &str) {
        self.write().remove(cn);
    }

    /// Empty the list, once the commit of [Self::clear_op] has landed. Only
    /// the applier calls this.
    pub fn apply_clear(&self) {
        self.write().clear();
    }

    /// The entries, for reading.
    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Option<u64>>> {
        self.entries.read().expect("denylist lock poisoned")
    }

    /// The entries, for the applier to change.
    fn write(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<String, Option<u64>>> {
        self.entries.write().expect("denylist lock poisoned")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::FakeDb;
    use crate::test_helpers::make_adapter_actor_defexp;
    use libeval::attribute::Attribute;
    use std::sync::Arc;

    /// A denylist holding `cn` as entry `id`, written to `db` the way a
    /// commit writes it, and loaded back.
    async fn stored(db: &Arc<dyn DbConnection>, entries: &[(&str, &str)]) -> BootstrapDenylist {
        for (cn, id) in entries {
            db.hset(KEY_DENYLIST, cn, id).await.unwrap();
        }
        BootstrapDenylist::load(db.as_ref()).await.unwrap()
    }

    /// What a commit stores is what a restart loads: entries are listed in id
    /// order and found by id and by CN. An entry whose id does not parse
    /// still refuses its CN, is not listed, and goes with a clear.
    #[tokio::test]
    async fn test_the_denylist_loads_what_the_store_holds() {
        let db: Arc<dyn DbConnection> = Arc::new(FakeDb::new());
        let deny = stored(
            &db,
            &[
                ("sensor-3.zpr", "9"),
                ("laptop-7.zpr", "4"),
                ("stuck.zpr", "x"),
            ],
        )
        .await;
        assert_eq!(
            deny.list(),
            vec![
                (4, "laptop-7.zpr".to_string()),
                (9, "sensor-3.zpr".to_string())
            ]
        );
        assert_eq!(deny.cn_by_id(9).as_deref(), Some("sensor-3.zpr"));
        assert_eq!(deny.id_of("laptop-7.zpr"), Some(4));
        assert!(
            deny.contains("stuck.zpr"),
            "a malformed entry still refuses"
        );
        assert_eq!(deny.id_of("stuck.zpr"), None);
        deny.apply_clear();
        assert!(!deny.contains("stuck.zpr"));
    }

    /// The ops a commit carries change the store as the matching apply
    /// changes memory, so a restart loads what memory held.
    #[tokio::test]
    async fn test_the_denylist_ops_match_their_apply() {
        let db: Arc<dyn DbConnection> = Arc::new(FakeDb::new());
        let deny = BootstrapDenylist::load(db.as_ref()).await.unwrap();
        let id = BootstrapDenylist::reserve_id(db.as_ref()).await.unwrap();
        assert_ne!(
            id,
            BootstrapDenylist::reserve_id(db.as_ref()).await.unwrap()
        );
        db.atomic_pipeline(&[
            BootstrapDenylist::add_op("a.zpr", id),
            BootstrapDenylist::add_op("b.zpr", id + 1),
            BootstrapDenylist::remove_op("a.zpr"),
        ])
        .await
        .unwrap();
        deny.apply_add("a.zpr", id);
        deny.apply_add("b.zpr", id + 1);
        deny.apply_remove("a.zpr");
        let loaded = BootstrapDenylist::load(db.as_ref()).await.unwrap();
        assert_eq!(loaded.list(), deny.list());
        db.atomic_pipeline(&[BootstrapDenylist::clear_op()])
            .await
            .unwrap();
        assert!(
            BootstrapDenylist::load(db.as_ref())
                .await
                .unwrap()
                .list()
                .is_empty()
        );
    }

    /// Only a bootstrap-admitted actor is refused, and never the visa
    /// service's own actor.
    #[test]
    fn test_the_denylist_refuses_only_bootstrap_admitted_actors() {
        let deny = BootstrapDenylist::empty();
        deny.apply_add("laptop-7.zpr", 1);
        deny.apply_add(config::VS_CN, 2);
        let vs_addr: IpAddr = "fd5a:5052::5".parse().unwrap();
        let bootstrap = |addr: &str, cn: &str| {
            let mut actor = make_adapter_actor_defexp(addr, cn);
            actor
                .add_attribute(
                    Attribute::builder(key::DEVICE_AUTHORITY)
                        .value(key::AUTHORITY_METHOD_BOOTSTRAP),
                )
                .unwrap();
            actor
        };
        assert!(deny.refuses(&bootstrap("fd5a:5052::7", "laptop-7.zpr"), vs_addr));
        assert!(!deny.refuses(&bootstrap("fd5a:5052::7", "innocent.zpr"), vs_addr));
        assert!(!deny.refuses(
            &make_adapter_actor_defexp("fd5a:5052::7", "laptop-7.zpr"),
            vs_addr
        ));
        assert!(!deny.refuses(&bootstrap("fd5a:5052::5", config::VS_CN), vs_addr));
    }
}
