//! Redis/ValKey operations for actor state.
//!
//! `ActorRepo` is a **write-through store** (org-zpr/zl-zipline#347), modelled
//! on `VisaRepo` (`db/visa.rs`): an in-memory image is authoritative for every
//! read, and ValKey is the persistence backing. At startup [ActorRepo::new]
//! loads the image from ValKey in one pass.
//!
//! Every write is one transaction (org-zpr/zl-zipline#327). Under one
//! `backing` lock a pure planner ([Planner]) decides the write from the image:
//! the address claim, the role check, service ownership and hostname claims.
//! Its ops are committed as one MULTI/EXEC, and only on success is the change
//! applied to the image. On an error nothing is applied, and there is nothing
//! to roll back. The lock, the plan, the commit and the apply run in a spawned
//! task that the caller awaits, so a cancelled caller cannot stop a write
//! between ValKey and memory.
//!
//! **Lost reply.** If the transaction applies but its reply is lost, ValKey
//! holds the new state, memory the old, and the caller gets an error. While the
//! service runs memory is authoritative: for an OIDC renewal the session
//! anchor has not advanced, so the same token can renew again. The store
//! remembers every key the uncertain commit wrote, and the next write, of any
//! actor, rewrites them from memory as well, which converges the two.
//! [ActorReader::settle] runs that repair on its own, so a reconciler pass
//! does not judge memory while ValKey holds something else. After a restart
//! before any repair, ValKey's newer state loads, and the same token is
//! refused as a replay, which fails closed.
//!
//! This is sound only because a single visa service instance is active at a
//! time: it holds the exclusive DB instance lock (`lock:vsinstance`, kept by
//! `db_worker`, which exits when the lock is lost), and every actor key is
//! written through the one `ActorRepo` that `main` builds. Nothing else mutates
//! the keys below, so the image cannot go stale behind the store's back.
//!
//! `PolicyMgr` only reads actor state; it holds an [ActorReader], which has no
//! write methods, so the compiler refuses a write through it.
//!
//! Note that a ZADDR is a munged version of the ZPR address - colons replaced with dashes.
//! Note that the MUNGED_SERVICENAME is a db::KeyString - colons and '%' replaced with percent encoding.
//!
//! This updates:
//! - actor:<ZADDR>                - a hash for each connected actor
//! - actor:<ZADDR>:attrs          - a hash of attributes for each actor maps attribute keys to Attribug in JSON.
//! - actor:<ZADDR>:services       - a set of service names offered by the actor.
//! - actor:<ZADDR>:hostnames      - a set of hostnames the actor has claimed (zipline#53).
//! - service:<MUNGED_SERVICENAME> - a hash. Includes key 'zpr_addr' with the ZPR address (string) of the actor providing the service.
//! - host:<MUNGED_HOSTNAME>       - a hash. Includes key 'zpr_addr' with the ZPR address (string) of the actor holding the hostname.
//! - nodes                        - set of IP addresses  of all connected nodes.
//! - adapters                     - set of IP addresses  of all connected adapters.
//!
//! The `service:` and `host:` entries stay persisted even though the image
//! could index them: they record which actor claimed a name first, which the
//! actor records alone cannot reproduce.

use libeval::actor::Actor;
use libeval::attribute::Attribute;
use libeval::attribute::key;
use libeval::pubkey::decode_public_key;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, OnceLock, RwLock, RwLockReadGuard};
use std::time::SystemTime;
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};
use zpr::vsapi_types::PublicKey;

use crate::counters::{CounterType, Counters};
use crate::db::{DbConnection, DbOp, KeyString, ZAddr, gen_timestamp};
use crate::error::StoreError;
use crate::logging::targets::DB;

const KEY_ACTOR: &str = "actor";
const KEY_SERVICE: &str = "service";
const KEY_HOST: &str = "host";
const KEY_NODES: &str = "nodes";
const KEY_ADAPTERS: &str = "adapters";

/// The operator-namespace attribute whose values are claimed into the
/// `host:<NAME>` index (zipline#53). Deliberately NOT a `key::` constant in
/// `libeval/src/attribute.rs`: it is operator-namespace, not ZPR-owned, and
/// naming it there invites someone to add it to a reserved-namespace check.
const ATTR_DEVICE_HOSTNAME: &str = "device.hostname";

/// The role set an actor's address is a member of (`nodes` or `adapters`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Node,
    Adapter,
}

/// Location of a service in the ZPRnet.
pub struct ServiceEntry {
    /// Name of service (sometimes called "id")
    pub name: String,
    /// ZPR address of the actor providing the service. No production caller reads
    /// it since the on-net auth-service listing was retired, but it is part of the
    /// stored record `list_services` validates, so the entry keeps describing it.
    #[allow(dead_code)]
    pub zpr_addr: IpAddr,
}

impl ServiceEntry {
    pub fn new(name: String, zpr_addr: IpAddr) -> Self {
        ServiceEntry { name, zpr_addr }
    }
}

/// In-memory copy of one persisted actor: an `actor:<ZADDR>` base record and
/// the keys hanging off it.
#[derive(Debug, Clone, PartialEq)]
struct ActorEntry {
    /// The decoded actor (attributes plus identity keys). `None` when the
    /// record exists but does not decode: the actor is still listed (its
    /// address stays reserved) but is never served as an actor.
    actor: Option<Actor>,
    /// Display label for listings, decoded on its own so that a bad CN, or a
    /// bad record, still lists the actor by address (see [ActorReader::list_actors]).
    cn: Option<String>,
    /// The role set the address is in, if any.
    role: Option<Role>,
    /// `actor:<ZADDR>:services`: the service names the actor advertises.
    services: HashSet<String>,
    /// `actor:<ZADDR>:hostnames`: the hostnames the actor holds.
    hostnames: HashSet<String>,
    /// The `hostname_conflicts` display field of the base record (zipline#54).
    hostname_conflicts: Vec<String>,
}

/// In-memory copy of one persisted `service:<name>` or `host:<name>` entry.
#[derive(Debug, Clone, PartialEq)]
enum Owner {
    /// The ZPR address of the actor that holds the name.
    Addr(IpAddr),
    /// The entry exists but is malformed: its `zpr_addr` does not parse, or the
    /// key holds the wrong kind of value. The text says why. A lookup of the
    /// name is a store error, never "not found": an erroring service must not
    /// read as absent, or a hostname of the same name would stand in for it
    /// (`docs/DNS.md`, "Query semantics").
    Invalid(String),
}

/// The in-memory image guarded by one `RwLock`, so a reader never sees an
/// actor without the index entries that go with it.
#[derive(Debug, Clone, Default, PartialEq)]
struct ActorImage {
    /// Every actor with an `actor:<ZADDR>` base record, by ZPR address.
    actors: HashMap<IpAddr, ActorEntry>,
    /// Mirror of the `service:<name>` entries: the owner of each service name.
    service_owner: HashMap<String, Owner>,
    /// Mirror of the `host:<name>` entries: the holder of each hostname.
    host_owner: HashMap<String, Owner>,
}

/// State shared by every [ActorRepo] and [ActorReader] handle.
struct ActorRepoInner {
    db: Arc<dyn DbConnection>,
    /// Serializes every write. Held from the plan through the commit and the
    /// apply, so writes reach ValKey and then the image in one global order.
    /// Readers never take it.
    ///
    /// INVARIANT: every public write takes `backing` before it touches ValKey
    /// or the image. A write takes it in its caller, before it detaches, and
    /// holds it until the write is applied, so [ActorReader::settle] waits for
    /// every write already started, also one whose caller was cancelled.
    backing: Arc<Mutex<()>>,
    /// The keys a commit that failed may have written anyway (a lost reply):
    /// ValKey may hold them ahead of memory. Every write also rewrites them
    /// from memory, until one commits ([Change::repair]). Only touched under
    /// `backing`.
    unsure: std::sync::Mutex<Keys>,
    /// The image. A `std::sync::RwLock`, taken briefly and never held across an
    /// `.await` (its guard is `!Send`, so doing so does not compile in a spawned
    /// task).
    image: RwLock<ActorImage>,
    /// Called once a commit has applied, with the authentication expiry of
    /// each actor it set ([ActorRepo::on_auth_expiry]). Unset in a store
    /// with no housekeeper (most unit tests).
    on_auth_expiry: OnceLock<AuthExpiryHook>,
}

/// See [ActorRepo::on_auth_expiry].
type AuthExpiryHook = Box<dyn Fn(SystemTime) + Send + Sync>;

/// Read-only handle on the actor store. It exposes only reads, all served from
/// the in-memory image, so code holding an `ActorReader` (the policy manager)
/// cannot write actor state: the compiler refuses it. Cheap to clone; every
/// clone shares the one store.
#[derive(Clone)]
pub struct ActorReader {
    inner: Arc<ActorRepoInner>,
}

/// Read-write handle on the actor store. Cheap to clone; every clone shares the
/// one store. It dereferences to [ActorReader] for the reads.
#[derive(Clone)]
pub struct ActorRepo {
    reader: ActorReader,
}

impl std::ops::Deref for ActorRepo {
    type Target = ActorReader;

    /// The reads of a read-write handle are those of its reader.
    fn deref(&self) -> &ActorReader {
        &self.reader
    }
}

impl ActorReader {
    /// Take the image read lock. Never held across an `.await`.
    fn image(&self) -> RwLockReadGuard<'_, ActorImage> {
        self.inner.image.read().expect("actor image lock poisoned")
    }

    /// Get a list of all the connected services -- what they are called and where
    /// they are connected. A malformed `service:` entry has no address to list;
    /// it was logged when it loaded, and a lookup of its name is an error.
    pub fn list_services(&self) -> Vec<ServiceEntry> {
        self.image()
            .service_owner
            .iter()
            .filter_map(|(name, owner)| match owner {
                Owner::Addr(addr) => Some(ServiceEntry::new(name.clone(), *addr)),
                Owner::Invalid(_) => None,
            })
            .collect()
    }

    /// Given a service name, look up the ZPR address of the actor providing that service (if any).
    ///
    /// ## Errors
    /// - `StoreError::InvalidData` if the name's `service:` entry is malformed.
    pub fn get_zpr_addr_for_service(
        &self,
        service_name: &str,
    ) -> Result<Option<IpAddr>, StoreError> {
        owner_addr(&self.image().service_owner, KEY_SERVICE, service_name)
    }

    /// Given a hostname, look up the ZPR address of the actor holding it in the
    /// `host:<NAME>` index (zipline#53), if any.
    ///
    /// Consumed by `GET /admin/hosts/{name}` (zipline#54); the CoreDNS surface
    /// (zipline#55) resolves through the same call.
    ///
    /// ## Errors
    /// - `StoreError::InvalidData` if the name's `host:` entry is malformed.
    pub fn get_zpr_addr_for_hostname(&self, hostname: &str) -> Result<Option<IpAddr>, StoreError> {
        owner_addr(&self.image().host_owner, KEY_HOST, hostname)
    }

    /// Get the list of hostnames the actor currently holds in the `host:<NAME>`
    /// index (zipline#53).
    ///
    /// No in-crate caller yet: the DNS surface (zipline#54/#55) consumes it.
    #[allow(dead_code)]
    pub fn list_hostnames_for_actor(&self, zpr_addr: &IpAddr) -> Vec<String> {
        self.image()
            .actors
            .get(zpr_addr)
            .map(|entry| entry.hostnames.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Read the actor's `hostname_conflicts` display field (zipline#54): the
    /// claim values refused because another actor or a policy service already
    /// held them, written by the claim pass ([Planner::claim_hostnames]). Display data
    /// only — a missing or unparseable field is an empty list, never an error.
    pub fn get_hostname_conflicts(&self, zpr_addr: &IpAddr) -> Vec<String> {
        self.image()
            .actors
            .get(zpr_addr)
            .map(|entry| entry.hostname_conflicts.clone())
            .unwrap_or_default()
    }

    /// Specific attributes of the actor, by name. Only found attributes are
    /// returned, in the order asked for; an unknown actor has none.
    ///
    /// ## Errors
    /// - `StoreError::InvalidData` if the actor's persisted record did not
    ///   decode: its attributes are unknown, not absent.
    pub fn get_actor_attrs(
        &self,
        zpr_addr: &IpAddr,
        attr_keys: &[&str],
    ) -> Result<Vec<Attribute>, StoreError> {
        let image = self.image();
        let Some(entry) = image.actors.get(zpr_addr) else {
            return Ok(Vec::new());
        };
        let actor = entry.actor.as_ref().ok_or_else(|| {
            StoreError::InvalidData(format!("actor record does not decode: {zpr_addr}"))
        })?;
        Ok(attr_keys
            .iter()
            .filter_map(|key| actor.get_attribute(key).cloned())
            .collect())
    }

    /// Decode the actor's A2A DH public key. Returns Ok(None) when no key is stored.
    ///
    /// ## Errors
    /// - `StoreError::InvalidData` if the stored value, or the actor's record,
    ///   does not decode.
    pub fn get_a2a_dh_pubkey_by_zpr_addr(
        &self,
        zpra: &IpAddr,
    ) -> Result<Option<PublicKey>, StoreError> {
        let attrs = self.get_actor_attrs(zpra, &[key::A2A_DH_PUBKEY])?;
        let Some(attr) = attrs.first() else {
            return Ok(None);
        };
        let value = attr
            .get_single_value()
            .map_err(|e| StoreError::InvalidData(format!("actor {zpra}: {e}")))?;
        let pubkey = decode_public_key(value).map_err(|e| {
            StoreError::InvalidData(format!(
                "invalid {} for actor {zpra}: {e}",
                key::A2A_DH_PUBKEY
            ))
        })?;
        Ok(Some(pubkey))
    }

    /// Get a list of services offered by the actor.
    pub fn list_services_for_actor(&self, zpr_addr: &IpAddr) -> Vec<String> {
        self.image()
            .actors
            .get(zpr_addr)
            .map(|entry| entry.services.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Look up actor by ZPR address and return a copy of it.
    ///
    /// ## Errors
    /// - `StoreError::NotFound` if no actor found for the given ZPR address.
    /// - `StoreError::InvalidData` if the actor's persisted record did not decode.
    pub fn get_actor_by_zpr_addr(&self, zpra: &IpAddr) -> Result<Actor, StoreError> {
        match self.image().actors.get(zpra) {
            None => Err(StoreError::NotFound(format!("actor not found: {zpra}"))),
            Some(entry) => entry.actor.clone().ok_or_else(|| {
                StoreError::InvalidData(format!("actor record does not decode: {zpra}"))
            }),
        }
    }

    /// The role set the actor at `zpra` is stored in, if any. Read from the
    /// record's place, not its attributes, so it is known for a record that
    /// does not decode too.
    pub fn role_of(&self, zpra: &IpAddr) -> Option<Role> {
        self.image().actors.get(zpra).and_then(|entry| entry.role)
    }

    /// List all connected actors, optionally filtered by role, keyed on the ZPR
    /// address. Each entry carries the actor's CN when it has one -- the CN is a
    /// display label that may be absent (e.g. an OIDC-only connect), never a key.
    ///
    /// Lists every actor in a role set, including one whose record does not
    /// decode: startup address reservation walks this list, and one bad record
    /// must not leave its address re-assignable.
    pub fn list_actors(&self, by_role: Option<Role>) -> Vec<(IpAddr, Option<String>)> {
        self.image()
            .actors
            .iter()
            .filter(|(_, entry)| match (by_role, entry.role) {
                (_, None) => false,
                (None, Some(_)) => true,
                (Some(wanted), Some(role)) => wanted == role,
            })
            .map(|(addr, entry)| (*addr, entry.cn.clone()))
            .collect()
    }

    /// Wait until every actor write already started has been applied to the
    /// image, or has failed, then bring ValKey back in line with memory
    /// (zl-zipline#327). A write runs detached from its caller, so a caller
    /// that is cancelled mid-write releases its own locks while the write is
    /// still in flight. A holder of a lock that orders actor writes (the node
    /// commit lock, the revocation barrier) settles once it holds the lock,
    /// before it reads actor state, so it never reads around such a write.
    ///
    /// If a commit lost its reply, ValKey may hold keys ahead of memory.
    /// Settling re-commits those keys from memory, as an empty write through
    /// [Self::write] (the same repair every write does, [Change::repair]).
    /// That write changes no state, it only makes ValKey match memory again,
    /// which is why a read-only handle may run it. With no such keys it
    /// commits nothing.
    ///
    /// The one key it does not repair is an actor record memory holds as
    /// undecodable: a write never rewrites a record it could not decode, so
    /// there is nothing to rewrite it from. Memory keeps it listed (its
    /// address reserved) and never serves it as an actor, and ValKey's version
    /// loads at the next restart, as after any lost reply.
    ///
    /// ## Errors
    /// A store error if the repair commit fails. The keys then stay unsure,
    /// and the next write or settle repairs them again.
    pub async fn settle(&self) -> Result<(), StoreError> {
        self.write(&Counters::default(), |_| Ok(()), |_| {}).await
    }

    /// Hold off every actor write until the returned guard drops, as a write
    /// in flight does. Test-only: lets a test reach the window in which a
    /// write is in flight.
    #[cfg(test)]
    pub(crate) async fn hold_writes(&self) -> tokio::sync::OwnedMutexGuard<()> {
        Arc::clone(&self.inner.backing).lock_owned().await
    }

    /// Run one write (zl-zipline#327): take `backing`, let `plan` decide the
    /// write from the image ([Planner]), commit the resulting ops to ValKey as
    /// one MULTI/EXEC transaction, and on success apply the change to the
    /// image. On any error nothing is applied and there is nothing to roll
    /// back (see the module doc for a lost reply).
    ///
    /// `backing` is taken here, in the caller, and the rest of the write runs
    /// in a spawned task that holds it and that the caller awaits. A caller
    /// cancelled while it waits for `backing` writes nothing; once it holds
    /// it, dropping the caller's future (a cancelled RPC) cannot stop the
    /// write between ValKey and memory, and [ActorReader::settle] waits for
    /// it. The hostname claims the write refused are counted on
    /// `counters` once it has committed; a cancelled caller skips the count,
    /// which is statistics only.
    ///
    /// `after` is the write's post-commit step. It runs in the write task once
    /// the write is done (planned, committed and applied, or failed), still
    /// under `backing`, and is told whether the write committed. So a
    /// cancelled caller cannot skip it. It MUST be synchronous and touch
    /// memory only: no `.await`, no async lock, no store write. Anything more
    /// belongs in the caller.
    ///
    /// ## Errors
    /// The error `plan` returns, a store error from the commit, or
    /// `StoreError::Internal` if the write task panicked.
    async fn write<F, A>(&self, counters: &Counters, plan: F, after: A) -> Result<(), StoreError>
    where
        F: FnOnce(&mut Planner<'_>) -> Result<(), StoreError> + Send + 'static,
        A: FnOnce(bool) + Send + 'static,
    {
        let inner = Arc::clone(&self.inner);
        let backing = Arc::clone(&inner.backing).lock_owned().await;
        let task = tokio::spawn(async move {
            let _backing = backing;
            let outcome = commit(&inner, plan).await;
            after(outcome.is_ok());
            outcome
        });
        let rejected_claims = task
            .await
            .map_err(|e| StoreError::Internal(format!("actor write task failed: {e}")))??;
        for _ in 0..rejected_claims {
            counters.incr(CounterType::HostnameClaimRejected);
        }
        Ok(())
    }

    /// A copy of the whole image, for tests that compare two stores.
    #[cfg(test)]
    fn snapshot(&self) -> ActorImage {
        self.image().clone()
    }
}

impl ActorRepo {
    /// Set up the actor store over `db_handle` and load its image from ValKey
    /// in one pass (see [load_image]).
    ///
    /// ## Errors
    /// A store error while loading (a transport error, a failed SCAN). A
    /// malformed record is not an error: it is logged and loaded as invalid
    /// (see [load_image]).
    pub async fn new(db_handle: Arc<dyn DbConnection>) -> Result<Self, StoreError> {
        let image = load_image(&db_handle).await?;
        Ok(ActorRepo {
            reader: ActorReader {
                inner: Arc::new(ActorRepoInner {
                    db: db_handle,
                    backing: Arc::new(Mutex::new(())),
                    unsure: Default::default(),
                    image: RwLock::new(image),
                    on_auth_expiry: OnceLock::new(),
                }),
            },
        })
    }

    /// Install `hook`, called after every committed write with the
    /// authentication expiry of each actor the write set, once the image
    /// holds it. The visa service passes its housekeeper's
    /// [crate::auth_sweep::Wake::wake_if_before], so an earlier expiry wakes
    /// it whichever path wrote it: this is the one point the image changes
    /// ([apply_committed]). The hook runs under `backing`, so it MUST be
    /// synchronous and touch memory only, as `after` must
    /// ([ActorReader::write]).
    ///
    /// ## Panics
    /// If a hook is already installed: one store has one housekeeper.
    pub fn on_auth_expiry(&self, hook: impl Fn(SystemTime) + Send + Sync + 'static) {
        assert!(
            self.reader.inner.on_auth_expiry.set(Box::new(hook)).is_ok(),
            "the actor store's expiry hook is installed once"
        );
    }

    /// A read-only handle on this store.
    pub fn reader(&self) -> ActorReader {
        self.reader.clone()
    }

    /// Hold off every other actor write, for a transaction the caller commits
    /// itself ([HeldActorWrites]). Waits for a write in flight to finish.
    pub async fn hold(&self) -> HeldActorWrites {
        let inner = Arc::clone(&self.reader.inner);
        let backing = Arc::clone(&inner.backing).lock_owned().await;
        HeldActorWrites {
            inner,
            _backing: backing,
        }
    }

    /// Replace the whole image with a fresh load from ValKey, as a restart over
    /// the persisted state would. Test-only: lets a test reach an image built
    /// from state that only a store edit can produce (an undecodable record).
    #[cfg(test)]
    pub async fn reload(&self) -> Result<(), StoreError> {
        let inner = &self.reader.inner;
        let _backing = inner.backing.lock().await;
        let image = load_image(&inner.db).await?;
        *inner.image.write().expect("actor image lock poisoned") = image;
        Ok(())
    }

    /// Add an actor and claim its `device.hostname` values (zipline#53).
    /// `policy_service_names` is the current policy's service-name set — a
    /// hostname claim colliding with one is rejected ("policy services win");
    /// passed as a parameter so this layer stays testable against `FakeDb`
    /// with no global state. Claim rejections are counted on `counters`.
    ///
    /// **This NEVER evicts a live record** (PR #33 review, P2): the address
    /// claim is decided from the image under `backing`, so of two concurrent
    /// writers racing for the same address exactly one wins and the other gets
    /// [StoreError::AddressOccupied] — the check-then-persist window in
    /// `authorize_connection` cannot be exploited to silently replace the
    /// earlier winner. A caller that legitimately re-adds an actor at its own
    /// live address (node re-authentication, the VS's startup self-authorize
    /// — both proven upstream by `authorize_connection`'s occupied-address
    /// carve-outs) uses [Self::add_actor_replacing].
    ///
    /// A test fixture: the journal's operations plan the same write
    /// ([HeldActorWrites::plan_add]).
    #[cfg(test)]
    pub async fn add_actor(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        let (actor, names) = (actor.clone(), policy_service_names.clone());
        self.write(
            counters,
            move |plan| plan.add_actor(&actor, &names, false),
            |_| {},
        )
        .await
    }

    /// As [Self::add_actor], but REPLACES any existing record at the address
    /// (the pre-P2 behaviour). Only for callers whose right to the occupied
    /// address was already proven by `authorize_connection`: a node
    /// re-authenticating at its live record (RSA-proven against the policy
    /// bootstrap key) and the visa service re-adding itself at startup.
    pub async fn add_actor_replacing(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        let (actor, names) = (actor.clone(), policy_service_names.clone());
        self.write(
            counters,
            move |plan| plan.add_actor(&actor, &names, true),
            |_| {},
        )
        .await
    }

    /// Update existing actor data. The passed actor is authoritative: attributes it no
    /// longer carries are dropped from the store (an attribute refresh can remove
    /// attributes, and a stale copy left behind would resurface on the next load).
    ///
    /// Re-claims the actor's `device.hostname` values into the `host:<NAME>`
    /// index (zipline#53) — idempotent for names it already holds; see
    /// [Self::add_actor] for the `policy_service_names` / `counters` contract.
    ///
    /// ## Errors
    /// - `StoreError::MissingRequired` if the actor has no ZPR address.
    /// - `StoreError::NotFound` if no actor is stored at its address.
    /// - `StoreError::InvalidData` if the stored record does not decode, or
    ///   the actor would change role.
    /// - A store error from the commit (see the module doc on a lost reply).
    #[cfg(test)]
    pub async fn update_actor(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        self.update_actor_then(actor, policy_service_names, counters, |_| {})
            .await
    }

    /// As [Self::update_actor], with the post-commit step `after`: it runs in
    /// the write task once the write is done, committed or not, and is told
    /// whether it committed. See [ActorReader::write] for the rules it must
    /// follow (synchronous, memory only).
    #[cfg(test)]
    pub async fn update_actor_then(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
        after: impl FnOnce(bool) + Send + 'static,
    ) -> Result<(), StoreError> {
        let (actor, names) = (actor.clone(), policy_service_names.clone());
        self.write(
            counters,
            move |plan| plan.update_actor(&actor, &names),
            after,
        )
        .await
    }

    /// Rebuild the `host:<NAME>` claim index from persisted actor attributes
    /// (zipline#53, PR #24 review): run the claim pass over every actor, one
    /// transaction per actor. Idempotent — re-claiming a held name changes
    /// nothing — so it serves both callers: startup (backfill for actors
    /// persisted before the index existed, satisfying the no-migration
    /// invariant by reconstruction rather than migration) and policy install
    /// (a new policy service name evicts a matching held hostname, because
    /// the claim pass treats a policy-name match as a drop). A per-actor
    /// failure is logged and the pass goes on — one bad record must not abort
    /// it — and the last such error is returned once the pass is done.
    pub async fn reconcile_hostname_claims(
        &self,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        let mut result = Ok(());
        for (zpr_addr, _cn) in self.list_actors(None) {
            let names = policy_service_names.clone();
            let write = self.write(
                counters,
                move |plan| {
                    plan.reclaim_hostnames(&zpr_addr, &names);
                    Ok(())
                },
                |_| {},
            );
            if let Err(e) = write.await {
                warn!(target: DB, "hostname reconcile: claim pass failed for actor {zpr_addr}: {e}");
                result = Err(e);
            }
        }
        result
    }

    /// Remove actor from the state database, including all services, then run
    /// the post-commit step `after`: it runs in the write task once the
    /// removal is done, committed or not, and is told whether it committed.
    /// See [ActorReader::write] for the rules it must follow (synchronous,
    /// memory only).
    pub async fn rm_actor_by_zpr_addr(
        &self,
        zpra: &IpAddr,
        after: impl FnOnce(bool) + Send + 'static,
    ) -> Result<(), StoreError> {
        let zpra = *zpra;
        self.write(
            &Counters::default(),
            move |plan| {
                plan.remove_actor(&zpra);
                Ok(())
            },
            after,
        )
        .await?;
        debug!(target: DB, "removed actor from DB: addr={zpra}");
        Ok(())
    }
}

/// The body of one write ([ActorReader::write]), run by its task under
/// `backing`: plan the write from the image, add the repair of every unsure
/// key, commit the ops as one transaction, and on success apply the change to
/// the image. Returns the number of hostname claims the write refused.
///
/// ## Errors
/// The error `plan` returns, or a store error from the commit. On a commit
/// error every key the commit wrote is remembered as unsure.
async fn commit<F>(inner: &ActorRepoInner, plan: F) -> Result<usize, StoreError>
where
    F: FnOnce(&mut Planner<'_>) -> Result<(), StoreError>,
{
    let change = plan_change(inner, plan)?;
    let ops = change.ops(&gen_timestamp())?;
    let committed = match ops.is_empty() {
        true => Ok(()),
        false => inner.db.atomic_pipeline(&ops).await,
    };
    if let Err(e) = committed {
        // The reply may be lost with the commit applied: remember every key
        // it wrote, so the next write repairs them.
        inner
            .unsure
            .lock()
            .expect("actor unsure keys lock poisoned")
            .add(&change);
        return Err(e.into());
    }
    let rejected_claims = change.rejected_claims;
    apply_committed(inner, change);
    Ok(rejected_claims)
}

/// Plan a write from the image with `plan` ([Planner]) and add the repair of
/// every unsure key ([Change::repair]). The caller holds `backing`. The image
/// read guard and the unsure lock are std locks, released before this returns.
///
/// ## Errors
/// The error `plan` returns.
fn plan_change<F>(inner: &ActorRepoInner, plan: F) -> Result<Change, StoreError>
where
    F: FnOnce(&mut Planner<'_>) -> Result<(), StoreError>,
{
    let image = inner.image.read().expect("actor image lock poisoned");
    let mut planner = Planner::new(&image);
    plan(&mut planner)?;
    let mut change = planner.change;
    let unsure = inner
        .unsure
        .lock()
        .expect("actor unsure keys lock poisoned");
    change.repair(&unsure, &image);
    Ok(change)
}

/// Apply `change` to the image once its commit has landed. The commit
/// rewrote every unsure key from memory, so none is unsure any more. Then
/// pass the authentication expiry of each actor it set to the store's hook
/// ([ActorRepo::on_auth_expiry]): after the apply, so a housekeeper it wakes
/// reads the new expiry. Every write reaches the image here, the journal's
/// through [HeldActorWrites::apply] and every other through
/// [ActorReader::write]. The caller holds `backing`.
fn apply_committed(inner: &ActorRepoInner, change: Change) {
    let expiries: Vec<SystemTime> = change
        .actors
        .values()
        .flatten()
        .filter_map(|entry| {
            entry
                .actor
                .as_ref()?
                .get_authentication_expiration_with_gate()
        })
        .map(|(expiry, _gate)| expiry)
        .collect();
    *inner
        .unsure
        .lock()
        .expect("actor unsure keys lock poisoned") = Keys::default();
    change.apply(&mut inner.image.write().expect("actor image lock poisoned"));
    if let Some(hook) = inner.on_auth_expiry.get() {
        expiries.into_iter().for_each(|expiry| hook(expiry));
    }
}

/// Every actor write held off while another component commits an actor
/// change in its own transaction: the journal's applier, whose operations
/// change actors together with other state (`docs/VS_CONTROL_JOURNAL.md`).
/// It holds `backing` from the plan ([Self::plan_removal]) through the apply
/// ([Self::apply]), as [ActorReader::write] does, so no other actor write
/// lands in between and [ActorReader::settle] waits for it.
pub struct HeldActorWrites {
    inner: Arc<ActorRepoInner>,
    _backing: tokio::sync::OwnedMutexGuard<()>,
}

/// An actor change planned under [HeldActorWrites], for its holder to
/// commit and then apply.
pub struct ActorChange(Change);

impl ActorChange {
    /// How many hostname claims the change refused, for
    /// `CounterType::HostnameClaimRejected`.
    pub fn rejected_claims(&self) -> usize {
        self.0.rejected_claims
    }
}

impl HeldActorWrites {
    /// Plan the removal of every actor in `addrs`, with the repair of the
    /// keys an earlier lost reply left unsure. Pure: reads the image only.
    pub fn plan_removal(&self, addrs: &[IpAddr]) -> ActorChange {
        let planned = plan_change(&self.inner, |planner| {
            for addr in addrs {
                planner.remove_actor(addr);
            }
            Ok(())
        });
        ActorChange(planned.expect("a removal plan never fails"))
    }

    /// Plan the removal of every actor in `removed`, then each of `updates`
    /// written over the record stored at its address, under the policy
    /// service names `policy_service_names`, then, with `reclaim`, the
    /// hostname claim pass over every actor left under those names (see
    /// [ActorRepo::reconcile_hostname_claims]): what a policy install writes
    /// (`journal::install`). Pure: reads the image only.
    ///
    /// ## Errors
    /// As for [Self::plan_update], for any of `updates`.
    pub fn plan_install(
        &self,
        removed: &[IpAddr],
        updates: &[Actor],
        policy_service_names: &HashSet<String>,
        reclaim: bool,
    ) -> Result<ActorChange, StoreError> {
        plan_change(&self.inner, |planner| {
            for addr in removed {
                planner.remove_actor(addr);
            }
            for actor in updates {
                planner.update_actor(actor, policy_service_names)?;
            }
            if reclaim {
                let addrs: Vec<IpAddr> = planner.image.actors.keys().copied().collect();
                for addr in addrs {
                    planner.reclaim_hostnames(&addr, policy_service_names);
                }
            }
            Ok(())
        })
        .map(ActorChange)
    }

    /// Plan a node's join: the removal of every actor in `removed` (the
    /// adapters a fresh connect tears down), then `node` written, replacing
    /// whatever record is at its address (`replace`, a fresh connect) or
    /// updating the stored one (a reconnect). Pure: reads the image only.
    ///
    /// ## Errors
    /// The node has no address, or, for an update, no actor is stored there.
    pub fn plan_join(
        &self,
        removed: &[IpAddr],
        node: &Actor,
        policy_service_names: &HashSet<String>,
        replace: bool,
    ) -> Result<ActorChange, StoreError> {
        plan_change(&self.inner, |planner| {
            for addr in removed {
                planner.remove_actor(addr);
            }
            if replace {
                planner.add_actor(node, policy_service_names, true)
            } else {
                planner.update_actor(node, policy_service_names)
            }
        })
        .map(ActorChange)
    }

    /// Plan writing `actor` over the record stored at its address (a
    /// `reauthorize`). Pure: reads the image only.
    ///
    /// ## Errors
    /// The actor has no address, no actor is stored there, or it would change
    /// role.
    pub fn plan_update(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
    ) -> Result<ActorChange, StoreError> {
        plan_change(&self.inner, |planner| {
            planner.update_actor(actor, policy_service_names)
        })
        .map(ActorChange)
    }

    /// Plan adding `actor` (an adapter's connect): it takes its address only
    /// if no other record holds it, or replaces the one there if `replace`
    /// (the visa service's own adapter). Pure: reads the image only.
    ///
    /// ## Errors
    /// The actor has no address, or another record holds it.
    pub fn plan_add(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        replace: bool,
    ) -> Result<ActorChange, StoreError> {
        plan_change(&self.inner, |planner| {
            planner.add_actor(actor, policy_service_names, replace)
        })
        .map(ActorChange)
    }

    /// The store ops that commit `change`.
    ///
    /// ## Errors
    /// A serialization error.
    pub fn ops(&self, change: &ActorChange) -> Result<Vec<DbOp>, StoreError> {
        change.0.ops(&gen_timestamp())
    }

    /// Apply `change` to the image, once the transaction holding its ops has
    /// landed.
    pub fn apply(&self, change: ActorChange) {
        apply_committed(&self.inner, change.0);
    }
}

/// What one planned write changes, built by [Planner] from the image and
/// applied to it only once ValKey has committed [Change::ops].
#[derive(Default)]
struct Change {
    /// The actors the write sets, by address; `None` removes the actor.
    actors: HashMap<IpAddr, Option<ActorEntry>>,
    /// The `service:<name>` entries the write sets; `None` deletes the entry.
    /// A write only ever records a valid owner: it never writes an
    /// [Owner::Invalid] entry, and never replaces one.
    services: HashMap<String, Option<IpAddr>>,
    /// The `host:<name>` entries the write sets, as for `services`.
    hosts: HashMap<String, Option<IpAddr>>,
    /// Actors the write adds afresh: their base record is rewritten from
    /// scratch, with a new `ctime`.
    fresh: HashSet<IpAddr>,
    /// The hostname claims the write refused, for
    /// `CounterType::HostnameClaimRejected`.
    rejected_claims: usize,
}

/// The actors and `service:`/`host:` names a commit wrote, by key.
#[derive(Default)]
struct Keys {
    actors: HashSet<IpAddr>,
    services: HashSet<String>,
    hosts: HashSet<String>,
}

impl Keys {
    /// Add every key `change` writes.
    fn add(&mut self, change: &Change) {
        self.actors.extend(change.actors.keys().copied());
        self.services.extend(change.services.keys().cloned());
        self.hosts.extend(change.hosts.keys().cloned());
    }
}

impl Change {
    /// Also rewrite every key in `unsure` from `image` (zl-zipline#327): after
    /// a lost reply ValKey may hold a newer value there, which this write
    /// overwrites with memory's, so the two converge. A key this change
    /// already sets is left to it. The repair entries equal the image, so
    /// applying them changes nothing in memory. An actor record that does not
    /// decode and an invalid owner entry are never rewritten.
    fn repair(&mut self, unsure: &Keys, image: &ActorImage) {
        for addr in &unsure.actors {
            let entry = image.actors.get(addr);
            if !self.actors.contains_key(addr) && entry.is_none_or(|e| e.actor.is_some()) {
                self.actors.insert(*addr, entry.cloned());
            }
        }
        for (names, owners, planned) in [
            (&unsure.services, &image.service_owner, &mut self.services),
            (&unsure.hosts, &image.host_owner, &mut self.hosts),
        ] {
            for name in names {
                match owners.get(name) {
                    _ if planned.contains_key(name) => {}
                    Some(Owner::Invalid(_)) => {}
                    Some(Owner::Addr(addr)) => {
                        planned.insert(name.clone(), Some(*addr));
                    }
                    None => {
                        planned.insert(name.clone(), None);
                    }
                }
            }
        }
    }

    /// The ValKey ops that make the persisted state match this change. Every
    /// actor it sets has all its keys rewritten, whatever ValKey held before,
    /// so a write after a lost reply converges ValKey on memory.
    fn ops(&self, ts: &str) -> Result<Vec<DbOp>, StoreError> {
        let mut ops = Vec::new();
        for (addr, entry) in &self.actors {
            match entry {
                None => actor_removal_ops(addr, &mut ops),
                Some(entry) => {
                    actor_write_ops(addr, entry, self.fresh.contains(addr), ts, &mut ops)?
                }
            }
        }
        for (owners, key_for) in [
            (&self.services, service_key_for as fn(&str) -> String),
            (&self.hosts, host_key_for),
        ] {
            for (name, owner) in owners {
                ops.push(match owner {
                    None => DbOp::Del(key_for(name)),
                    Some(addr) => DbOp::HSet {
                        hash_key: key_for(name),
                        field: "zpr_addr".into(),
                        value: addr.to_string(),
                    },
                });
            }
        }
        Ok(ops)
    }

    /// Apply this change to the image, after ValKey has committed it.
    fn apply(self, image: &mut ActorImage) {
        for (addr, entry) in self.actors {
            match entry {
                Some(entry) => image.actors.insert(addr, entry),
                None => image.actors.remove(&addr),
            };
        }
        for (owners, changes) in [
            (&mut image.service_owner, self.services),
            (&mut image.host_owner, self.hosts),
        ] {
            for (name, owner) in changes {
                match owner {
                    Some(addr) => owners.insert(name, Owner::Addr(addr)),
                    None => owners.remove(&name),
                };
            }
        }
    }
}

/// The ops that delete every key of the actor at `addr` and take it out of
/// both role sets.
fn actor_removal_ops(addr: &IpAddr, ops: &mut Vec<DbOp>) {
    for key in [
        actor_key_for(addr),
        attrs_key_for(addr),
        actor_services_key_for(addr),
        actor_hostnames_key_for(addr),
    ] {
        ops.push(DbOp::Del(key));
    }
    for set_key in [KEY_NODES, KEY_ADAPTERS] {
        ops.push(DbOp::SRem {
            set_key: set_key.into(),
            member: addr.to_string(),
        });
    }
}

/// The ops that write every key of the actor at `addr` from `entry`:
///
/// ```text
/// actor:<ZADDR>           |- identity_keys -> JSON(<IdentityKeysVec>)
///                         |- ctime -> string (set once, unless `fresh`)
///                         |- utime -> string
///                         |- hostname_conflicts -> JSON([<name>])
/// actor:<ZADDR>:attrs     |- <key> -> JSON(<Attribute>)
/// actor:<ZADDR>:services  -> SET[ <service_name> ]
/// actor:<ZADDR>:hostnames -> SET[ <hostname> ]
/// nodes | adapters        -> SET[ <zpr_address_string> ]
/// ```
///
/// The attrs and sets are deleted first, so a name or attribute the actor no
/// longer carries does not linger. A `fresh` actor (an add) has its base
/// record deleted too and gets a new `ctime`.
///
/// ## Errors
/// `StoreError::InvalidData` if `entry` has no decoded actor (a plan never
/// rewrites a record it could not decode), or a serialization error.
fn actor_write_ops(
    addr: &IpAddr,
    entry: &ActorEntry,
    fresh: bool,
    ts: &str,
    ops: &mut Vec<DbOp>,
) -> Result<(), StoreError> {
    let actor = entry.actor.as_ref().ok_or_else(|| {
        StoreError::InvalidData(format!("refusing to rewrite an undecodable actor: {addr}"))
    })?;
    let (attrs, identity_keys) = encode_actor(actor)?;
    let base_key = actor_key_for(addr);
    let attrs_key = attrs_key_for(addr);
    let services_key = actor_services_key_for(addr);
    let hostnames_key = actor_hostnames_key_for(addr);

    if fresh {
        ops.push(DbOp::Del(base_key.clone()));
    }
    for key in [&attrs_key, &services_key, &hostnames_key] {
        ops.push(DbOp::Del(key.clone()));
    }
    // The create time is kept across updates.
    let (hash_key, field, value) = (base_key.clone(), "ctime".to_string(), ts.to_string());
    ops.push(if fresh {
        DbOp::HSet {
            hash_key,
            field,
            value,
        }
    } else {
        DbOp::HSetNx {
            hash_key,
            field,
            value,
        }
    });
    ops.push(DbOp::HSetMultiple {
        hash_key: base_key,
        field_values: vec![
            ("identity_keys".into(), identity_keys),
            ("utime".into(), ts.to_string()),
            (
                "hostname_conflicts".into(),
                serde_json::to_string(&entry.hostname_conflicts)?,
            ),
        ],
    });
    if !attrs.is_empty() {
        ops.push(DbOp::HSetMultiple {
            hash_key: attrs_key,
            field_values: attrs.into_iter().collect(),
        });
    }
    for (set_key, members) in [
        (&services_key, &entry.services),
        (&hostnames_key, &entry.hostnames),
    ] {
        for member in members {
            ops.push(DbOp::SAdd {
                set_key: set_key.clone(),
                member: member.clone(),
            });
        }
    }
    for set_key in [KEY_NODES, KEY_ADAPTERS] {
        ops.push(DbOp::SRem {
            set_key: set_key.into(),
            member: addr.to_string(),
        });
    }
    if let Some(role) = entry.role {
        ops.push(DbOp::SAdd {
            set_key: match role {
                Role::Node => KEY_NODES,
                Role::Adapter => KEY_ADAPTERS,
            }
            .into(),
            member: addr.to_string(),
        });
    }
    Ok(())
}

/// Plans one write (zl-zipline#327): reads the image as it stands plus the
/// changes planned so far, and records the write's changes in a [Change].
/// Pure: it does no I/O, so the decisions below cannot race, as they ran
/// under `backing` against the authoritative image. They are the decisions
/// the store used to make from ValKey reads: the address claim, the role
/// check, service ownership and promotion (zipline#31/#51) and hostname
/// claims (zipline#53).
struct Planner<'img> {
    image: &'img ActorImage,
    change: Change,
}

impl<'img> Planner<'img> {
    /// A planner over `image` with nothing planned yet.
    fn new(image: &'img ActorImage) -> Self {
        Planner {
            image,
            change: Change::default(),
        }
    }

    /// The actor at `addr` as this write leaves it so far.
    fn actor(&self, addr: &IpAddr) -> Option<&ActorEntry> {
        match self.change.actors.get(addr) {
            Some(planned) => planned.as_ref(),
            None => self.image.actors.get(addr),
        }
    }

    /// The owner of the `service:<name>` entry as this write leaves it so far.
    fn service_owner(&self, name: &str) -> Option<Owner> {
        match self.change.services.get(name) {
            Some(planned) => planned.map(Owner::Addr),
            None => self.image.service_owner.get(name).cloned(),
        }
    }

    /// The holder of the `host:<name>` entry as this write leaves it so far.
    fn host_owner(&self, name: &str) -> Option<Owner> {
        match self.change.hosts.get(name) {
            Some(planned) => planned.map(Owner::Addr),
            None => self.image.host_owner.get(name).cloned(),
        }
    }

    /// Plan an add of `actor` (see [ActorRepo::add_actor]). With `replace`, an
    /// existing record at the address is removed first; without it, an
    /// existing record refuses the add with `AddressOccupied` and is left
    /// alone. Services are claimed last-add-wins, except over an invalid
    /// entry; hostnames are claimed by [Self::claim_hostnames].
    fn add_actor(
        &mut self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        replace: bool,
    ) -> Result<(), StoreError> {
        let addr = *actor.get_zpr_addr().ok_or_else(|| {
            StoreError::MissingRequired("attempt to add actor with no ZPR address".into())
        })?;
        if self.actor(&addr).is_some() {
            if !replace {
                return Err(StoreError::AddressOccupied(format!(
                    "zpr address already held by a live actor: {addr}"
                )));
            }
            self.remove_actor(&addr);
        }

        // Each service name has one entry, and the latest connect takes it.
        // The actor's own set records every name it advertises, so a release
        // can promote it later (zipline#51).
        let services: HashSet<String> = actor.services_iter().map(str::to_string).collect();
        for name in &services {
            debug!(target: DB, "adding service for actor: addr={addr} service={name}");
            if let Some(Owner::Invalid(why)) = self.service_owner(name) {
                warn!(target: DB, "service entry is malformed, not claiming it: service={name} actor={addr}: {why}");
                continue;
            }
            self.change.services.insert(name.clone(), Some(addr));
        }
        let (hostnames, conflicts) =
            self.claim_hostnames(&addr, actor, policy_service_names, &HashSet::new());
        let entry = entry_for(&addr, actor, services, hostnames, conflicts)?;
        self.change.actors.insert(addr, Some(entry));
        self.change.fresh.insert(addr);
        debug!(target: DB, "add actor: addr={addr} cn={:?} node?={}", actor.get_cn(), actor.is_node());
        Ok(())
    }

    /// Plan an update of the stored actor to `actor` (see
    /// [ActorRepo::update_actor]).
    fn update_actor(
        &mut self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
    ) -> Result<(), StoreError> {
        let addr = *actor.get_zpr_addr().ok_or_else(|| {
            StoreError::MissingRequired("attempt to update actor with no ZPR address".into())
        })?;
        let stored = self.actor(&addr).cloned().ok_or_else(|| {
            StoreError::NotFound(format!("update called on non-existant actor: {addr}"))
        })?;
        if stored.actor.is_none() {
            return Err(StoreError::InvalidData(format!(
                "update refused, the stored actor record does not decode: {addr}"
            )));
        }
        // The actor is not allowed to change roles.
        if stored.role != Some(role_of(actor)) {
            return Err(StoreError::InvalidData(format!(
                "update fails since actor not already in role {:?}: {addr}",
                role_of(actor)
            )));
        }

        // Release entries the actor stopped advertising and still owns;
        // entries re-claimed by another actor are left alone (zipline#51 -- an
        // unconditional delete here destroyed the other actor's live entry on
        // re-auth/refresh). Only DROPPED names are released: releasing a name
        // the actor still advertises would promote a co-claimant away from a
        // perfectly live owner on every timed refresh.
        let services: HashSet<String> = actor.services_iter().map(str::to_string).collect();
        for name in stored.services.difference(&services) {
            self.release_service(&addr, name);
        }
        // A refresh must not steal a `service:<name>` entry another actor
        // holds (zipline#51): the last-add-wins claim happens at connect, not
        // on every timed refresh. The name still goes into this actor's set,
        // so a later release can promote it.
        for name in &services {
            match self.service_owner(name) {
                Some(Owner::Addr(holder)) if holder != addr => {
                    debug!(target: DB, "service entry held by another actor, not overwriting: service={name} holder={holder}");
                }
                Some(Owner::Invalid(why)) => {
                    warn!(target: DB, "service entry is malformed, not claiming it: service={name} actor={addr}: {why}");
                }
                _ => {
                    self.change.services.insert(name.clone(), Some(addr));
                }
            }
        }
        let (hostnames, conflicts) =
            self.claim_hostnames(&addr, actor, policy_service_names, &stored.hostnames);
        let entry = entry_for(&addr, actor, services, hostnames, conflicts)?;
        self.change.actors.insert(addr, Some(entry));
        debug!(target: DB, "update actor: addr={addr} cn={:?} node?={}", actor.get_cn(), actor.is_node());
        Ok(())
    }

    /// Plan a re-run of the hostname claim pass for the stored actor at
    /// `addr` (see [ActorRepo::reconcile_hostname_claims]). An actor that is
    /// gone, or whose record does not decode, is skipped.
    fn reclaim_hostnames(&mut self, addr: &IpAddr, policy_service_names: &HashSet<String>) {
        let Some(stored) = self.actor(addr).cloned() else {
            return;
        };
        let Some(actor) = &stored.actor else {
            warn!(target: DB, "hostname reconcile: actor record does not decode, skipping: {addr}");
            return;
        };
        let (hostnames, hostname_conflicts) =
            self.claim_hostnames(addr, actor, policy_service_names, &stored.hostnames);
        // A record whose claims did not move is not rewritten: a pass over
        // every actor (a policy install's) then writes only those it changes.
        if hostnames == stored.hostnames && hostname_conflicts == stored.hostname_conflicts {
            return;
        }
        self.change.actors.insert(
            *addr,
            Some(ActorEntry {
                hostnames,
                hostname_conflicts,
                ..stored
            }),
        );
    }

    /// Plan the removal of the actor at `addr`: release the names it holds,
    /// owner-checked, then delete its keys. The keys are deleted even when
    /// the image has no actor there, so a removal after a lost reply clears
    /// whatever ValKey holds.
    fn remove_actor(&mut self, addr: &IpAddr) {
        let stored = self.actor(addr).cloned();
        self.change.actors.insert(*addr, None);
        let Some(stored) = stored else {
            return;
        };
        for name in &stored.services {
            self.release_service(addr, name);
        }
        // host:<NAME> entries follow the actor record (zipline#53).
        for name in &stored.hostnames {
            self.release_host(addr, name);
        }
    }

    /// Release the `service:<name>` entry if and only if the actor at `addr`
    /// owns it (zipline#31: a non-owner's departure must never destroy the
    /// owner's entry). An owned entry passes to a surviving claimant when one
    /// exists (zipline#51 review: deleting it outright would orphan the name
    /// until a survivor's next timed refresh) and is deleted otherwise.
    fn release_service(&mut self, addr: &IpAddr, name: &str) {
        if self.service_owner(name) != Some(Owner::Addr(*addr)) {
            return;
        }
        let successor = self.surviving_claimant(name, addr);
        if let Some(successor) = successor {
            debug!(target: DB, "promoting surviving claimant for service: service={name} new_owner={successor}");
        }
        self.change.services.insert(name.to_string(), successor);
    }

    /// Release the `host:<name>` entry if and only if the actor at `addr`
    /// holds it, the owner check of [Self::release_service]. Unlike a service
    /// there is deliberately NO promotion: a hostname lost to
    /// first-claim-wins is only re-claimed by the loser's next attribute
    /// refresh (zipline#53 — no re-claim on release).
    fn release_host(&mut self, addr: &IpAddr, name: &str) {
        if self.host_owner(name) == Some(Owner::Addr(*addr)) {
            self.change.hosts.insert(name.to_string(), None);
        }
    }

    /// Another actor, not `excluded`, that still lists `service_name` among
    /// its services. Candidates are ordered by address string, so the
    /// promotion is deterministic.
    fn surviving_claimant(&self, service_name: &str, excluded: &IpAddr) -> Option<IpAddr> {
        let addrs: HashSet<&IpAddr> = self
            .image
            .actors
            .keys()
            .chain(self.change.actors.keys())
            .collect();
        addrs
            .into_iter()
            .filter(|addr| *addr != excluded)
            .filter(|addr| {
                self.actor(addr)
                    .is_some_and(|entry| entry.services.contains(service_name))
            })
            .min_by_key(|addr| addr.to_string())
            .copied()
    }

    /// Plan the claim of `actor`'s `device.hostname` values into the
    /// `host:<NAME>` index (zipline#53) and return the names it holds after
    /// the write and its `hostname_conflicts` display field (#54). `held` is
    /// what it held before. Per value: invalid values are rejected and logged,
    /// never transformed; a value equal to a policy service name is rejected
    /// ("policy services win"); otherwise the first claim wins, and a re-claim
    /// of a name the actor already holds is idempotent. A name with a
    /// malformed entry is held by no actor and is refused. Names in `held`
    /// the actor stopped claiming are released, owner-checked. Each refused
    /// claim is counted in `rejected_claims` and listed as a conflict.
    fn claim_hostnames(
        &mut self,
        addr: &IpAddr,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        held: &HashSet<String>,
    ) -> (HashSet<String>, Vec<String>) {
        let mut desired: Vec<&str> = Vec::new();
        let mut conflicts: Vec<String> = Vec::new();
        if let Some(attr) = actor.get_attribute(ATTR_DEVICE_HOSTNAME) {
            for value in attr.get_value() {
                if !is_valid_hostname_label(value) {
                    error!(target: DB, "invalid {ATTR_DEVICE_HOSTNAME} value rejected (not a lowercase DNS label): actor={addr} value={value:?}");
                    continue;
                }
                if policy_service_names.contains(value.as_str()) {
                    error!(target: DB, "{ATTR_DEVICE_HOSTNAME} claim rejected, name is a policy service: actor={addr} name={value}");
                    self.change.rejected_claims += 1;
                    conflicts.push(value.clone());
                    continue;
                }
                desired.push(value);
            }
        }

        for name in held {
            if !desired.contains(&name.as_str()) {
                self.release_host(addr, name);
            }
        }

        // Claim each value independently: losing one never costs the others.
        let mut hostnames = HashSet::new();
        for name in desired {
            match self.host_owner(name) {
                None => {
                    debug!(target: DB, "claimed hostname for actor: addr={addr} name={name}");
                    self.change.hosts.insert(name.to_string(), Some(*addr));
                    hostnames.insert(name.to_string());
                }
                Some(Owner::Addr(holder)) if holder == *addr => {
                    hostnames.insert(name.to_string());
                }
                Some(holder) => {
                    error!(target: DB, "{ATTR_DEVICE_HOSTNAME} claim rejected, name held by another actor or malformed: actor={addr} name={name} holder={holder:?}");
                    self.change.rejected_claims += 1;
                    conflicts.push(name.to_string());
                }
            }
        }
        (hostnames, conflicts)
    }
}

/// The role an actor is stored in.
fn role_of(actor: &Actor) -> Role {
    if actor.is_node() {
        Role::Node
    } else {
        Role::Adapter
    }
}

/// The image entry for `actor` at `addr` as a fresh load would read it back:
/// the actor is encoded as it is written and decoded again.
fn entry_for(
    addr: &IpAddr,
    actor: &Actor,
    services: HashSet<String>,
    hostnames: HashSet<String>,
    hostname_conflicts: Vec<String>,
) -> Result<ActorEntry, StoreError> {
    let (attrs, identity_keys) = encode_actor(actor)?;
    Ok(ActorEntry {
        actor: Some(decode_actor(&attrs, Some(&identity_keys))?),
        cn: cn_label(addr, attrs.get(key::CN)),
        role: Some(role_of(actor)),
        services,
        hostnames,
        hostname_conflicts,
    })
}

/// Encode an actor as it is persisted: its attrs hash (attribute key -> JSON
/// `Attribute`) and its base record's `identity_keys` field (a JSON array of
/// attribute keys). The inverse of [decode_actor].
fn encode_actor(actor: &Actor) -> Result<(HashMap<String, String>, String), StoreError> {
    let mut attrs = HashMap::new();
    for attr in actor.attrs_iter() {
        attrs.insert(attr.get_key().to_string(), serde_json::to_string(attr)?);
    }
    let identity_keys = actor
        .identity_keys_iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    Ok((attrs, serde_json::to_string(&identity_keys)?))
}

/// Build the image from ValKey in one pass: every actor with an `actor:<ZADDR>`
/// base record, then every `service:` and `host:` entry. A malformed record
/// never aborts the load and is never dropped silently: it is logged and loaded
/// as invalid (an actor with no decoded actor, an [Owner::Invalid] entry), so
/// it reads as a store error. Only a transport error, a failed SCAN or a role
/// set of the wrong type fails the load. A key whose name itself does not decode cannot be indexed, and is
/// logged and skipped.
async fn load_image(db: &Arc<dyn DbConnection>) -> Result<ActorImage, StoreError> {
    let mut image = ActorImage::default();

    // The role sets are shared, not one actor's keys, and every write rewrites
    // both: one of the wrong type would fail a command inside a MULTI/EXEC
    // whose other commands still apply. So it fails the load.
    for role_set in [KEY_NODES, KEY_ADAPTERS] {
        db.smembers(role_set).await?;
    }

    for key in db.scan_match_all(format!("{KEY_ACTOR}:*")).await? {
        // Only the base records: `actor:<ZADDR>` with no further `:<suffix>`
        // (a ZADDR has its colons replaced, so it holds none).
        let Some(zaddr) = key.strip_prefix(&format!("{KEY_ACTOR}:")) else {
            continue;
        };
        if zaddr.contains(':') {
            continue;
        }
        let Ok(addr) = IpAddr::try_from(ZAddr::new_from_encoded(zaddr)) else {
            warn!(target: DB, "skipping actor record with an unparseable ZPR address: {key}");
            continue;
        };
        if let Some(entry) = load_actor(db, &addr).await? {
            image.actors.insert(addr, entry);
        }
    }

    for (prefix, owners) in [
        (KEY_SERVICE, &mut image.service_owner),
        (KEY_HOST, &mut image.host_owner),
    ] {
        for key in db.scan_match_all(format!("{prefix}:*")).await? {
            let Some(munged) = key.strip_prefix(&format!("{prefix}:")) else {
                continue;
            };
            let Ok(name) = String::try_from(KeyString::from_raw(munged.to_string())) else {
                warn!(target: DB, "skipping {prefix} entry with an invalid name encoding: {key}");
                continue;
            };
            if let Some(owner) = load_owner(db, &key).await? {
                owners.insert(name, owner);
            }
        }
    }

    info!(
        target: DB,
        "loaded {} actors, {} services, {} hostnames",
        image.actors.len(),
        image.service_owner.len(),
        image.host_owner.len()
    );
    Ok(image)
}

/// Load one actor from ValKey. `Ok(None)` when it has no base record. A record
/// that does not decode, or one of whose keys holds the wrong kind of value,
/// still loads, with no actor (see [ActorEntry::actor]).
///
/// ## Errors
/// A transport error, or any error reading the role sets (`nodes`,
/// `adapters`), which are not this actor's keys.
async fn load_actor(
    db: &Arc<dyn DbConnection>,
    addr: &IpAddr,
) -> Result<Option<ActorEntry>, StoreError> {
    let base_key = actor_key_for(addr);
    if !db.exists(&base_key).await? {
        return Ok(None);
    }
    let addr_str = addr.to_string();
    let role = if db.sismember(KEY_NODES, &addr_str).await? {
        Some(Role::Node)
    } else if db.sismember(KEY_ADAPTERS, &addr_str).await? {
        Some(Role::Adapter)
    } else {
        None
    };

    // The actor's own keys. A per-key data error on one of them marks the
    // record malformed and reads as empty, so the actor still loads (listed,
    // its address reserved) but is never served.
    let mut malformed = false;
    let base = per_key(db.hgetall(base_key).await, addr, &mut malformed)?;
    let attrs = per_key(db.hgetall(attrs_key_for(addr)).await, addr, &mut malformed)?;
    let services = per_key(
        db.smembers(&actor_services_key_for(addr)).await,
        addr,
        &mut malformed,
    )?;
    let hostnames = per_key(
        db.smembers(&actor_hostnames_key_for(addr)).await,
        addr,
        &mut malformed,
    )?;

    // Display data only: a missing or unparseable field is an empty list.
    let hostname_conflicts = base
        .get("hostname_conflicts")
        .and_then(|json| serde_json::from_str(json).ok())
        .unwrap_or_default();

    let actor = match decode_actor(&attrs, base.get("identity_keys")) {
        Ok(actor) if !malformed => Some(actor),
        Ok(_) => None,
        Err(e) => {
            warn!(target: DB, "actor record does not decode, listing it by address only: addr={addr}: {e}");
            None
        }
    };

    Ok(Some(ActorEntry {
        actor,
        cn: cn_label(addr, attrs.get(key::CN)),
        role,
        services,
        hostnames,
        hostname_conflicts,
    }))
}

/// Read the result of one actor key's ValKey read for [load_actor]. A per-key
/// data error (see [is_key_data_error]) is logged, sets `malformed`, and reads
/// as the empty value; any other error is returned.
fn per_key<T: Default>(
    result: Result<T, redis::RedisError>,
    addr: &IpAddr,
    malformed: &mut bool,
) -> Result<T, StoreError> {
    match result {
        Ok(value) => Ok(value),
        Err(e) if is_key_data_error(&e) => {
            warn!(target: DB, "actor key holds malformed data, listing the actor by address only: addr={addr}: {e}");
            *malformed = true;
            Ok(T::default())
        }
        Err(e) => Err(e.into()),
    }
}

/// Whether `e` is a server reply about one key's data, as opposed to a failure
/// of the store itself (I/O, a dropped connection, a timeout). A `WRONGTYPE`
/// reply (the key holds another kind of value) or a reply of an unexpected
/// type is about the key: the record is malformed, and the store still works.
fn is_key_data_error(e: &redis::RedisError) -> bool {
    e.code() == Some("WRONGTYPE") || e.kind() == redis::ErrorKind::UnexpectedReturnType
}

/// Decode an actor from its attrs hash (attribute key -> JSON `Attribute`) and
/// its base record's `identity_keys` field (a JSON array of attribute keys).
fn decode_actor(
    attrs: &HashMap<String, String>,
    identity_keys_json: Option<&String>,
) -> Result<Actor, StoreError> {
    let mut actor = Actor::new();
    for attr_json in attrs.values() {
        let attr: Attribute = serde_json::from_str(attr_json)?;
        actor.add_attribute(attr)?;
    }
    let identity_keys: Vec<String> =
        serde_json::from_str(identity_keys_json.map(String::as_str).unwrap_or_default())?;
    for idkey in &identity_keys {
        actor.add_identity_key(usize::MAX, idkey)?;
    }
    Ok(actor)
}

/// The actor's CN as a display label, from the CN attribute's JSON. A missing
/// CN is a normal state, not an anomaly. A CN that does not decode degrades to
/// no CN rather than an error: the ZPR address (the key) is what matters.
fn cn_label(addr: &IpAddr, cn_attr_json: Option<&String>) -> Option<String> {
    let json = cn_attr_json?;
    match serde_json::from_str::<Attribute>(json) {
        Ok(cn_attr) => match cn_attr.get_single_value() {
            Ok(cn_val) => Some(cn_val.to_string()),
            Err(_) => Some(cn_attr.get_value_as_string()),
        },
        Err(err) => {
            warn!(target: DB, "malformed CN attribute for actor {addr}, listing it without a CN: {err}");
            None
        }
    }
}

/// Load the owner recorded in a `service:<name>` or `host:<name>` entry (its
/// `zpr_addr` field). `Ok(None)` when the entry is absent. An entry whose
/// `zpr_addr` does not parse, or whose key holds the wrong kind of value, is
/// logged and loads as [Owner::Invalid].
///
/// ## Errors
/// A transport error.
async fn load_owner(db: &Arc<dyn DbConnection>, key: &str) -> Result<Option<Owner>, StoreError> {
    let addr_str = match db.hget(key, "zpr_addr").await {
        Ok(Some(addr_str)) => addr_str,
        Ok(None) => return Ok(None),
        Err(e) if is_key_data_error(&e) => {
            error!(target: DB, "{key} holds malformed data, lookups of it will fail: {e}");
            return Ok(Some(Owner::Invalid(format!("{key}: {e}"))));
        }
        Err(e) => return Err(e.into()),
    };
    match addr_str.parse() {
        Ok(addr) => Ok(Some(Owner::Addr(addr))),
        Err(e) => {
            error!(target: DB, "{key} has an invalid zpr_addr {addr_str:?}, lookups of it will fail: {e}");
            Ok(Some(Owner::Invalid(format!(
                "{key}: invalid zpr_addr {addr_str:?}: {e}"
            ))))
        }
    }
}

/// The address `name` maps to in one owner index of the image (`kind` is the
/// key prefix, for the error). `Ok(None)` when the name has no entry.
///
/// ## Errors
/// - `StoreError::InvalidData` if the entry is malformed ([Owner::Invalid]).
fn owner_addr(
    owners: &HashMap<String, Owner>,
    kind: &str,
    name: &str,
) -> Result<Option<IpAddr>, StoreError> {
    match owners.get(name) {
        None => Ok(None),
        Some(Owner::Addr(addr)) => Ok(Some(*addr)),
        Some(Owner::Invalid(why)) => Err(StoreError::InvalidData(format!(
            "malformed {kind} entry for {name:?}: {why}"
        ))),
    }
}

/// returns 'actor:<ZADDR>'
fn actor_key_for(zpr_addr: &IpAddr) -> String {
    let zaddr: ZAddr = zpr_addr.into();
    format!("{KEY_ACTOR}:{zaddr}")
}

/// returns 'actor:<ZADDR>:attrs'
fn attrs_key_for(zpr_addr: &IpAddr) -> String {
    let zaddr: ZAddr = zpr_addr.into();
    format!("{KEY_ACTOR}:{zaddr}:attrs")
}

/// returns 'service:<MUNGED_SERVICENAME>'
fn service_key_for(service_name: &str) -> String {
    let svc_name_clean = KeyString::from(service_name);
    format!("{KEY_SERVICE}:{}", svc_name_clean.as_str())
}

/// returns 'host:<MUNGED_HOSTNAME>'
///
/// `<NAME>` is percent-encoded through [KeyString] exactly like
/// [service_key_for] — a no-op for any name that passed validation, kept so
/// the key layer never depends on the validator (zipline#53).
fn host_key_for(hostname: &str) -> String {
    let host_name_clean = KeyString::from(hostname);
    format!("{KEY_HOST}:{}", host_name_clean.as_str())
}

/// returns 'actor:<ZADDR>:services'
fn actor_services_key_for(zpr_addr: &IpAddr) -> String {
    let zaddr: ZAddr = zpr_addr.into();
    format!("{KEY_ACTOR}:{zaddr}:services")
}

/// returns 'actor:<ZADDR>:hostnames'
fn actor_hostnames_key_for(zpr_addr: &IpAddr) -> String {
    let zaddr: ZAddr = zpr_addr.into();
    format!("{KEY_ACTOR}:{zaddr}:hostnames")
}

/// Validate one `device.hostname` value as a single lowercase DNS label
/// (zipline#53): `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, 1–63 bytes. Invalid values
/// are rejected by the claim path and logged — never transformed into valid
/// ones.
fn is_valid_hostname_label(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    let inner = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
    let edge = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    edge(bytes[0]) && edge(bytes[bytes.len() - 1]) && bytes.iter().all(|&b| inner(b))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::counters::CounterType;
    use crate::db::DbConnection;
    use crate::db::db_fake::{FakeDb, FaultMode};
    use crate::test_helpers::{
        make_actor_defexp, make_actor_with_services_defexp, make_adapter_actor_defexp,
        make_oidc_only_adapter_defexp,
    };
    use libeval::attribute::{ROLE_ADAPTER, ROLE_NODE, key};

    /// P2 (PR #33 review): `add_actor` must never evict a live record at the
    /// address. Two first-time connections racing for the same static address
    /// both pass the async holder lookup (both see `None`); persistence must
    /// therefore be an atomic claim that FAILS the later writer, not a
    /// clean-up-and-replace that silently disconnects the earlier one.
    #[tokio::test]
    async fn test_add_actor_does_not_evict_live_record_at_same_address() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let addr: IpAddr = "fd5a:5052:8888::21".parse().unwrap();
        let first = make_adapter_actor_defexp("fd5a:5052:8888::21", "first.zpr");
        let second = make_adapter_actor_defexp("fd5a:5052:8888::21", "second.zpr");

        repo.add_actor(&first, &Default::default(), &Default::default())
            .await
            .unwrap();

        let result = repo
            .add_actor(&second, &Default::default(), &Default::default())
            .await;
        assert!(
            result.is_err(),
            "the later writer must fail, not evict the live holder, got {result:?}"
        );

        // The failed add must not have destroyed the holder's record either.
        let still = repo
            .get_actor_by_zpr_addr(&addr)
            .expect("the first actor's record must survive the failed add");
        assert_eq!(still.get_cn(), Some("first.zpr"));
    }

    #[tokio::test]
    async fn test_add_and_get_actor_roundtrip() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let actor = make_actor_with_services_defexp(
            ROLE_NODE,
            "fd5a:5052::1",
            &["svc:one", "svc%two"],
            "actor-1",
        );
        let zpr_addr: IpAddr = "fd5a:5052::1".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();
        let loaded = repo.get_actor_by_zpr_addr(&zpr_addr).unwrap();

        assert!(loaded.is_node());
        assert_eq!(loaded.get_cn(), Some("actor-1"));
        assert_eq!(loaded.get_zpr_addr(), Some(&zpr_addr));
        assert!(loaded.provides("svc:one"));
        assert!(loaded.provides("svc%two"));
        assert_eq!(loaded.get_identity(), Some(vec!["id-1".to_string()]));
    }

    #[tokio::test]
    async fn test_list_services_decodes_names() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let actor = make_actor_with_services_defexp(
            ROLE_ADAPTER,
            "fd5a:5052::2",
            &["svc:one", "svc%two"],
            "actor-1",
        );
        let zpr_addr: IpAddr = "fd5a:5052::2".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();
        let mut services = repo.list_services();
        services.sort_by(|a, b| a.name.cmp(&b.name));

        let names: Vec<String> = services.iter().map(|s| s.name.clone()).collect();
        assert_eq!(names, vec!["svc%two".to_string(), "svc:one".to_string()]);
        for entry in services {
            assert_eq!(entry.zpr_addr, zpr_addr);
        }
    }

    #[tokio::test]
    async fn test_rm_actor_cleans_up_keys() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor =
            make_actor_with_services_defexp(ROLE_NODE, "fd5a:5052::3", &["svc:one"], "actor-1");
        let zpr_addr: IpAddr = "fd5a:5052::3".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();
        repo.rm_actor_by_zpr_addr(&zpr_addr, |_| {}).await.unwrap();

        let base_key = actor_key_for(&zpr_addr);
        let attrs_key = attrs_key_for(&zpr_addr);
        let services_key = actor_services_key_for(&zpr_addr);
        let svc_key = service_key_for("svc:one");

        assert!(!db.exists(&base_key).await.unwrap());
        assert!(!db.exists(&attrs_key).await.unwrap());
        assert!(!db.exists(&services_key).await.unwrap());
        assert!(!db.exists(&svc_key).await.unwrap());

        let nodes = db.smembers(KEY_NODES).await.unwrap();
        assert!(!nodes.contains(&zpr_addr.to_string()));
    }

    #[tokio::test]
    async fn test_list_actors_with_role_filter() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();

        let node_actor =
            make_actor_with_services_defexp(ROLE_NODE, "fd5a:5052::10", &["svc:one"], "node-cn");
        let adapter_actor = make_actor_with_services_defexp(
            ROLE_ADAPTER,
            "fd5a:5052::20",
            &["svc:two"],
            "adapter-cn",
        );

        repo.add_actor(&node_actor, &Default::default(), &Default::default())
            .await
            .unwrap();
        repo.add_actor(&adapter_actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let node_addr: IpAddr = "fd5a:5052::10".parse().unwrap();
        let adapter_addr: IpAddr = "fd5a:5052::20".parse().unwrap();

        let mut all_actors = repo.list_actors(None);
        all_actors.sort();
        assert_eq!(
            all_actors,
            vec![
                (node_addr, Some("node-cn".to_string())),
                (adapter_addr, Some("adapter-cn".to_string())),
            ]
        );

        let node_actors = repo.list_actors(Some(Role::Node));
        assert_eq!(node_actors, vec![(node_addr, Some("node-cn".to_string()))]);

        let adapter_actors = repo.list_actors(Some(Role::Adapter));
        assert_eq!(
            adapter_actors,
            vec![(adapter_addr, Some("adapter-cn".to_string()))]
        );
    }

    /// Startup address reservation walks `list_actors` (vs/src/main.rs
    /// `synchronize_state`), so one actor whose persisted CN attribute is
    /// malformed JSON must not error out the whole listing -- that would leave
    /// every other persisted ZPR address unreserved and re-assignable. The bad
    /// entry stays in the list with its address (the key) and no CN (a display
    /// label). Codex review on zipline#31. The listing is built when the image
    /// loads, so the corrupt record is read by a fresh repo, as after a restart.
    #[tokio::test]
    async fn test_list_actors_survives_malformed_cn_attribute() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();

        repo.add_actor(
            &make_adapter_actor_defexp("fd5a:5052::41", "good-cn"),
            &Default::default(),
            &Default::default(),
        )
        .await
        .unwrap();
        repo.add_actor(
            &make_adapter_actor_defexp("fd5a:5052::42", "bad-cn"),
            &Default::default(),
            &Default::default(),
        )
        .await
        .unwrap();

        // Corrupt one actor's persisted CN attribute JSON in place.
        let bad_addr: IpAddr = "fd5a:5052::42".parse().unwrap();
        db.hset(&attrs_key_for(&bad_addr), key::CN, "{not json")
            .await
            .unwrap();

        let mut actors = ActorRepo::new(db).await.unwrap().list_actors(None);
        actors.sort();

        let good_addr: IpAddr = "fd5a:5052::41".parse().unwrap();
        assert_eq!(
            actors,
            vec![(good_addr, Some("good-cn".to_string())), (bad_addr, None)]
        );
    }

    #[tokio::test]
    async fn test_get_zpr_addr_for_service_returns_addr_and_none() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let actor =
            make_actor_with_services_defexp(ROLE_NODE, "fd5a:5052::30", &["svc:one"], "actor-1");
        let zpr_addr: IpAddr = "fd5a:5052::30".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let found = repo.get_zpr_addr_for_service("svc:one").unwrap();
        assert_eq!(found, Some(zpr_addr));

        let missing = repo.get_zpr_addr_for_service("svc:missing").unwrap();
        assert!(missing.is_none());
    }

    /// Malformed records never abort the load and are never dropped silently
    /// (zl-zipline#347): a `service:` or `host:` entry whose owner is not an
    /// address loads as invalid and reads as a store error, never as absent
    /// (DNS must answer SERVFAIL, not fall through to a hostname). An actor
    /// whose attributes do not decode is still listed by address (startup
    /// address reservation) but reads as `InvalidData`. The others still load.
    #[tokio::test]
    async fn test_load_keeps_malformed_records_as_invalid() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let good = make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::e1", &["web"], "good");
        let bad = make_adapter_actor_defexp("fd5a:5052::e2", "bad");
        for actor in [&good, &bad] {
            repo.add_actor(actor, &no_services(), &Default::default())
                .await
                .unwrap();
        }
        let good_addr: IpAddr = "fd5a:5052::e1".parse().unwrap();
        let bad_addr: IpAddr = "fd5a:5052::e2".parse().unwrap();
        db.hset(&service_key_for("svc:bad"), "zpr_addr", "not-an-ip")
            .await
            .unwrap();
        db.hset(&host_key_for("badhost"), "zpr_addr", "not-an-ip")
            .await
            .unwrap();
        db.hset(&attrs_key_for(&bad_addr), "user.dept", "{not json")
            .await
            .unwrap();

        let loaded = ActorRepo::new(db)
            .await
            .expect("malformed records must not abort the load");

        assert!(matches!(
            loaded.get_zpr_addr_for_service("svc:bad"),
            Err(StoreError::InvalidData(_))
        ));
        assert!(matches!(
            loaded.get_zpr_addr_for_hostname("badhost"),
            Err(StoreError::InvalidData(_))
        ));
        assert_eq!(
            loaded.get_zpr_addr_for_service("web").unwrap(),
            Some(good_addr)
        );
        let names: Vec<String> = loaded.list_services().into_iter().map(|s| s.name).collect();
        assert_eq!(names, vec!["web".to_string()]);
        assert_eq!(
            loaded.get_actor_by_zpr_addr(&good_addr).unwrap().get_cn(),
            Some("good")
        );
        assert!(matches!(
            loaded.get_actor_by_zpr_addr(&bad_addr),
            Err(StoreError::InvalidData(_))
        ));
        let mut listed = loaded.list_actors(None);
        listed.sort();
        assert_eq!(
            listed,
            vec![
                (good_addr, Some("good".to_string())),
                (bad_addr, Some("bad".to_string()))
            ]
        );
    }

    /// A key holding the wrong kind of value (a `WRONGTYPE` reply) is a
    /// malformed record, not a store failure (zl-zipline#347): an actor with
    /// such a key is listed and reads as `InvalidData`, and a `service:` or
    /// `host:` key of the wrong type reads as a store error. The load goes on.
    #[tokio::test]
    async fn test_load_keeps_wrongtype_keys_as_invalid() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let good = make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::e5", &["web"], "good");
        let bad = make_adapter_actor_defexp("fd5a:5052::e6", "bad");
        for actor in [&good, &bad] {
            repo.add_actor(actor, &no_services(), &Default::default())
                .await
                .unwrap();
        }
        let good_addr: IpAddr = "fd5a:5052::e5".parse().unwrap();
        let bad_addr: IpAddr = "fd5a:5052::e6".parse().unwrap();
        db.set(&actor_services_key_for(&bad_addr), "not a set")
            .await
            .unwrap();
        db.set(&service_key_for("svc:wrongtype"), "not a hash")
            .await
            .unwrap();
        db.set(&host_key_for("wrongtype"), "not a hash")
            .await
            .unwrap();

        let loaded = ActorRepo::new(db)
            .await
            .expect("a WRONGTYPE key must not abort the load");

        assert!(matches!(
            loaded.get_actor_by_zpr_addr(&bad_addr),
            Err(StoreError::InvalidData(_))
        ));
        assert!(matches!(
            loaded.get_zpr_addr_for_service("svc:wrongtype"),
            Err(StoreError::InvalidData(_))
        ));
        assert!(matches!(
            loaded.get_zpr_addr_for_hostname("wrongtype"),
            Err(StoreError::InvalidData(_))
        ));
        assert_eq!(
            loaded.get_zpr_addr_for_service("web").unwrap(),
            Some(good_addr)
        );
        let mut listed = loaded.list_actors(None);
        listed.sort();
        assert_eq!(
            listed,
            vec![
                (good_addr, Some("good".to_string())),
                (bad_addr, Some("bad".to_string()))
            ]
        );
    }

    /// A role set (`nodes`, `adapters`) of the wrong type fails the load,
    /// even when no actor's role lookup reaches it: every write rewrites both
    /// sets, and a MULTI/EXEC applies the rest of its commands around one that
    /// fails, so such a write would report an error after it had committed
    /// (codex review, zl-zipline#327).
    #[tokio::test]
    async fn test_malformed_role_set_fails_the_load() {
        for role_set in [KEY_NODES, KEY_ADAPTERS] {
            let db = Arc::new(FakeDb::new());
            db.set(role_set, "not a set").await.unwrap();
            assert!(
                ActorRepo::new(db).await.is_err(),
                "{role_set} of the wrong type"
            );
        }
    }

    /// A transport error while loading fails the load (zl-zipline#347): an
    /// image that silently missed records would read them as absent.
    #[tokio::test]
    async fn test_transport_error_fails_the_load() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        repo.add_actor(
            &make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::e7", &["web"], "a"),
            &no_services(),
            &Default::default(),
        )
        .await
        .unwrap();

        db.set_scan_fault(FaultMode::Reject);
        assert!(ActorRepo::new(db.clone()).await.is_err(), "a failed SCAN");
        db.set_scan_fault(FaultMode::None);

        db.set_exists_fault(FaultMode::Reject);
        assert!(
            ActorRepo::new(db.clone()).await.is_err(),
            "a failed actor read"
        );
        db.set_exists_fault(FaultMode::None);

        db.set_key_fault("service:", FaultMode::Reject);
        assert!(
            ActorRepo::new(db.clone()).await.is_err(),
            "a failed owner read"
        );
        db.set_key_fault("service:", FaultMode::None);

        assert!(ActorRepo::new(db).await.is_ok());
    }

    /// Reads are served from the image, not from ValKey (zl-zipline#347): a
    /// change made to the store behind the repo's back is not seen by it, and
    /// a fresh repo over the same store loads the new value.
    #[tokio::test]
    async fn test_reads_come_from_memory() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor = make_actor_with_hostnames("fd5a:5052::e3", "mem-cn", &["memhost"]);
        let addr: IpAddr = "fd5a:5052::e3".parse().unwrap();
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        let other: IpAddr = "fd5a:5052::e4".parse().unwrap();

        db.hset(&host_key_for("memhost"), "zpr_addr", &other.to_string())
            .await
            .unwrap();
        db.hset(&service_key_for("sneaky"), "zpr_addr", &other.to_string())
            .await
            .unwrap();
        db.del(&actor_key_for(&addr)).await.unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("memhost").unwrap(),
            Some(addr)
        );
        assert_eq!(repo.get_zpr_addr_for_service("sneaky").unwrap(), None);
        assert!(repo.get_actor_by_zpr_addr(&addr).is_ok());

        let fresh = ActorRepo::new(db).await.unwrap();
        assert_eq!(
            fresh.get_zpr_addr_for_hostname("memhost").unwrap(),
            Some(other)
        );
        assert_eq!(
            fresh.get_zpr_addr_for_service("sneaky").unwrap(),
            Some(other)
        );
        assert!(matches!(
            fresh.get_actor_by_zpr_addr(&addr),
            Err(StoreError::NotFound(_))
        ));
    }

    /// Load round trip (zl-zipline#347): a repo built over a store another repo
    /// populated reproduces every read, including shared services, held and
    /// lost hostnames, conflicts, roles and an A2A key.
    #[tokio::test]
    async fn test_load_round_trip_reproduces_every_read() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let counters = Counters::default();
        let node =
            make_actor_with_services_defexp(ROLE_NODE, "fd5a:5052::f1", &["web", "api"], "node");
        let mut adapter = make_actor_for_pubkey_test(
            "fd5a:5052::f2",
            "keyed",
            Some("ZprKF01:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        );
        adapter
            .add_attribute(Attribute::builder(ATTR_DEVICE_HOSTNAME).values(&["h1", "web"]))
            .unwrap();
        let rival = make_actor_with_hostnames("fd5a:5052::f3", "rival", &["h1", "h2"]);
        let policy_services: HashSet<String> = ["web".to_string()].into_iter().collect();
        for actor in [&node, &adapter, &rival] {
            repo.add_actor(actor, &policy_services, &counters)
                .await
                .unwrap();
        }

        let loaded = ActorRepo::new(db).await.unwrap();

        assert_eq!(loaded.snapshot(), repo.snapshot());
        // And through the read methods, for the record.
        let adapter_addr: IpAddr = "fd5a:5052::f2".parse().unwrap();
        let rival_addr: IpAddr = "fd5a:5052::f3".parse().unwrap();
        assert_eq!(
            loaded.get_zpr_addr_for_hostname("h1").unwrap(),
            Some(adapter_addr)
        );
        assert_eq!(
            loaded.get_zpr_addr_for_hostname("h2").unwrap(),
            Some(rival_addr)
        );
        assert_eq!(
            loaded.get_hostname_conflicts(&rival_addr),
            vec!["h1".to_string()]
        );
        assert_eq!(
            loaded.get_hostname_conflicts(&adapter_addr),
            vec!["web".to_string()]
        );
        assert_eq!(
            loaded
                .get_a2a_dh_pubkey_by_zpr_addr(&adapter_addr)
                .unwrap()
                .expect("the adapter's key loads")
                .public_key,
            (0..32u8).collect::<Vec<u8>>()
        );
        assert_eq!(
            loaded.get_actor_by_zpr_addr(&adapter_addr).unwrap(),
            adapter
        );
        assert_eq!(loaded.list_actors(Some(Role::Node)).len(), 1);
        assert_eq!(loaded.list_actors(Some(Role::Adapter)).len(), 2);
    }

    /// The write paths the atomic-write tests below drive, each as one call
    /// on a store holding `fd5a:5052::f4` with `web` and hostname `h1`
    /// (see [seed_for_write]). Each path changes that state, so a test can
    /// tell "applied" from "not applied".
    #[derive(Debug, Clone, Copy)]
    enum WritePath {
        Add,
        AddReplacing,
        Update,
        Remove,
        Reconcile,
    }

    const WRITE_PATHS: [WritePath; 5] = [
        WritePath::Add,
        WritePath::AddReplacing,
        WritePath::Update,
        WritePath::Remove,
        WritePath::Reconcile,
    ];

    /// A store with one adapter at `fd5a:5052::f4` advertising `web` and
    /// holding hostname `h1`.
    async fn seed_for_write(db: &Arc<FakeDb>) -> ActorRepo {
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let mut actor =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::f4", &["web"], "seed");
        actor
            .add_attribute(Attribute::builder(ATTR_DEVICE_HOSTNAME).values(&["h1"]))
            .unwrap();
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        repo
    }

    /// Run one write of `path` against a store from [seed_for_write].
    async fn run_write(repo: &ActorRepo, path: WritePath) -> Result<(), StoreError> {
        let seeded: IpAddr = "fd5a:5052::f4".parse().unwrap();
        let mut changed =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::f4", &["api"], "seed");
        changed
            .add_attribute(Attribute::builder(ATTR_DEVICE_HOSTNAME).values(&["h2"]))
            .unwrap();
        match path {
            WritePath::Add => {
                let newcomer = make_actor_with_hostnames("fd5a:5052::f5", "new", &["h3"]);
                repo.add_actor(&newcomer, &no_services(), &Default::default())
                    .await
            }
            WritePath::AddReplacing => {
                repo.add_actor_replacing(&changed, &no_services(), &Default::default())
                    .await
            }
            WritePath::Update => {
                repo.update_actor(&changed, &no_services(), &Default::default())
                    .await
            }
            WritePath::Remove => repo.rm_actor_by_zpr_addr(&seeded, |_| {}).await,
            // `h1` becomes a policy service name, which evicts the claim.
            WritePath::Reconcile => {
                let policy: HashSet<String> = ["h1".to_string()].into_iter().collect();
                repo.reconcile_hostname_claims(&policy, &Default::default())
                    .await
            }
        }
    }

    /// zl-zipline#327: every actor write is one MULTI/EXEC. A rejected
    /// transaction changes nothing, in ValKey or in memory, so there is
    /// nothing to roll back.
    #[tokio::test]
    async fn test_rejected_write_changes_nothing() {
        for path in WRITE_PATHS {
            let db = Arc::new(FakeDb::new());
            let repo = seed_for_write(&db).await;
            let before = repo.snapshot();

            db.set_key_fault("actor:", FaultMode::Reject);
            let result = run_write(&repo, path).await;
            db.set_key_fault("actor:", FaultMode::None);

            assert!(
                result.is_err(),
                "{path:?}: the rejected commit fails the write"
            );
            assert_eq!(repo.snapshot(), before, "{path:?}: memory unchanged");
            assert_eq!(
                ActorRepo::new(db).await.unwrap().snapshot(),
                before,
                "{path:?}: ValKey unchanged"
            );
        }
    }

    /// zl-zipline#327, lost reply: the transaction applies but its reply is
    /// lost. ValKey holds the new state, memory the old, and the caller gets
    /// an error. The next write of the actor is planned from memory and
    /// overwrites its keys, so the two stores converge.
    #[tokio::test]
    async fn test_lost_reply_leaves_memory_old_and_next_write_converges() {
        for path in WRITE_PATHS {
            let db = Arc::new(FakeDb::new());
            let repo = seed_for_write(&db).await;
            let before = repo.snapshot();

            db.set_key_fault("actor:", FaultMode::ApplyThenError);
            let result = run_write(&repo, path).await;
            db.set_key_fault("actor:", FaultMode::None);

            assert!(result.is_err(), "{path:?}: the lost reply fails the write");
            assert_eq!(
                repo.snapshot(),
                before,
                "{path:?}: memory keeps the old state"
            );
            assert_ne!(
                ActorRepo::new(db.clone()).await.unwrap().snapshot(),
                before,
                "{path:?}: ValKey holds the new state"
            );

            run_write(&repo, path).await.unwrap();
            assert_eq!(
                repo.snapshot(),
                ActorRepo::new(db).await.unwrap().snapshot(),
                "{path:?}: the next write converges"
            );
        }
    }

    /// zl-zipline#327, lost reply followed by a different write: the lost
    /// update claimed `h2` and `api`, which memory never learned. The next
    /// write, here the actor's removal, also repairs every key the uncertain
    /// commit touched, so no orphaned claim is left in ValKey.
    #[tokio::test]
    async fn test_next_write_repairs_keys_of_a_lost_reply() {
        let db = Arc::new(FakeDb::new());
        let repo = seed_for_write(&db).await;
        let seeded: IpAddr = "fd5a:5052::f4".parse().unwrap();

        db.set_key_fault("actor:", FaultMode::ApplyThenError);
        assert!(run_write(&repo, WritePath::Update).await.is_err());
        db.set_key_fault("actor:", FaultMode::None);
        repo.rm_actor_by_zpr_addr(&seeded, |_| {}).await.unwrap();

        assert!(!db.exists(&host_key_for("h2")).await.unwrap());
        assert!(!db.exists(&service_key_for("api")).await.unwrap());
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
    }

    /// As above, when the next write is of another actor: a lost add leaves an
    /// actor in ValKey that memory does not have, and any next write removes it.
    #[tokio::test]
    async fn test_any_next_write_repairs_a_lost_add() {
        let db = Arc::new(FakeDb::new());
        let repo = seed_for_write(&db).await;

        db.set_key_fault("actor:", FaultMode::ApplyThenError);
        assert!(run_write(&repo, WritePath::Add).await.is_err());
        db.set_key_fault("actor:", FaultMode::None);
        run_write(&repo, WritePath::Update).await.unwrap();

        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
    }

    /// zl-zipline#327: a write runs detached from its caller. Dropping the
    /// caller's future once the write has started (a cancelled RPC) does not
    /// stop it between ValKey and memory: it lands in both, and [ActorReader::settle]
    /// returns only once it has.
    #[tokio::test]
    async fn test_cancelled_write_still_lands_in_both_stores() {
        for path in WRITE_PATHS {
            let db = Arc::new(FakeDb::new());
            let repo = seed_for_write(&db).await;
            let before = repo.snapshot();

            poll_once_and_drop(run_write(&repo, path)).await;
            repo.settle().await.unwrap();

            assert_ne!(
                repo.snapshot(),
                before,
                "{path:?}: the cancelled write lands"
            );
            assert_eq!(
                repo.snapshot(),
                ActorRepo::new(db).await.unwrap().snapshot(),
                "{path:?}: memory equals a fresh load"
            );
        }
    }

    /// A write cancelled while it still waits for `backing` (another write is
    /// in flight) has not started: it writes nothing, in either store.
    #[tokio::test]
    async fn test_write_cancelled_before_it_starts_writes_nothing() {
        let db = Arc::new(FakeDb::new());
        let repo = seed_for_write(&db).await;
        let before = repo.snapshot();
        {
            let _in_flight = repo.reader.inner.backing.lock().await;
            poll_once_and_drop(run_write(&repo, WritePath::Update)).await;
        }
        repo.settle().await.unwrap();
        assert_eq!(repo.snapshot(), before);
        assert_eq!(ActorRepo::new(db).await.unwrap().snapshot(), before);
    }

    /// `settle` waits for a write in flight, and only for that.
    #[tokio::test]
    async fn test_settle_waits_for_a_write_in_flight() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        repo.settle().await.unwrap();
        let in_flight = repo.reader.inner.backing.lock().await;
        let reader = repo.reader();
        let settle = tokio::spawn(async move { reader.settle().await });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        assert!(
            !settle.is_finished(),
            "settle waits for the write in flight"
        );
        drop(in_flight);
        settle.await.unwrap().unwrap();
    }

    /// zl-zipline#327: after a lost reply ValKey may be
    /// ahead of memory. `settle` re-commits the unsure keys from memory, so a
    /// restart then loads the state memory holds.
    #[tokio::test]
    async fn test_settle_repairs_keys_of_a_lost_reply() {
        for path in WRITE_PATHS {
            let db = Arc::new(FakeDb::new());
            let repo = seed_for_write(&db).await;
            let before = repo.snapshot();

            db.set_key_fault("actor:", FaultMode::ApplyThenError);
            assert!(run_write(&repo, path).await.is_err());
            db.set_key_fault("actor:", FaultMode::None);
            repo.settle().await.unwrap();

            assert_eq!(repo.snapshot(), before, "{path:?}: memory unchanged");
            assert_eq!(
                ActorRepo::new(db).await.unwrap().snapshot(),
                before,
                "{path:?}: ValKey repaired to memory"
            );
        }
    }

    /// If the repair commit of `settle` fails too, `settle` reports it and the
    /// keys stay unsure, so a later `settle` still repairs them.
    #[tokio::test]
    async fn test_settle_reports_a_failed_repair() {
        let db = Arc::new(FakeDb::new());
        let repo = seed_for_write(&db).await;
        let before = repo.snapshot();

        db.set_key_fault("actor:", FaultMode::ApplyThenError);
        assert!(run_write(&repo, WritePath::Update).await.is_err());
        db.set_key_fault("actor:", FaultMode::Reject);
        assert!(
            repo.settle().await.is_err(),
            "the failed repair is reported"
        );
        db.set_key_fault("actor:", FaultMode::None);

        repo.settle().await.unwrap();
        assert_eq!(ActorRepo::new(db).await.unwrap().snapshot(), before);
    }

    /// zl-zipline#327: the post-commit step of a write runs
    /// in the write task once the commit was tried, and is told whether it
    /// committed.
    #[tokio::test]
    async fn test_post_commit_step_sees_the_outcome() {
        let db = Arc::new(FakeDb::new());
        let repo = seed_for_write(&db).await;
        let seeded: IpAddr = "fd5a:5052::f4".parse().unwrap();
        let actor = repo.get_actor_by_zpr_addr(&seeded).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();

        let step = {
            let tx = tx.clone();
            move |committed| tx.send(committed).unwrap()
        };
        repo.update_actor_then(&actor, &no_services(), &Default::default(), step)
            .await
            .unwrap();
        assert_eq!(rx.try_recv(), Ok(true));

        db.set_key_fault("actor:", FaultMode::Reject);
        let step = move |committed| tx.send(committed).unwrap();
        assert!(repo.rm_actor_by_zpr_addr(&seeded, step).await.is_err());
        db.set_key_fault("actor:", FaultMode::None);
        assert_eq!(rx.try_recv(), Ok(false));
    }

    /// The post-commit step runs even when the caller is cancelled once the
    /// write has started: it belongs to the write, not to the caller.
    #[tokio::test]
    async fn test_post_commit_step_runs_for_a_cancelled_caller() {
        let db = Arc::new(FakeDb::new());
        let repo = seed_for_write(&db).await;
        let seeded: IpAddr = "fd5a:5052::f4".parse().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();

        let step = move |committed| tx.send(committed).unwrap();
        poll_once_and_drop(repo.rm_actor_by_zpr_addr(&seeded, step)).await;
        repo.settle().await.unwrap();
        assert_eq!(rx.try_recv(), Ok(true));
    }

    /// Poll `write` once and drop it, as a cancelled RPC drops its future.
    async fn poll_once_and_drop(write: impl std::future::Future) {
        tokio::pin!(write);
        tokio::select! {
            biased;
            _ = &mut write => {}
            _ = std::future::ready(()) => {}
        }
    }

    /// zl-zipline#327: claims are decided from memory under `backing`, so of
    /// two concurrent claims of one hostname exactly one wins; the other
    /// records the name in its `hostname_conflicts`.
    #[tokio::test]
    async fn test_concurrent_hostname_claims_have_one_owner() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let a = make_actor_with_hostnames("fd5a:5052::c1", "a", &["shared"]);
        let b = make_actor_with_hostnames("fd5a:5052::c2", "b", &["shared"]);
        let a_addr: IpAddr = "fd5a:5052::c1".parse().unwrap();
        let b_addr: IpAddr = "fd5a:5052::c2".parse().unwrap();

        let (policy, counters) = (no_services(), Counters::default());
        let (ra, rb) = tokio::join!(
            repo.add_actor(&a, &policy, &counters),
            repo.add_actor(&b, &policy, &counters)
        );
        ra.unwrap();
        rb.unwrap();

        let owner = repo.get_zpr_addr_for_hostname("shared").unwrap().unwrap();
        let loser = if owner == a_addr { b_addr } else { a_addr };
        assert!(owner == a_addr || owner == b_addr);
        assert_eq!(
            repo.get_hostname_conflicts(&loser),
            vec!["shared".to_string()]
        );
        assert!(repo.get_hostname_conflicts(&owner).is_empty());
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
    }

    /// zl-zipline#327 (PR #33 P2 restated): of two concurrent adds at one
    /// address exactly one succeeds; the other gets `AddressOccupied` and
    /// leaves the winner's record alone.
    #[tokio::test]
    async fn test_concurrent_adds_at_one_address_one_occupied() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let a = make_adapter_actor_defexp("fd5a:5052::c3", "a");
        let b = make_adapter_actor_defexp("fd5a:5052::c3", "b");

        let (policy, counters) = (no_services(), Counters::default());
        let (ra, rb) = tokio::join!(
            repo.add_actor(&a, &policy, &counters),
            repo.add_actor(&b, &policy, &counters)
        );
        let occupied = [&ra, &rb]
            .iter()
            .filter(|r| matches!(r, Err(StoreError::AddressOccupied(_))))
            .count();
        assert_eq!(occupied, 1, "got {ra:?} and {rb:?}");
        assert!(ra.is_ok() || rb.is_ok());
        let addr: IpAddr = "fd5a:5052::c3".parse().unwrap();
        let winner = if ra.is_ok() { "a" } else { "b" };
        assert_eq!(
            repo.get_actor_by_zpr_addr(&addr).unwrap().get_cn(),
            Some(winner)
        );
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
    }

    /// Invalid entries (zl-zipline#327, planner gate g379): a malformed
    /// `service:` or `host:` entry is held by no actor. A write never claims,
    /// releases or promotes over it, so the name stays blocked (a lookup is a
    /// store error) until an operator repairs the entry. A hostname refused
    /// this way is recorded as a conflict.
    #[tokio::test]
    async fn test_write_never_claims_over_an_invalid_owner_entry() {
        let db = Arc::new(FakeDb::new());
        db.hset(&service_key_for("web"), "zpr_addr", "not-an-ip")
            .await
            .unwrap();
        db.hset(&host_key_for("h1"), "zpr_addr", "not-an-ip")
            .await
            .unwrap();
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let mut actor =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::c4", &["web"], "c4");
        actor
            .add_attribute(Attribute::builder(ATTR_DEVICE_HOSTNAME).values(&["h1"]))
            .unwrap();
        let addr: IpAddr = "fd5a:5052::c4".parse().unwrap();

        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        repo.update_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        repo.rm_actor_by_zpr_addr(&addr, |_| {}).await.unwrap();

        let fresh = ActorRepo::new(db.clone()).await.unwrap();
        for store in [&repo, &fresh] {
            assert!(matches!(
                store.get_zpr_addr_for_service("web"),
                Err(StoreError::InvalidData(_))
            ));
            assert!(matches!(
                store.get_zpr_addr_for_hostname("h1"),
                Err(StoreError::InvalidData(_))
            ));
        }
        assert_eq!(
            db.hget(&service_key_for("web"), "zpr_addr").await.unwrap(),
            Some("not-an-ip".to_string())
        );
    }

    /// A write never rewrites an actor record it could not decode
    /// (zl-zipline#327, planner gate g379): an update of it is refused with
    /// `InvalidData` and leaves both stores alone.
    #[tokio::test]
    async fn test_update_refuses_an_undecodable_actor() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor = make_adapter_actor_defexp("fd5a:5052::c5", "c5");
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        let addr: IpAddr = "fd5a:5052::c5".parse().unwrap();
        db.hset(&attrs_key_for(&addr), "user.dept", "{not json")
            .await
            .unwrap();
        repo.reload().await.unwrap();
        let before = repo.snapshot();

        let result = repo
            .update_actor(&actor, &no_services(), &Default::default())
            .await;

        assert!(
            matches!(result, Err(StoreError::InvalidData(_))),
            "{result:?}"
        );
        assert_eq!(repo.snapshot(), before);
        assert_eq!(ActorRepo::new(db).await.unwrap().snapshot(), before);
    }

    /// The read-only handle shares the store: it sees a write made through the
    /// read-write handle, without a reload.
    #[tokio::test]
    async fn test_reader_sees_writes_through_repo() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let reader = repo.reader();
        let actor =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::f7", &["web"], "shared");
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        assert_eq!(
            reader.get_zpr_addr_for_service("web").unwrap(),
            Some("fd5a:5052::f7".parse().unwrap())
        );
    }

    #[tokio::test]
    async fn test_get_actor_attrs_returns_only_found() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let actor = make_actor_defexp(&[
            (key::ROLE, ROLE_ADAPTER),
            (key::CN, "actor-attrs"),
            (key::ZPR_ADDR, "fd5a:5052::40"),
        ]);
        let zpr_addr: IpAddr = "fd5a:5052::40".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let attrs = repo
            .get_actor_attrs(&zpr_addr, &[key::CN, "missing.key", key::ROLE])
            .unwrap();

        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs[0].get_key(), key::CN);
        assert_eq!(attrs[0].get_single_value().unwrap(), "actor-attrs");
        assert_eq!(attrs[1].get_key(), key::ROLE);
        assert_eq!(attrs[1].get_single_value().unwrap(), ROLE_ADAPTER);
    }

    /// An actor that never sent a key reads back as absent rather than as an error.
    #[tokio::test]
    async fn test_get_a2a_dh_pubkey_none_when_absent() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let actor = make_actor_for_pubkey_test("fd5a:5052::60", "no-key", None);
        let zpr_addr: IpAddr = "fd5a:5052::60".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let pubkey = repo.get_a2a_dh_pubkey_by_zpr_addr(&zpr_addr).unwrap();
        assert!(pubkey.is_none());
    }

    /// A stored FMT:BASE64 value decodes back to the raw 32 key bytes.
    #[tokio::test]
    async fn test_get_a2a_dh_pubkey_decodes_stored_value() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let actor = make_actor_for_pubkey_test(
            "fd5a:5052::61",
            "keyed",
            Some("ZprKF01:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="),
        );
        let zpr_addr: IpAddr = "fd5a:5052::61".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let pubkey = repo
            .get_a2a_dh_pubkey_by_zpr_addr(&zpr_addr)
            .unwrap()
            .expect("actor has a stored key");
        assert_eq!(pubkey.public_key, (0..32u8).collect::<Vec<u8>>());
    }

    #[tokio::test]
    async fn test_get_a2a_dh_pubkey_rejects_unknown_format() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let actor = make_actor_for_pubkey_test("fd5a:5052::62", "bad-key", Some("ZprKF99:AAEC"));
        let zpr_addr: IpAddr = "fd5a:5052::62".parse().unwrap();

        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let err = repo.get_a2a_dh_pubkey_by_zpr_addr(&zpr_addr).unwrap_err();
        match err {
            StoreError::InvalidData(_) => {}
            other => panic!("unexpected error: {other:?}"),
        }
    }

    fn make_actor_for_pubkey_test(zpr_addr: &str, cn: &str, pubkey_value: Option<&str>) -> Actor {
        let mut attrs = vec![
            (key::ROLE, ROLE_ADAPTER),
            (key::CN, cn),
            (key::ZPR_ADDR, zpr_addr),
        ];
        if let Some(value) = pubkey_value {
            attrs.push((key::A2A_DH_PUBKEY, value));
        }
        make_actor_defexp(&attrs)
    }

    #[tokio::test]
    async fn test_list_services_for_actor_only_returns_actor_services() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();

        let node_actor = make_actor_with_services_defexp(
            ROLE_NODE,
            "fd5a:5052::30",
            &["svc:one", "svc%two"],
            "cn.1",
        );
        let adapter_actor =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::40", &["svc:three"], "cn.2");

        repo.add_actor(&node_actor, &Default::default(), &Default::default())
            .await
            .unwrap();
        repo.add_actor(&adapter_actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let node_addr: IpAddr = "fd5a:5052::30".parse().unwrap();
        let mut node_services = repo.list_services_for_actor(&node_addr);
        node_services.sort();

        assert_eq!(
            node_services,
            vec!["svc%two".to_string(), "svc:one".to_string()]
        );

        let adapter_addr: IpAddr = "fd5a:5052::40".parse().unwrap();
        let mut adapter_services = repo.list_services_for_actor(&adapter_addr);
        adapter_services.sort();

        assert_eq!(adapter_services, vec!["svc:three".to_string()]);
    }

    /// update_actor is authoritative: an attribute dropped from the actor is dropped from
    /// the store, so a later load does not resurrect it. (An attribute refresh can remove
    /// attributes -- e.g. a trusted service no longer vends one.)
    #[tokio::test]
    async fn test_update_actor_drops_removed_attributes() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let mut actor = make_actor_defexp(&[
            (key::ROLE, ROLE_NODE),
            (key::CN, "drop-node"),
            (key::ZPR_ADDR, "fd5a:5052::10"),
            ("user.dept", "sales"),
        ]);
        repo.add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        actor.remove_attribute("user.dept");
        repo.update_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        let addr: IpAddr = "fd5a:5052::10".parse().unwrap();
        let loaded = repo.get_actor_by_zpr_addr(&addr).unwrap();
        assert!(loaded.attrs_iter().all(|a| a.get_key() != "user.dept"));
        // The rest of the actor survived the rewrite.
        assert_eq!(loaded.get_cn(), Some("drop-node"));
    }

    /// zipline#51: two actors may advertise the same service name (the add path
    /// permits it -- the second provider's `hset` simply overwrites
    /// `service:<name>`, last add wins). A re-authentication or timed attribute
    /// refresh of the FIRST actor runs `update_actor`
    /// (actor_attributes.rs:73 -> actor_mgr.rs:156 -> update_actor), which must
    /// not destroy the SECOND actor's live `service:<name>` entry: the refresh
    /// releases only entries the refreshing actor still owns, same owner check
    /// the departure path has always done.
    #[tokio::test]
    async fn test_update_actor_preserves_other_actors_service_entry() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();

        let actor_a =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::a1", &["web"], "actor-a");
        let actor_b =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::b1", &["web"], "actor-b");

        repo.add_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();
        // B's add overwrites `service:web` -- B now owns the live entry.
        repo.add_actor(&actor_b, &Default::default(), &Default::default())
            .await
            .unwrap();

        // A's attribute refresh fires on a timer with A unchanged, still
        // advertising "web".
        repo.update_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();

        let addr_b: IpAddr = "fd5a:5052::b1".parse().unwrap();
        assert_eq!(
            repo.get_zpr_addr_for_service("web").unwrap(),
            Some(addr_b),
            "actor A's refresh must not clobber actor B's live service entry"
        );
    }

    /// The ordinary refresh: a single actor still advertising its service keeps
    /// its own live entry and its services set through `update_actor`.
    #[tokio::test]
    async fn test_update_actor_keeps_own_service_entry() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();

        let actor_a =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::a2", &["web"], "actor-a");
        repo.add_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();
        repo.update_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();

        let addr_a: IpAddr = "fd5a:5052::a2".parse().unwrap();
        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), Some(addr_a));
        let services: HashSet<String> =
            db.smembers(&actor_services_key_for(&addr_a)).await.unwrap();
        assert!(services.contains("web"));
    }

    /// A service the actor stopped advertising is released by the refresh: the
    /// `service:<name>` entry goes away and the name leaves the actor's set.
    #[tokio::test]
    async fn test_update_actor_releases_dropped_service() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();

        let actor_a =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::a3", &["web"], "actor-a");
        repo.add_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();

        // Same actor, no longer advertising "web".
        let addr_a: IpAddr = "fd5a:5052::a3".parse().unwrap();
        let mut refreshed = actor_a;
        refreshed.remove_attribute(key::SERVICES);
        repo.update_actor(&refreshed, &Default::default(), &Default::default())
            .await
            .unwrap();

        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), None);
        let services: HashSet<String> =
            db.smembers(&actor_services_key_for(&addr_a)).await.unwrap();
        assert!(!services.contains("web"));
    }

    /// zipline#51 review (Codex P1 on PR #23): when the owner of a shared
    /// service departs, another live claimant must be promoted. A and B both
    /// advertise "web"; B owns the live entry (last add wins); B disconnects.
    /// The removal releases B's `service:web` entry owner-checked, but with the
    /// refresh no longer clobbering its way to ownership, nothing re-installs
    /// A until A's next timed refresh -- the service resolves to `None` even
    /// though A is connected and advertising it. The departure path must
    /// promote a surviving claimant immediately.
    #[tokio::test]
    async fn test_clean_up_promotes_surviving_claimant() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();

        let actor_a =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::a4", &["web"], "actor-a");
        let actor_b =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::b4", &["web"], "actor-b");

        repo.add_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();
        // B's add overwrites `service:web` -- B owns the live entry.
        repo.add_actor(&actor_b, &Default::default(), &Default::default())
            .await
            .unwrap();

        // B departs.
        let addr_b: IpAddr = "fd5a:5052::b4".parse().unwrap();
        repo.rm_actor_by_zpr_addr(&addr_b, |_| {}).await.unwrap();

        let addr_a: IpAddr = "fd5a:5052::a4".parse().unwrap();
        assert_eq!(
            repo.get_zpr_addr_for_service("web").unwrap(),
            Some(addr_a),
            "owner departure must promote the surviving claimant, not orphan the service"
        );
    }

    /// Same promotion on the refresh path: the OWNER stops advertising a
    /// service another live actor still claims. The refresh releases the
    /// owner's `service:<name>` entry and must hand it to the surviving
    /// claimant rather than leaving the name unresolvable until the
    /// claimant's own next refresh.
    #[tokio::test]
    async fn test_update_actor_drop_promotes_other_claimant() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();

        let actor_b =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::b5", &["web"], "actor-b");
        let actor_a =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::a5", &["web"], "actor-a");

        repo.add_actor(&actor_b, &Default::default(), &Default::default())
            .await
            .unwrap();
        // A added last -- A owns the live entry, B still claims "web" in its set.
        repo.add_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();

        // A's refresh arrives no longer advertising "web".
        let mut refreshed = actor_a;
        refreshed.remove_attribute(key::SERVICES);
        repo.update_actor(&refreshed, &Default::default(), &Default::default())
            .await
            .unwrap();

        let addr_b: IpAddr = "fd5a:5052::b5".parse().unwrap();
        assert_eq!(
            repo.get_zpr_addr_for_service("web").unwrap(),
            Some(addr_b),
            "dropping an owned service must promote the surviving claimant"
        );
    }

    // ------------------------------------------------------------------
    // zipline#29 / zipline#30 (A1 gate): CN-keyed actor-surface defects.
    // A1 pinned these as #[ignore]d failing tests against the CN-keyed code;
    // zipline#31 (A2) re-keys the surface onto the ZPR address and turns them
    // green (F4's assertion is inverted -- it documented the defect).
    // ------------------------------------------------------------------

    /// F1 (zipline#29): a CN-less actor (real OIDC-only connect case) must still be
    /// represented in the actor listing. The pre-A2 `list_actor_cns` HGET'd the `cn`
    /// attribute, warned "missing CN attribute for actor at key = ..." and
    /// `continue`d, so the actor silently vanished from the admin listing even
    /// though it was in the DB and in its role set. Re-keyed onto `list_actors` by
    /// zipline#31 (A2): the actor appears as `(addr, None)`.
    #[tokio::test]
    async fn test_list_actors_includes_cn_less_actor() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();

        let cn_less = make_oidc_only_adapter_defexp("fd5a:5052::71");
        let normal = make_adapter_actor_defexp("fd5a:5052::72", "adapter-with-cn");

        repo.add_actor(&cn_less, &Default::default(), &Default::default())
            .await
            .unwrap();
        repo.add_actor(&normal, &Default::default(), &Default::default())
            .await
            .unwrap();

        // Both connected actors must be represented -- the CN-less one must not be
        // skipped; it is listed by its address with no CN label.
        let mut actors = repo.list_actors(None);
        actors.sort();
        assert_eq!(
            actors,
            vec![
                ("fd5a:5052::71".parse().unwrap(), None),
                (
                    "fd5a:5052::72".parse().unwrap(),
                    Some("adapter-with-cn".to_string())
                ),
            ],
            "CN-less actor must appear as (addr, None)"
        );
    }

    /// F3 (zipline#29): two actors at different addresses sharing one CN must remain
    /// distinct, and BOTH must stay resolvable. Pre-A2 the CN-keyed `cn_idx` was a
    /// single-slot `DashMap<String, IpAddr>` written with `insert`, so the second
    /// connect overwrote the first, and `clean_up` removed the CN entry
    /// unconditionally, so either actor's disconnect orphaned the survivor.
    ///
    /// Re-keyed by zipline#31 (A2): the ZPR address identifies the actor, so the
    /// two same-CN actors are two `list_actors` entries, each resolving through
    /// `get_actor_by_zpr_addr`, and whichever colliding actor disconnects, the
    /// OTHER remains fully resolvable. Scenario 1 removes the later writer,
    /// scenario 2 the earlier writer.
    #[tokio::test]
    async fn test_shared_cn_actors_remain_distinct() {
        let addr_a: IpAddr = "fd5a:5052::81".parse().unwrap();
        let addr_b: IpAddr = "fd5a:5052::82".parse().unwrap();

        // --- Scenario 1: later writer (actor_b) disconnects; actor_a must survive.
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let actor_a = make_adapter_actor_defexp("fd5a:5052::81", "shared-cn");
        let actor_b = make_adapter_actor_defexp("fd5a:5052::82", "shared-cn");
        repo.add_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();
        repo.add_actor(&actor_b, &Default::default(), &Default::default())
            .await
            .unwrap();

        // Both actors are connected: two distinct entries carrying the shared CN,
        // each reachable by its own address.
        let mut actors = repo.list_actors(None);
        actors.sort();
        assert_eq!(
            actors,
            vec![
                (addr_a, Some("shared-cn".to_string())),
                (addr_b, Some("shared-cn".to_string())),
            ],
            "expected two distinct entries for the shared CN"
        );
        for addr in [&addr_a, &addr_b] {
            let loaded = repo.get_actor_by_zpr_addr(addr).unwrap();
            assert_eq!(loaded.get_cn(), Some("shared-cn"));
            assert_eq!(loaded.get_zpr_addr(), Some(addr));
        }

        repo.rm_actor_by_zpr_addr(&addr_b, |_| {}).await.unwrap();
        let survivor = repo
            .get_actor_by_zpr_addr(&addr_a)
            .expect("actor_a must stay resolvable after the colliding actor_b disconnected");
        assert_eq!(*survivor.get_zpr_addr().unwrap(), addr_a);
        assert_eq!(
            repo.list_actors(None),
            vec![(addr_a, Some("shared-cn".to_string()))],
            "only the survivor may remain listed"
        );

        // --- Scenario 2: earlier writer (actor_a) disconnects; actor_b must survive.
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let actor_a = make_adapter_actor_defexp("fd5a:5052::81", "shared-cn");
        let actor_b = make_adapter_actor_defexp("fd5a:5052::82", "shared-cn");
        repo.add_actor(&actor_a, &Default::default(), &Default::default())
            .await
            .unwrap();
        repo.add_actor(&actor_b, &Default::default(), &Default::default())
            .await
            .unwrap();

        repo.rm_actor_by_zpr_addr(&addr_a, |_| {}).await.unwrap();
        let survivor = repo
            .get_actor_by_zpr_addr(&addr_b)
            .expect("actor_b must stay resolvable after the colliding actor_a disconnected");
        assert_eq!(*survivor.get_zpr_addr().unwrap(), addr_b);
        assert_eq!(
            repo.list_actors(None),
            vec![(addr_b, Some("shared-cn".to_string()))],
            "only the survivor may remain listed"
        );
    }

    /// F4 (zipline#29): a fresh `ActorRepo` over an already-populated
    /// `Arc<dyn DbConnection>` (what a VS restart against persisted state produces)
    /// must be able to fetch every actor it lists. Pre-A2 an in-process `cn_idx`
    /// was populated only by `add_actor` and never rebuilt from the backing store,
    /// so a fresh repo LISTED the actor but 404'd its CN lookup. zipline#31 (A2)
    /// deleted that index. zl-zipline#347 brings an in-memory image back, but
    /// loads all of it from the store in `ActorRepo::new`, which this pins.
    ///
    /// (Inverts A1's `test_fresh_repo_forgets_cn_index_documents_defect`, which
    /// deliberately asserted the broken behaviour so it could not regress silently.)
    #[tokio::test]
    async fn test_fresh_repo_resolves_persisted_actor() {
        let db: Arc<FakeDb> = Arc::new(FakeDb::new());

        // Repo #1 populates the store.
        let repo1 = ActorRepo::new(db.clone()).await.unwrap();
        let actor = make_adapter_actor_defexp("fd5a:5052::91", "persisted-cn");
        repo1
            .add_actor(&actor, &Default::default(), &Default::default())
            .await
            .unwrap();

        // Repo #2 over the SAME backing store: an ActorRepo that never saw
        // add_actor for this actor -- the restart-against-persisted-state case.
        let repo2 = ActorRepo::new(db).await.unwrap();

        // The actor is visible to the lister...
        let addr: IpAddr = "fd5a:5052::91".parse().unwrap();
        let actors = repo2.list_actors(None);
        assert_eq!(actors, vec![(addr, Some("persisted-cn".to_string()))]);

        // ...and every listed actor is fetchable: the image was loaded whole.
        for (listed_addr, _cn) in &actors {
            let loaded = repo2
                .get_actor_by_zpr_addr(listed_addr)
                .expect("a fresh repo must fetch every actor it lists");
            assert_eq!(loaded.get_zpr_addr(), Some(listed_addr));
        }
    }

    // ------------------------------------------------------------------
    // zipline#53: `device.hostname` -> `host:<NAME>` claim index.
    // ------------------------------------------------------------------

    /// Build an adapter actor at `zpr_addr` carrying a multi-valued
    /// `device.hostname` attribute with the given values.
    fn make_actor_with_hostnames(zpr_addr: &str, cn: &str, hostnames: &[&str]) -> Actor {
        let mut actor = make_adapter_actor_defexp(zpr_addr, cn);
        actor
            .add_attribute(Attribute::builder(ATTR_DEVICE_HOSTNAME).values(hostnames))
            .unwrap();
        actor
    }

    fn no_services() -> HashSet<String> {
        HashSet::new()
    }

    /// Contract 1 (zipline#53): every value of the multi-valued attribute is
    /// claimed — both names resolve to the actor's address, and
    /// `list_hostnames_for_actor` returns both.
    #[tokio::test]
    async fn test_hostname_multi_value_claim() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let counters = Counters::default();
        let actor =
            make_actor_with_hostnames("fd5a:5052::c1", "host-cn-1", &["somename", "m-7f3a2b"]);
        let addr: IpAddr = "fd5a:5052::c1".parse().unwrap();

        repo.add_actor(&actor, &no_services(), &counters)
            .await
            .unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("somename").unwrap(),
            Some(addr)
        );
        assert_eq!(
            repo.get_zpr_addr_for_hostname("m-7f3a2b").unwrap(),
            Some(addr)
        );
        let mut names = repo.list_hostnames_for_actor(&addr);
        names.sort();
        assert_eq!(names, vec!["m-7f3a2b".to_string(), "somename".to_string()]);
    }

    /// Contract 2 (zipline#53): first claim wins, PER VALUE. A second actor
    /// claiming `["somename", "other"]` loses `somename` to the first actor
    /// but still claims `other` — losing one value never costs the others.
    /// The rejection is counted and recorded in the loser's
    /// `hostname_conflicts` field (display data for #54).
    #[tokio::test]
    async fn test_hostname_first_claim_wins_per_value() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let counters = Counters::default();
        let actor_1 = make_actor_with_hostnames("fd5a:5052::c2", "host-cn-1", &["somename"]);
        let actor_2 =
            make_actor_with_hostnames("fd5a:5052::c3", "host-cn-2", &["somename", "other"]);
        let addr_1: IpAddr = "fd5a:5052::c2".parse().unwrap();
        let addr_2: IpAddr = "fd5a:5052::c3".parse().unwrap();

        repo.add_actor(&actor_1, &no_services(), &counters)
            .await
            .unwrap();
        repo.add_actor(&actor_2, &no_services(), &counters)
            .await
            .unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("somename").unwrap(),
            Some(addr_1),
            "first claim must win: somename stays with actor 1"
        );
        assert_eq!(
            repo.get_zpr_addr_for_hostname("other").unwrap(),
            Some(addr_2),
            "losing somename must not cost actor 2 its other claim"
        );
        assert_eq!(
            counters.counters[CounterType::HostnameClaimRejected].get_count(),
            1
        );
        // The losing name is recorded in actor 2's hostname_conflicts (JSON).
        let conflicts_json: Option<String> = db
            .hget(&actor_key_for(&addr_2), "hostname_conflicts")
            .await
            .unwrap();
        let conflicts: Vec<String> =
            serde_json::from_str(&conflicts_json.expect("hostname_conflicts field")).unwrap();
        assert_eq!(conflicts, vec!["somename".to_string()]);
    }

    /// Contract 3 (zipline#53): idempotence. `update_actor` on the holder must
    /// keep both claims — the claim test is "unset, or already mine", so
    /// re-auth and attribute refresh do not self-collide.
    #[tokio::test]
    async fn test_hostname_update_actor_idempotent() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let counters = Counters::default();
        let actor =
            make_actor_with_hostnames("fd5a:5052::c4", "host-cn-1", &["somename", "m-7f3a2b"]);
        let addr: IpAddr = "fd5a:5052::c4".parse().unwrap();

        repo.add_actor(&actor, &no_services(), &counters)
            .await
            .unwrap();
        repo.update_actor(&actor, &no_services(), &counters)
            .await
            .unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("somename").unwrap(),
            Some(addr)
        );
        assert_eq!(
            repo.get_zpr_addr_for_hostname("m-7f3a2b").unwrap(),
            Some(addr)
        );
        assert_eq!(
            counters.counters[CounterType::HostnameClaimRejected].get_count(),
            0,
            "re-claiming a name the actor already holds is not a rejection"
        );
    }

    /// Contract 4 (zipline#53): release on disconnect. When the holder is
    /// removed, its names are freed — and the previous loser does NOT inherit
    /// them automatically (no re-claim on release; the loser re-claims on its
    /// next normal attribute refresh).
    #[tokio::test]
    async fn test_hostname_release_on_disconnect_no_auto_reclaim() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let counters = Counters::default();
        let holder = make_actor_with_hostnames("fd5a:5052::c5", "holder", &["somename"]);
        let loser = make_actor_with_hostnames("fd5a:5052::c6", "loser", &["somename"]);
        let holder_addr: IpAddr = "fd5a:5052::c5".parse().unwrap();

        repo.add_actor(&holder, &no_services(), &counters)
            .await
            .unwrap();
        repo.add_actor(&loser, &no_services(), &counters)
            .await
            .unwrap();

        repo.rm_actor_by_zpr_addr(&holder_addr, |_| {})
            .await
            .unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("somename").unwrap(),
            None,
            "release must free the name; the loser does not inherit it automatically"
        );
    }

    /// Contract 5 (zipline#53, zipline#31 regression restated for hostnames):
    /// a NON-holder's disconnect must not destroy the holder's live `host:`
    /// entry — the release is owner-checked, reusing #51's pattern.
    #[tokio::test]
    async fn test_hostname_owner_checked_release() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let counters = Counters::default();
        let holder = make_actor_with_hostnames("fd5a:5052::c7", "holder", &["somename"]);
        let loser = make_actor_with_hostnames("fd5a:5052::c8", "loser", &["somename"]);
        let holder_addr: IpAddr = "fd5a:5052::c7".parse().unwrap();
        let loser_addr: IpAddr = "fd5a:5052::c8".parse().unwrap();

        repo.add_actor(&holder, &no_services(), &counters)
            .await
            .unwrap();
        repo.add_actor(&loser, &no_services(), &counters)
            .await
            .unwrap();

        // The non-holder departs.
        repo.rm_actor_by_zpr_addr(&loser_addr, |_| {})
            .await
            .unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("somename").unwrap(),
            Some(holder_addr),
            "a non-holder's disconnect must not destroy the holder's entry"
        );
    }

    /// Contract 6 (zipline#53): validation. Invalid values are rejected and
    /// never transformed; valid siblings in the same attribute still claim.
    /// Grammar: `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, 1–63 bytes.
    #[tokio::test]
    async fn test_hostname_validation_rejects_invalid_keeps_valid_siblings() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let counters = Counters::default();
        let long_label = "x".repeat(64);
        let invalid = ["Some.Name", long_label.as_str(), "", "_x", "-x", "x-"];
        let mut values: Vec<&str> = invalid.to_vec();
        values.push("valid-name");
        let actor = make_actor_with_hostnames("fd5a:5052::c9", "host-cn-v", &values);
        let addr: IpAddr = "fd5a:5052::c9".parse().unwrap();

        repo.add_actor(&actor, &no_services(), &counters)
            .await
            .unwrap();

        // The valid sibling claimed.
        assert_eq!(
            repo.get_zpr_addr_for_hostname("valid-name").unwrap(),
            Some(addr)
        );
        // No invalid value claimed anything, under its own name or transformed.
        for name in invalid {
            if name.is_empty() {
                continue;
            }
            assert_eq!(
                repo.get_zpr_addr_for_hostname(name).unwrap(),
                None,
                "invalid value {name:?} must not be claimed"
            );
        }
        assert_eq!(
            repo.get_zpr_addr_for_hostname("some.name").unwrap(),
            None,
            "invalid values must never be transformed into valid ones"
        );
        let names = repo.list_hostnames_for_actor(&addr);
        assert_eq!(names, vec!["valid-name".to_string()]);
    }

    /// Contract 7 (zipline#53): policy services win. A value equal to a policy
    /// service name is rejected and counted.
    #[tokio::test]
    async fn test_hostname_policy_service_name_wins() {
        let repo = ActorRepo::new(Arc::new(FakeDb::new())).await.unwrap();
        let counters = Counters::default();
        let actor = make_actor_with_hostnames("fd5a:5052::ca", "host-cn-p", &["web", "ok-name"]);
        let addr: IpAddr = "fd5a:5052::ca".parse().unwrap();
        let policy_services: HashSet<String> = ["web".to_string()].into_iter().collect();

        repo.add_actor(&actor, &policy_services, &counters)
            .await
            .unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("web").unwrap(),
            None,
            "a value equal to a policy service name must be rejected"
        );
        assert_eq!(
            repo.get_zpr_addr_for_hostname("ok-name").unwrap(),
            Some(addr)
        );
        assert_eq!(
            counters.counters[CounterType::HostnameClaimRejected].get_count(),
            1
        );
    }

    /// Contract 8 (zipline#53): the `hset_nx` claim primitive returns `true`
    /// only for the call that set the field. (Redis HSETNX returns the same;
    /// this pins the `FakeDb` mirror of that contract.)
    #[tokio::test]
    async fn test_hset_nx_returns_true_only_for_setting_call() {
        let db = FakeDb::new();
        assert!(
            db.hset_nx("host:x", "zpr_addr", "fd5a:5052::1")
                .await
                .unwrap(),
            "first hset_nx must report it set the field"
        );
        assert!(
            !db.hset_nx("host:x", "zpr_addr", "fd5a:5052::2")
                .await
                .unwrap(),
            "second hset_nx must report the field already existed"
        );
        assert_eq!(
            db.hget("host:x", "zpr_addr").await.unwrap(),
            Some("fd5a:5052::1".to_string()),
            "the losing call must not overwrite the value"
        );
    }

    /// The label validator itself, edge cases pinned.
    #[test]
    fn test_is_valid_hostname_label() {
        assert!(is_valid_hostname_label("a"));
        assert!(is_valid_hostname_label("m-7f3a2b"));
        assert!(is_valid_hostname_label("0name9"));
        assert!(is_valid_hostname_label(&"x".repeat(63)));
        assert!(!is_valid_hostname_label(""));
        assert!(!is_valid_hostname_label(&"x".repeat(64)));
        assert!(!is_valid_hostname_label("Some.Name"));
        assert!(!is_valid_hostname_label("UPPER"));
        assert!(!is_valid_hostname_label("_x"));
        assert!(!is_valid_hostname_label("-x"));
        assert!(!is_valid_hostname_label("x-"));
        assert!(!is_valid_hostname_label("a b"));
    }

    // ------------------------------------------------------------------
    // zipline#53, PR #24 review: reconcile_hostname_claims.
    // ------------------------------------------------------------------

    /// PR #24 review finding 1 (backfill): an actor persisted BEFORE the
    /// `host:<NAME>` index existed has `device.hostname` under
    /// `actor:<ZADDR>:attrs` but no `host:<NAME>` or `actor:<ZADDR>:hostnames`
    /// entries. A reconciliation pass over persisted actors must rebuild both
    /// from the attributes — and running it again must be a no-op (idempotent,
    /// no rejections counted for names the actor already holds).
    #[tokio::test]
    async fn test_reconcile_backfills_missing_host_index() {
        let db: Arc<FakeDb> = Arc::new(FakeDb::new());
        let repo1 = ActorRepo::new(db.clone()).await.unwrap();
        let counters = Counters::default();
        let actor =
            make_actor_with_hostnames("fd5a:5052::d1", "backfill-cn", &["somename", "m-7f3a2b"]);
        let addr: IpAddr = "fd5a:5052::d1".parse().unwrap();
        repo1
            .add_actor(&actor, &no_services(), &counters)
            .await
            .unwrap();

        // Simulate pre-index persisted state: the attrs hash still carries
        // device.hostname, but no host:<NAME> entry or hostnames set exists.
        db.del(&host_key_for("somename")).await.unwrap();
        db.del(&host_key_for("m-7f3a2b")).await.unwrap();
        db.del(&actor_hostnames_key_for(&addr)).await.unwrap();

        // A fresh repo over the same store (the restart case) loads the
        // pre-index state, then reconciles. (repo1's image still has the
        // entries: reads come from memory, and this edit went behind its back.)
        let repo2 = ActorRepo::new(db).await.unwrap();
        assert_eq!(
            repo2.get_zpr_addr_for_hostname("somename").unwrap(),
            None,
            "precondition: the index entry is gone"
        );
        repo2
            .reconcile_hostname_claims(&no_services(), &counters)
            .await
            .unwrap();

        assert_eq!(
            repo2.get_zpr_addr_for_hostname("somename").unwrap(),
            Some(addr),
            "reconcile must rebuild host:<NAME> from persisted attributes"
        );
        assert_eq!(
            repo2.get_zpr_addr_for_hostname("m-7f3a2b").unwrap(),
            Some(addr)
        );
        let mut names = repo2.list_hostnames_for_actor(&addr);
        names.sort();
        assert_eq!(names, vec!["m-7f3a2b".to_string(), "somename".to_string()]);

        // Idempotent: a second pass changes nothing and rejects nothing.
        repo2
            .reconcile_hostname_claims(&no_services(), &counters)
            .await
            .unwrap();
        assert_eq!(
            repo2.get_zpr_addr_for_hostname("somename").unwrap(),
            Some(addr)
        );
        assert_eq!(
            counters.counters[CounterType::HostnameClaimRejected].get_count(),
            0,
            "re-claiming names the actor already holds is not a rejection"
        );
    }

    /// PR #24 review finding 2 (policy services win, retroactively): an actor
    /// holds `host:<name>`; a newly installed policy then introduces a service
    /// with that name. Reconciling against the new service-name set must
    /// release the claim (counted as a rejection, recorded in
    /// `hostname_conflicts`) while leaving the actor's other names held.
    #[tokio::test]
    async fn test_reconcile_evicts_hostname_matching_new_policy_service() {
        let db: Arc<FakeDb> = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db).await.unwrap();
        let counters = Counters::default();
        let actor = make_actor_with_hostnames("fd5a:5052::d2", "evict-cn", &["web", "ok-name"]);
        let addr: IpAddr = "fd5a:5052::d2".parse().unwrap();

        // At claim time nothing collides: both names are held.
        repo.add_actor(&actor, &no_services(), &counters)
            .await
            .unwrap();
        assert_eq!(repo.get_zpr_addr_for_hostname("web").unwrap(), Some(addr));

        // A new policy introduces service "web": reconcile against it.
        let policy_services: HashSet<String> = ["web".to_string()].into_iter().collect();
        repo.reconcile_hostname_claims(&policy_services, &counters)
            .await
            .unwrap();

        assert_eq!(
            repo.get_zpr_addr_for_hostname("web").unwrap(),
            None,
            "a held hostname matching a new policy service must be released"
        );
        assert_eq!(
            repo.get_zpr_addr_for_hostname("ok-name").unwrap(),
            Some(addr),
            "losing one name to policy must not cost the others"
        );
        let names = repo.list_hostnames_for_actor(&addr);
        assert_eq!(names, vec!["ok-name".to_string()]);
        assert_eq!(
            counters.counters[CounterType::HostnameClaimRejected].get_count(),
            1
        );
    }
}
