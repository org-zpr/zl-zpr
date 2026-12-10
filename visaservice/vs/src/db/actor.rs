//! Redis/ValKey operations for actor state.
//!
//! `ActorRepo` is a **write-through store** (org-zpr/zl-zipline#347), modelled
//! on `VisaRepo` (`db/visa.rs`): an in-memory image is authoritative for every
//! read, and ValKey is the persistence backing. At startup [ActorRepo::new]
//! loads the image from ValKey in one pass. Every write runs under one
//! `backing` lock, writes ValKey first, and then brings the image in line.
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
use std::sync::{Arc, RwLock, RwLockReadGuard};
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
    /// Serializes every write. Held across the ValKey I/O so that writes reach
    /// ValKey and then the image in one global order. Readers never take it.
    ///
    /// INVARIANT: every public write takes `backing` before it touches ValKey
    /// or the image.
    backing: Mutex<()>,
    /// The image. A `std::sync::RwLock`, taken briefly and never held across an
    /// `.await` (its guard is `!Send`, so doing so does not compile in a spawned
    /// task).
    image: RwLock<ActorImage>,
}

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

/// The parts of the store an interim write may have changed, collected so the
/// write can reload them afterwards (see [ActorRepo::resync]).
#[derive(Default)]
struct Touched {
    actors: HashSet<IpAddr>,
    services: HashSet<String>,
    hosts: HashSet<String>,
}

impl Touched {
    /// Record the actor at `addr` and every name the image says it holds, so
    /// the reload refreshes those names too.
    fn add_held(&mut self, image: &ActorImage, addr: &IpAddr) {
        self.actors.insert(*addr);
        if let Some(entry) = image.actors.get(addr) {
            self.services.extend(entry.services.iter().cloned());
            self.hosts.extend(entry.hostnames.iter().cloned());
        }
    }

    /// Record the names `actor` asks for, so names the write claims are
    /// reloaded even when the write fails before recording them on the actor.
    fn add_wanted(&mut self, actor: &Actor) {
        self.services
            .extend(actor.services_iter().map(str::to_string));
        if let Some(attr) = actor.get_attribute(ATTR_DEVICE_HOSTNAME) {
            self.hosts.extend(attr.get_value().iter().cloned());
        }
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
    /// held them, written by [ActorRepo::claim_hostnames_for_actor]. Display data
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
                    backing: Mutex::new(()),
                    image: RwLock::new(image),
                }),
            },
        })
    }

    /// A read-only handle on this store.
    pub fn reader(&self) -> ActorReader {
        self.reader.clone()
    }

    /// Replace the whole image with a fresh load from ValKey, as a restart over
    /// the persisted state would. Test-only: lets a test reach an image built
    /// from state that only a store edit can produce (an undecodable record).
    #[cfg(test)]
    pub async fn reload(&self) -> Result<(), StoreError> {
        let _backing = self.reader.inner.backing.lock().await;
        let image = load_image(self.db()).await?;
        *self.image_mut() = image;
        Ok(())
    }

    /// The database handle.
    fn db(&self) -> &Arc<dyn DbConnection> {
        &self.reader.inner.db
    }

    /// Take the image write lock. Never held across an `.await`.
    fn image_mut(&self) -> std::sync::RwLockWriteGuard<'_, ActorImage> {
        self.reader
            .inner
            .image
            .write()
            .expect("actor image lock poisoned")
    }

    /// Record in `touched` what a write on the actor at `addr` may change, so
    /// the reload after it covers every entry the write can reach (see
    /// [Self::resync]): the actor, the names the image says it holds, the
    /// names ValKey's `actor:<ZADDR>:services` and `:hostnames` sets record
    /// for it, and the names `actor` asks for. The write's ValKey sequence
    /// releases and promotes only names in those persisted sets and claims
    /// only names it asks for. The persisted sets are read as well as the
    /// image because after a failed reload they can hold names the image does
    /// not (memory may lag ValKey); reading them is what lets the next write
    /// of the actor converge. The caller holds `backing`.
    ///
    /// ## Errors
    /// A store error reading the persisted sets. The caller has written
    /// nothing yet and returns it.
    async fn add_touched(
        &self,
        touched: &mut Touched,
        addr: &IpAddr,
        actor: Option<&Actor>,
    ) -> Result<(), StoreError> {
        touched.add_held(&self.image(), addr);
        touched
            .services
            .extend(self.db().smembers(&actor_services_key_for(addr)).await?);
        touched
            .hosts
            .extend(self.db().smembers(&actor_hostnames_key_for(addr)).await?);
        if let Some(actor) = actor {
            touched.add_wanted(actor);
        }
        Ok(())
    }

    /// Bring the image in line with ValKey after a write, whether or not the
    /// write succeeded. The caller holds `backing`.
    ///
    /// All or nothing: every touched actor is loaded, then every touched
    /// `service:`/`host:` entry, including the names the loaded actors hold
    /// now. Only if every load succeeds are they applied, under one image
    /// write lock. If any load fails none is applied: the image keeps its
    /// pre-write entries, the failure is logged, and the error is returned.
    /// An entry is never removed from the image because a load failed; callers
    /// read a missing actor as departed, so a drop would not fail closed.
    /// ValKey may then be ahead of memory; memory stays authoritative, and the
    /// next write of that actor reloads its entries and converges.
    ///
    /// INTERIM: the writes still run today's ValKey command sequences, which a
    /// failure can stop part-way, so the image is reloaded rather than planned.
    /// A cancelled write future also stops part-way and skips this reload,
    /// leaving the image at its pre-write entries, the same state as a failed
    /// reload. org-zpr/zl-zipline#327 replaces this with one transaction per
    /// write, planned from the image and committed detached from the caller.
    async fn resync(&self, mut touched: Touched) -> Result<(), StoreError> {
        let loaded = async {
            let db = self.db();
            let mut actors = Vec::new();
            for addr in &touched.actors {
                let entry = load_actor(db, addr).await?;
                if let Some(entry) = &entry {
                    touched.services.extend(entry.services.iter().cloned());
                    touched.hosts.extend(entry.hostnames.iter().cloned());
                }
                actors.push((*addr, entry));
            }
            let mut services = Vec::new();
            for name in &touched.services {
                services.push((name.clone(), load_owner(db, &service_key_for(name)).await?));
            }
            let mut hosts = Vec::new();
            for name in &touched.hosts {
                hosts.push((name.clone(), load_owner(db, &host_key_for(name)).await?));
            }
            Ok::<_, StoreError>((actors, services, hosts))
        }
        .await;
        let (actors, services, hosts) = loaded.inspect_err(|e| {
            error!(target: DB, "actor store reload after a write failed, memory keeps the pre-write entries: actors={:?}: {e}", touched.actors);
        })?;

        let mut image_guard = self.image_mut();
        let image = &mut *image_guard;
        for (addr, entry) in actors {
            match entry {
                Some(entry) => image.actors.insert(addr, entry),
                None => image.actors.remove(&addr),
            };
        }
        for (owners, loaded) in [
            (&mut image.service_owner, services),
            (&mut image.host_owner, hosts),
        ] {
            for (name, owner) in loaded {
                match owner {
                    Some(owner) => owners.insert(name, owner),
                    None => owners.remove(&name),
                };
            }
        }
        Ok(())
    }

    /// Undo all the redis additions performed by `add_actor`.
    async fn clean_up(&self, zpraddr: &IpAddr) -> Result<(), StoreError> {
        let zpraddr_str = zpraddr.to_string();

        let base_key = actor_key_for(&zpraddr);
        let attrs_key = attrs_key_for(&zpraddr);
        let services_key = actor_services_key_for(&zpraddr);

        // Sanity check- remove any existing records for this actor.
        // Including any stale service records.

        let ops = vec![
            DbOp::Del(base_key.clone()),
            DbOp::Del(attrs_key.clone()),
            DbOp::SRem {
                set_key: KEY_NODES.into(),
                member: zpraddr_str.clone(),
            },
            DbOp::SRem {
                set_key: KEY_ADAPTERS.into(),
                member: zpraddr_str.clone(),
            },
        ];
        self.db().atomic_pipeline(&ops).await?;

        if self.db().exists(&services_key).await? {
            let service_names: HashSet<String> = self.db().smembers(&services_key).await?;
            self.release_owned_service_entries(&zpraddr_str, &service_names)
                .await?;
            self.db().del(&services_key).await?;
        }

        // host:<NAME> entries follow the actor record (zipline#53): release the
        // names this actor holds, owner-checked, when the record goes away.
        let hostnames_key = actor_hostnames_key_for(&zpraddr);
        if self.db().exists(&hostnames_key).await? {
            let host_names: HashSet<String> = self.db().smembers(&hostnames_key).await?;
            self.release_owned_host_entries(&zpraddr_str, &host_names)
                .await?;
            self.db().del(&hostnames_key).await?;
        }
        Ok(())
    }

    /// Release each `host:<name>` entry in `names` if and only if its `zpr_addr`
    /// still points at `zpraddr_str` — the owner check from zipline#31, restated
    /// for hostnames: a non-holder's departure must never destroy the holder's
    /// live entry. Unlike [Self::release_owned_service_entries] there is
    /// deliberately NO promotion of a surviving claimant: a hostname lost to
    /// first-claim-wins is only re-claimed by the loser's next normal attribute
    /// refresh (zipline#53 — no re-claim on release).
    async fn release_owned_host_entries(
        &self,
        zpraddr_str: &str,
        names: impl IntoIterator<Item = &String>,
    ) -> Result<(), StoreError> {
        for name in names {
            let host_key = host_key_for(name);
            let owner: Option<String> = self.db().hget(&host_key, "zpr_addr").await?;
            if owner.as_deref() == Some(zpraddr_str) {
                self.db().del(&host_key).await?;
            }
        }
        Ok(())
    }

    /// Release each `service:<name>` key in `names` if and only if its `zpr_addr`
    /// still points at `zpraddr_str`. Names re-claimed by another actor are left
    /// alone (the stale names may actually be valid names on new actors, so the
    /// owner is checked before touching the entry). Releasing an owned entry
    /// promotes another live claimant when one exists (zipline#51 review: with
    /// refreshes no longer clobbering their way to ownership, deleting the
    /// owner's entry outright would orphan the name until a survivor's next
    /// timed refresh) and deletes it only when nobody else claims the name.
    /// Shared by `clean_up` (actor departure) and `try_update_actor` (re-auth /
    /// attribute refresh) so the two release paths cannot drift apart again
    /// (zipline#51). Takes the names rather than re-reading the actor's set so
    /// the hostname index (H1) can reuse it for `host:<NAME>` entries.
    async fn release_owned_service_entries(
        &self,
        zpraddr_str: &str,
        names: impl IntoIterator<Item = &String>,
    ) -> Result<(), StoreError> {
        // The releasing actor must never be picked as its own successor; its
        // services set may still exist at this point on both call paths.
        let own_services_key = zpraddr_str
            .parse::<IpAddr>()
            .map(|addr| actor_services_key_for(&addr))
            .map_err(|e| {
                StoreError::InvalidData(format!("invalid ZPR address {zpraddr_str}: {e}"))
            })?;
        for name in names {
            let svc_key = service_key_for(name);
            let actor_addr_str: Option<String> = self.db().hget(&svc_key, "zpr_addr").await?;
            if let Some(actor_addr) = actor_addr_str {
                if actor_addr != zpraddr_str {
                    continue;
                }
                match self
                    .find_surviving_claimant(name, &own_services_key)
                    .await?
                {
                    Some(claimant_addr) => {
                        debug!(target: DB, "promoting surviving claimant for service: service={name} new_owner={claimant_addr}");
                        self.db().hset(&svc_key, "zpr_addr", &claimant_addr).await?;
                    }
                    None => {
                        self.db().del(&svc_key).await?;
                    }
                }
            }
        }
        Ok(())
    }

    /// Find another live actor still claiming `service_name` in its private
    /// `actor:<ZADDR>:services` set, skipping `excluded_services_key` (the
    /// releasing actor's own set). An actor is live when its `actor:<ZADDR>`
    /// base record still exists. Candidates are sorted by address string so
    /// the promotion is deterministic. Returns the claimant's `zpr_addr`
    /// value for the `service:<name>` entry.
    async fn find_surviving_claimant(
        &self,
        service_name: &str,
        excluded_services_key: &str,
    ) -> Result<Option<String>, StoreError> {
        let keys = self
            .db()
            .scan_match_all(format!("{KEY_ACTOR}:*:services"))
            .await?;
        let mut candidates = Vec::new();
        for key in keys {
            if key == excluded_services_key {
                continue;
            }
            let Some(zaddr_enc) = key
                .strip_prefix(&format!("{KEY_ACTOR}:"))
                .and_then(|s| s.strip_suffix(":services"))
            else {
                continue;
            };
            if !self.db().sismember(&key, service_name).await? {
                continue;
            }
            // Only a live actor is promotable: its base record must still exist
            // (a departing actor's base key is deleted before its services set).
            if !self
                .db()
                .exists(&format!("{KEY_ACTOR}:{zaddr_enc}"))
                .await?
            {
                continue;
            }
            let Ok(addr) = IpAddr::try_from(ZAddr::new_from_encoded(zaddr_enc)) else {
                warn!(target: DB, "unparseable ZPR address in services key, skipping claimant: {key}");
                continue;
            };
            candidates.push(addr.to_string());
        }
        candidates.sort();
        Ok(candidates.into_iter().next())
    }

    /// Add an actor and claim its `device.hostname` values (zipline#53).
    /// `policy_service_names` is the current policy's service-name set — a
    /// hostname claim colliding with one is rejected ("policy services win");
    /// passed as a parameter so this layer stays testable against `FakeDb`
    /// with no global state. Claim rejections are counted on `counters`.
    ///
    /// **The address claim is atomic and this NEVER evicts a live record**
    /// (PR #33 review, P2): the ZPR address is claimed with an HSETNX before
    /// anything is written, so of two concurrent writers racing for the same
    /// address exactly one wins and the other gets
    /// [StoreError::AddressOccupied] — the check-then-persist window in
    /// `authorize_connection` cannot be exploited to silently replace the
    /// earlier winner. A caller that legitimately re-adds an actor at its own
    /// live address (node re-authentication, the VS's startup self-authorize
    /// — both proven upstream by `authorize_connection`'s occupied-address
    /// carve-outs) uses [Self::add_actor_replacing].
    pub async fn add_actor(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        self.add_actor_with_mode(actor, policy_service_names, counters, false)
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
        self.add_actor_with_mode(actor, policy_service_names, counters, true)
            .await
    }

    /// The body of [Self::add_actor] and [Self::add_actor_replacing]: run the
    /// add under `backing`, clean up after a failed add, then bring the image
    /// in line with ValKey ([Self::resync]). Returns the add's own error if it
    /// failed, else the reload's.
    async fn add_actor_with_mode(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
        replace: bool,
    ) -> Result<(), StoreError> {
        let _backing = self.reader.inner.backing.lock().await;
        // An actor with no address writes nothing (try_add_actor refuses it).
        let touched = match actor.get_zpr_addr() {
            Some(addr) => {
                let mut touched = Touched::default();
                self.add_touched(&mut touched, addr, Some(actor)).await?;
                Some(touched)
            }
            None => None,
        };
        let result = match self
            .try_add_actor(actor, policy_service_names, counters, replace)
            .await
        {
            Ok(_) => Ok(()),
            // The address is held by a live actor and nothing was written:
            // there is nothing to clean up, and cleaning up here would
            // destroy the HOLDER's record — the exact eviction this error
            // exists to prevent.
            Err(e @ StoreError::AddressOccupied(_)) => Err(e),
            Err(e) => {
                // Attempt to clean up after ourselves...
                warn!(target: DB, "add_actor failed, attempting cleanup");
                if let Some(zpraddr) = actor.get_zpr_addr() {
                    match self.clean_up(zpraddr).await {
                        Ok(_) => (),
                        Err(cleanup_err) => {
                            error!(target: DB, "actor insert failed and so did clean up for addr={}: {}", zpraddr, cleanup_err);
                        }
                    }
                }
                Err(e)
            }
        };
        match touched {
            Some(touched) => result.and(self.resync(touched).await),
            None => result,
        }
    }

    /// Update existing actor data. The passed actor is authoritative: attributes it no
    /// longer carries are dropped from the store (an attribute refresh can remove
    /// attributes, and a stale copy left behind would resurface on the next load).
    ///
    /// Re-claims the actor's `device.hostname` values into the `host:<NAME>`
    /// index (zipline#53) — idempotent for names it already holds; see
    /// [Self::add_actor] for the `policy_service_names` / `counters` contract.
    pub async fn update_actor(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        let Some(zpraddr) = actor.get_zpr_addr() else {
            return Err(StoreError::MissingRequired(
                "attempt to update actor with no ZPR address".into(),
            ));
        };
        let _backing = self.reader.inner.backing.lock().await;
        let mut touched = Touched::default();
        self.add_touched(&mut touched, zpraddr, Some(actor)).await?;
        let result = self
            .try_update_actor(zpraddr, actor, policy_service_names, counters)
            .await;
        result.and(self.resync(touched).await)
    }

    /// The ValKey writes of [Self::update_actor], for the actor at `zpraddr`.
    /// The caller holds `backing` and resyncs the image afterwards.
    async fn try_update_actor(
        &self,
        zpraddr: &IpAddr,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        let zpraddr_str = zpraddr.to_string();
        let base_key = actor_key_for(&zpraddr);
        let attrs_key = attrs_key_for(&zpraddr);
        let services_key = actor_services_key_for(&zpraddr);

        if !self.db().exists(&base_key).await? {
            return Err(StoreError::NotFound(format!(
                "update called on non-existant actor: {zpraddr}"
            )));
        }

        let ts = gen_timestamp();

        // The actor is not allowed to change roles:
        if actor.is_node() {
            if !self.db().sismember(KEY_NODES, &zpraddr_str).await? {
                return Err(StoreError::InvalidData(format!(
                    "update fails since node actor not already in node role: {zpraddr}"
                )));
            }
        } else {
            if !self.db().sismember(KEY_ADAPTERS, &zpraddr_str).await? {
                return Err(StoreError::InvalidData(format!(
                    "update fails since adapter actor not already in adapter role: {zpraddr}"
                )));
            }
        }

        //
        // actor:<ZADDR>:attrs
        //                |- <key> -> JSON(<Attribute>)
        //
        // Write the attributes. We write out the attributes in JSON.
        // There may be a bunch of attributes so we take the time to set up a pipeline.
        // The hash is dropped first so removed attributes do not linger; the pipeline is
        // atomic, so no reader sees the actor without its attributes.
        let mut ops = vec![DbOp::Del(attrs_key.clone())];
        ops.extend(actor.attrs_iter().map(|attr| DbOp::HSet {
            hash_key: attrs_key.clone(),
            field: attr.get_key().to_string(),
            value: serde_json::to_string(attr).unwrap_or_default(),
        }));
        self.db().atomic_pipeline(&ops).await?;

        //
        // actor:<ZADDR>
        //         |- identity_keys -> JSON(<IdentityKeysVec>)
        //         |- ctime -> string
        //         |- utime -> string
        //

        // Get the identity keys as a vec, write as JSON array
        let identity_keys = actor
            .identity_keys_iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        self.db()
            .hset(
                &base_key,
                "identity_keys",
                &serde_json::to_string(&identity_keys)?,
            )
            .await?;
        self.db().hset_nx(&base_key, "ctime", &ts).await?; // set create time only if not already there.
        self.db().hset(&base_key, "utime", &ts).await?; // always set update time

        //
        // service:<NAME>
        //           |- zpr_addr -> string
        //
        // actor:<ZADDR>:services -> SET[ <service_name> ]
        //

        // Release entries the actor stopped advertising and still owns; entries
        // re-claimed by another actor are left alone (zipline#51 -- an
        // unconditional delete here destroyed the other actor's live entry on
        // re-auth/refresh). Only DROPPED names are released: releasing a name
        // the actor still advertises would promote a co-claimant away from a
        // perfectly live owner on every timed refresh. Owned entries the actor
        // keeps advertising are re-asserted by the loop below.
        let existing_services: HashSet<String> = self.db().smembers(&services_key).await?;
        let current_services: HashSet<String> = actor.services_iter().map(str::to_string).collect();
        let dropped_services: Vec<&String> = existing_services
            .iter()
            .filter(|name| !current_services.contains(*name))
            .collect();
        self.release_owned_service_entries(&zpraddr_str, dropped_services)
            .await?;
        self.db().del(&services_key).await?;

        // Add services back based on what actor actually still has. A refresh
        // must not steal a `service:<name>` entry another actor holds
        // (zipline#51): the last-add-wins claim happens at connect
        // (`try_add_actor`), not on every timed refresh. The name still goes
        // into this actor's set, so a later refresh re-claims the entry once
        // the current holder departs.
        for service_name in actor.services_iter() {
            debug!(target: DB, "adding service for actor: addr={zpraddr} service={service_name}");
            let svc_key_str = service_key_for(&service_name);
            let current_owner: Option<String> = self.db().hget(&svc_key_str, "zpr_addr").await?;
            match current_owner {
                Some(owner) if owner != zpraddr_str => {
                    debug!(target: DB, "service entry held by another actor, not overwriting: service={service_name} holder={owner}");
                }
                _ => {
                    self.db()
                        .hset(&svc_key_str, "zpr_addr", &zpraddr_str)
                        .await?;
                }
            }
            self.db().sadd(&services_key, &service_name).await?;
        }

        // Reconcile and claim `device.hostname` values (zipline#53).
        self.claim_hostnames_for_actor(actor, policy_service_names, counters)
            .await?;

        debug!(target: DB, "update actor in DB: addr={zpraddr} cn={:?} node?={}", actor.get_cn(), actor.is_node());
        Ok(())
    }

    /// Claim the actor's `device.hostname` values into the `host:<NAME>` index
    /// (zipline#53). Shared by both write paths (`try_add_actor` and
    /// `update_actor`) so claim semantics cannot drift apart. Per value:
    /// first claim wins (atomic via [DbConnection::hset_nx]), a re-claim of a
    /// name the actor already holds is idempotent, invalid values are rejected
    /// and logged (never transformed), and a value equal to a policy service
    /// name is rejected. Names the actor stopped claiming are released
    /// owner-checked. Rejections are counted and the losing names are rewritten
    /// into the actor's `hostname_conflicts` field (display data for #54,
    /// never an input to a decision).
    async fn claim_hostnames_for_actor(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        let Some(zpraddr) = actor.get_zpr_addr() else {
            // Both callers require an address before reaching this point.
            return Ok(());
        };
        let zpraddr_str = zpraddr.to_string();
        let hostnames_key = actor_hostnames_key_for(zpraddr);
        let base_key = actor_key_for(zpraddr);

        // The names this actor may claim: validated values of the attribute,
        // minus policy service names ("policy services win"). Invalid values
        // are rejected and logged, never transformed.
        let mut desired: Vec<&str> = Vec::new();
        let mut conflicts: Vec<String> = Vec::new();
        if let Some(attr) = actor.get_attribute(ATTR_DEVICE_HOSTNAME) {
            for value in attr.get_value() {
                if !is_valid_hostname_label(value) {
                    error!(target: DB, "invalid {ATTR_DEVICE_HOSTNAME} value rejected (not a lowercase DNS label): actor={zpraddr} value={value:?}");
                    continue;
                }
                if policy_service_names.contains(value.as_str()) {
                    error!(target: DB, "{ATTR_DEVICE_HOSTNAME} claim rejected, name is a policy service: actor={zpraddr} name={value}");
                    counters.incr(CounterType::HostnameClaimRejected);
                    conflicts.push(value.clone());
                    continue;
                }
                desired.push(value);
            }
        }

        // Release names the actor stopped claiming — owner-checked, so a name
        // lost to another actor is left alone. The set is rebuilt below from
        // the claims that actually hold.
        let existing: HashSet<String> = self.db().smembers(&hostnames_key).await?;
        let dropped: Vec<&String> = existing
            .iter()
            .filter(|name| !desired.iter().any(|d| *d == name.as_str()))
            .collect();
        self.release_owned_host_entries(&zpraddr_str, dropped)
            .await?;
        self.db().del(&hostnames_key).await?;

        // Claim each value independently: losing one never costs the others.
        for name in desired {
            let host_key = host_key_for(name);
            let claimed = self
                .db()
                .hset_nx(&host_key, "zpr_addr", &zpraddr_str)
                .await?;
            if claimed {
                debug!(target: DB, "claimed hostname for actor: addr={zpraddr} name={name}");
                self.db().sadd(&hostnames_key, name).await?;
                continue;
            }
            // Not set by this call: the claim test is "unset, or already mine".
            let owner: Option<String> = self.db().hget(&host_key, "zpr_addr").await?;
            if owner.as_deref() == Some(zpraddr_str.as_str()) {
                self.db().sadd(&hostnames_key, name).await?;
            } else {
                error!(target: DB, "{ATTR_DEVICE_HOSTNAME} claim rejected, name held by another actor: actor={zpraddr} name={name} holder={owner:?}");
                counters.incr(CounterType::HostnameClaimRejected);
                conflicts.push(name.to_string());
            }
        }

        // Display data for #54: rewritten on every claim attempt, never an
        // input to a decision.
        self.db()
            .hset(
                &base_key,
                "hostname_conflicts",
                &serde_json::to_string(&conflicts)?,
            )
            .await?;
        Ok(())
    }

    /// Rebuild the `host:<NAME>` claim index from persisted actor attributes
    /// (zipline#53, PR #24 review): run the claim pass over every persisted
    /// actor. Idempotent — re-claiming a held name is a no-op — so it serves
    /// both callers: startup (backfill for actors persisted before the index
    /// existed, satisfying the no-migration invariant by reconstruction
    /// rather than migration) and policy install (a new policy service name
    /// evicts a matching held hostname, because [Self::claim_hostnames_for_actor]
    /// treats a policy-name match as a drop). A per-actor failure is logged
    /// and skipped — one bad record must not abort the whole pass. A failed
    /// reload of the image afterwards is returned (see [Self::resync]).
    pub async fn reconcile_hostname_claims(
        &self,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
    ) -> Result<(), StoreError> {
        let _backing = self.reader.inner.backing.lock().await;
        let mut touched = Touched::default();
        for (zpr_addr, _cn) in self.list_actors(None) {
            let actor = match self.get_actor_by_zpr_addr(&zpr_addr) {
                Ok(actor) => actor,
                Err(e) => {
                    warn!(target: DB, "hostname reconcile: failed to load actor {zpr_addr}, skipping: {e}");
                    continue;
                }
            };
            touched.add_held(&self.image(), &zpr_addr);
            // Memory may lag ValKey after a failed reload (see [Self::resync]):
            // an actor whose removal reached ValKey can still be in the image.
            // Claiming for it would recreate its deleted base record, so it is
            // only reloaded, by the resync below.
            match self.db().exists(&actor_key_for(&zpr_addr)).await {
                Ok(true) => {}
                Ok(false) => {
                    warn!(target: DB, "hostname reconcile: actor {zpr_addr} is gone from the store, reloading it");
                    continue;
                }
                Err(e) => {
                    warn!(target: DB, "hostname reconcile: failed to check actor {zpr_addr}, skipping: {e}");
                    continue;
                }
            }
            if let Err(e) = self
                .add_touched(&mut touched, &zpr_addr, Some(&actor))
                .await
            {
                warn!(target: DB, "hostname reconcile: failed to read actor {zpr_addr}'s names, skipping: {e}");
                continue;
            }
            if let Err(e) = self
                .claim_hostnames_for_actor(&actor, policy_service_names, counters)
                .await
            {
                warn!(target: DB, "hostname reconcile: claim pass failed for actor {zpr_addr}, skipping: {e}");
            }
        }
        self.resync(touched).await
    }

    /// Add an actor record which must only be called after initial authentication (there
    /// will likely be changes to an actor later from trusted services or re-authentication,
    /// but the updates should use a different function.)
    async fn try_add_actor(
        &self,
        actor: &Actor,
        policy_service_names: &HashSet<String>,
        counters: &Counters,
        replace: bool,
    ) -> Result<(), StoreError> {
        let zpraddr = match actor.get_zpr_addr() {
            Some(addr) => addr.clone(),
            None => {
                return Err(StoreError::MissingRequired(
                    "attempt to add actor with no ZPR address".into(),
                ));
            }
        };

        let zpraddr_str = zpraddr.to_string();
        let base_key = actor_key_for(&zpraddr);
        let attrs_key = attrs_key_for(&zpraddr);
        let services_key = actor_services_key_for(&zpraddr);

        let ts = gen_timestamp();

        if replace {
            // The caller proved its right to this address upstream; clear any
            // existing record before writing, as add_actor always did.
            self.clean_up(&zpraddr).await?;
        } else {
            // Atomically claim the address (PR #33 review, P2): HSETNX on the
            // base record's ctime succeeds for exactly one writer. A `false`
            // here means a live actor already holds the address — a lost race
            // or an occupied-address claim that slipped past the authorize-time
            // holder lookup — and the holder must not be evicted.
            if !self.db().hset_nx(&base_key, "ctime", &ts).await? {
                return Err(StoreError::AddressOccupied(format!(
                    "zpr address already held by a live actor: {zpraddr}"
                )));
            }
        }

        //
        // actor:<ZADDR>:attrs
        //                |- <key> -> JSON(<Attribute>)
        //
        // Write the attributes. We write out the attributes in JSON.
        for attr in actor.attrs_iter() {
            self.db()
                .hset(&attrs_key, attr.get_key(), &serde_json::to_string(&attr)?)
                .await?;
        }

        //
        // actor:<ZADDR>
        //         |- identity_keys -> JSON(<IdentityKeysVec>)
        //         |- ctime -> string
        //         |- utime -> string
        //

        // Get the identity keys as a vec, write as JSON array
        let identity_keys = actor
            .identity_keys_iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        self.db()
            .hset(
                &base_key,
                "identity_keys",
                &serde_json::to_string(&identity_keys)?,
            )
            .await?;
        self.db().hset_nx(&base_key, "ctime", &ts).await?; // set create time only if not already there.
        self.db().hset(&base_key, "utime", &ts).await?; // always set update time

        //
        // service:<NAME>
        //           |- zpr_addr -> string
        //
        // actor:<ZADDR>:services -> SET[ <service_name> ]
        //

        // This means that each service can have just one entry here which we may want
        // to reasses later -- for example a service may be provided by multiple actors.
        for service_name in actor.services_iter() {
            debug!(target: DB, "adding service for actor: addr={zpraddr} service={service_name}");
            let svc_key_str = service_key_for(&service_name);
            self.db()
                .hset(&svc_key_str, "zpr_addr", &zpraddr.to_string())
                .await?;
            self.db().sadd(&services_key, &service_name).await?;
        }

        // Claim `device.hostname` values into the host:<NAME> index (zipline#53).
        self.claim_hostnames_for_actor(actor, policy_service_names, counters)
            .await?;

        //
        // One of:
        //    nodes    -> SET [ <zpr_address_string> ]
        //    adapters -> SET [ <zpr_address_string> ]
        //
        if actor.is_node() {
            self.db().sadd(KEY_NODES, &zpraddr_str).await?;
        } else {
            self.db().sadd(KEY_ADAPTERS, &zpraddr_str).await?;
        }

        debug!(target: DB, "added actor to DB: addr={zpraddr} cn={:?} node?={}", actor.get_cn(), actor.is_node());
        Ok(())
    }

    /// Remove actor from the state database, including all services.
    pub async fn rm_actor_by_zpr_addr(&self, zpra: &IpAddr) -> Result<(), StoreError> {
        let _backing = self.reader.inner.backing.lock().await;
        let mut touched = Touched::default();
        self.add_touched(&mut touched, zpra, None).await?;
        let result = self.clean_up(zpra).await;
        result.and(self.resync(touched).await)?;
        debug!(target: DB, "removed actor from DB: addr={zpra}");
        Ok(())
    }
}

/// Build the image from ValKey in one pass: every actor with an `actor:<ZADDR>`
/// base record, then every `service:` and `host:` entry. A malformed record
/// never aborts the load and is never dropped silently: it is logged and loaded
/// as invalid (an actor with no decoded actor, an [Owner::Invalid] entry), so
/// it reads as a store error. Only a transport error or a failed SCAN fails the
/// load. A key whose name itself does not decode cannot be indexed, and is
/// logged and skipped.
async fn load_image(db: &Arc<dyn DbConnection>) -> Result<ActorImage, StoreError> {
    let mut image = ActorImage::default();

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

        // The failed add must not have destroyed the holder's record either
        // (the add_actor error path cleans up after itself, and that cleanup
        // must not fire for an occupied address).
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
        repo.rm_actor_by_zpr_addr(&zpr_addr).await.unwrap();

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

    /// Interim write sync (zl-zipline#347): a write that fails part-way leaves
    /// the image equal to what ValKey holds, here after `update_actor` fails on
    /// the write that follows its attribute rewrite. The attributes it already
    /// rewrote are in the image; nothing it did not reach is.
    #[tokio::test]
    async fn test_failed_update_leaves_image_equal_to_store() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let mut actor = make_actor_with_hostnames("fd5a:5052::f4", "upd", &["h1"]);
        let addr: IpAddr = "fd5a:5052::f4".parse().unwrap();
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();

        actor
            .add_attribute(Attribute::builder("user.dept").value("sales"))
            .unwrap();
        db.set_hset_fault(FaultMode::Reject);
        let result = repo
            .update_actor(&actor, &no_services(), &Default::default())
            .await;
        db.set_hset_fault(FaultMode::None);

        assert!(result.is_err(), "the injected fault must fail the update");
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
        assert_eq!(
            repo.get_actor_attrs(&addr, &["user.dept"]).unwrap().len(),
            1,
            "the attribute rewrite reached ValKey, so it is in the image"
        );
    }

    /// As above, with the update failing later: on its claim of a new hostname,
    /// after it rewrote the actor's services and released its old hostname.
    /// Every entry it touched is reloaded.
    #[tokio::test]
    async fn test_update_failing_on_hostname_claim_leaves_image_equal_to_store() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor = make_actor_with_hostnames("fd5a:5052::f5", "upd2", &["h1"]);
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();

        let mut refreshed =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::f5", &["web"], "upd2");
        refreshed
            .add_attribute(Attribute::builder(ATTR_DEVICE_HOSTNAME).values(&["h2"]))
            .unwrap();
        // Only the claim of the new name fails, on a key of the wrong type:
        // the release of h1 goes through, and the reload still reads every
        // entry (the bad key loads as an invalid owner).
        db.set(&host_key_for("h2"), "not a hash").await.unwrap();
        let result = repo
            .update_actor(&refreshed, &no_services(), &Default::default())
            .await;

        assert!(result.is_err(), "the injected fault must fail the update");
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
        let addr: IpAddr = "fd5a:5052::f5".parse().unwrap();
        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), Some(addr));
    }

    /// A write whose ValKey sequence succeeds but whose reload fails returns
    /// an error and applies nothing (zl-zipline#347, all or nothing): every
    /// read keeps its pre-write value, and an actor that was present is never
    /// dropped (a caller would read that as "departed"). The next successful
    /// write of that actor reloads its entries and converges with ValKey.
    #[tokio::test]
    async fn test_failed_reload_keeps_pre_write_image() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor = make_adapter_actor_defexp("fd5a:5052::f6", "kept");
        let addr: IpAddr = "fd5a:5052::f6".parse().unwrap();
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        let before = repo.snapshot();

        // The replacing add writes `service:web` with HSET, which this fault
        // spares; the reload reads it back with HGET, which it fails.
        let with_web =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::f6", &["web"], "kept");
        db.set_key_fault("service:", FaultMode::Reject);
        let result = repo
            .add_actor_replacing(&with_web, &no_services(), &Default::default())
            .await;
        db.set_key_fault("service:", FaultMode::None);

        assert!(result.is_err(), "the failed reload must fail the write");
        assert_eq!(repo.snapshot(), before, "nothing is applied");
        assert_eq!(repo.get_actor_by_zpr_addr(&addr).unwrap(), actor);
        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), None);
        assert_eq!(
            ActorRepo::new(db.clone())
                .await
                .unwrap()
                .get_zpr_addr_for_service("web")
                .unwrap(),
            Some(addr),
            "ValKey is ahead of memory"
        );

        repo.update_actor(&with_web, &no_services(), &Default::default())
            .await
            .unwrap();
        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), Some(addr));
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
    }

    /// A write that fails and whose reload fails too returns the write's own
    /// error and leaves the image at its pre-write entries: the actor is still
    /// served, never dropped.
    #[tokio::test]
    async fn test_failed_write_and_reload_keeps_actor() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor = make_adapter_actor_defexp("fd5a:5052::f8", "kept");
        let addr: IpAddr = "fd5a:5052::f8".parse().unwrap();
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        let before = repo.snapshot();

        db.set_exists_fault(FaultMode::Reject);
        let result = repo
            .update_actor(&actor, &no_services(), &Default::default())
            .await;
        db.set_exists_fault(FaultMode::None);

        assert!(result.is_err());
        assert_eq!(repo.snapshot(), before);
        assert!(repo.get_actor_by_zpr_addr(&addr).is_ok());
        assert_eq!(repo.list_actors(None).len(), 1);
    }

    /// A departure that failed after deleting the base record leaves the names
    /// the actor held in ValKey and in the image. Retrying it releases them in
    /// ValKey, and the image must follow, although the actor itself is no
    /// longer in the image to say which names it held.
    #[tokio::test]
    async fn test_retried_removal_refreshes_the_name_indexes() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor =
            make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::f9", &["web"], "gone");
        let addr: IpAddr = "fd5a:5052::f9".parse().unwrap();
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();

        db.set_del_fault(FaultMode::Reject);
        assert!(repo.rm_actor_by_zpr_addr(&addr).await.is_err());
        db.set_del_fault(FaultMode::None);
        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), Some(addr));

        repo.rm_actor_by_zpr_addr(&addr).await.unwrap();
        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), None);
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
    }

    /// A write reloads every name its ValKey sequence can change, including
    /// names only ValKey records for the actor (zl-zipline#347). Here A's
    /// claim of `web` reached ValKey but its reload failed, so the image does
    /// not list `web` among A's services. B then advertises `web` too, and
    /// A's removal promotes B in ValKey. The removal succeeds, so the image
    /// must follow: `web` belongs to B, not to the departed A.
    #[tokio::test]
    async fn test_write_reloads_names_only_the_store_records() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let a_addr: IpAddr = "fd5a:5052::fd".parse().unwrap();
        let b_addr: IpAddr = "fd5a:5052::fe".parse().unwrap();
        repo.add_actor(
            &make_adapter_actor_defexp("fd5a:5052::fd", "a"),
            &no_services(),
            &Default::default(),
        )
        .await
        .unwrap();
        let a_web = make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::fd", &["web"], "a");
        db.set_key_fault("service:", FaultMode::Reject);
        assert!(
            repo.add_actor_replacing(&a_web, &no_services(), &Default::default())
                .await
                .is_err()
        );
        db.set_key_fault("service:", FaultMode::None);
        assert!(repo.list_services_for_actor(&a_addr).is_empty());

        // B gains `web` on a refresh, which does not steal it from A.
        repo.add_actor(
            &make_adapter_actor_defexp("fd5a:5052::fe", "b"),
            &no_services(),
            &Default::default(),
        )
        .await
        .unwrap();
        let b = make_actor_with_services_defexp(ROLE_ADAPTER, "fd5a:5052::fe", &["web"], "b");
        repo.update_actor(&b, &no_services(), &Default::default())
            .await
            .unwrap();
        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), Some(a_addr));

        repo.rm_actor_by_zpr_addr(&a_addr).await.unwrap();

        assert_eq!(repo.get_zpr_addr_for_service("web").unwrap(), Some(b_addr));
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
    }

    /// After a failed reload memory may lag ValKey (zl-zipline#347): here an
    /// actor whose removal reached ValKey is still in the image. The hostname
    /// reconcile must not write a claim for it, which would recreate its
    /// deleted base record; it reloads the entry instead, so the image
    /// converges on the removal.
    #[tokio::test]
    async fn test_reconcile_skips_and_reloads_an_actor_gone_from_store() {
        let db = Arc::new(FakeDb::new());
        let repo = ActorRepo::new(db.clone()).await.unwrap();
        let actor = make_actor_with_hostnames("fd5a:5052::fc", "gone", &["goneh"]);
        let addr: IpAddr = "fd5a:5052::fc".parse().unwrap();
        repo.add_actor(&actor, &no_services(), &Default::default())
            .await
            .unwrap();
        // The removal as ValKey saw it, with the image left behind.
        repo.clean_up(&addr).await.unwrap();

        repo.reconcile_hostname_claims(&no_services(), &Default::default())
            .await
            .unwrap();

        assert!(!db.exists(&actor_key_for(&addr)).await.unwrap());
        assert!(!db.exists(&host_key_for("goneh")).await.unwrap());
        assert!(matches!(
            repo.get_actor_by_zpr_addr(&addr),
            Err(StoreError::NotFound(_))
        ));
        assert_eq!(
            repo.snapshot(),
            ActorRepo::new(db).await.unwrap().snapshot()
        );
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
    /// `clean_up` has always done on the departure path.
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
    /// `clean_up` deletes B's `service:web` key owner-checked, but with the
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
        repo.rm_actor_by_zpr_addr(&addr_b).await.unwrap();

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

        repo.rm_actor_by_zpr_addr(&addr_b).await.unwrap();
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

        repo.rm_actor_by_zpr_addr(&addr_a).await.unwrap();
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

        repo.rm_actor_by_zpr_addr(&holder_addr).await.unwrap();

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
        repo.rm_actor_by_zpr_addr(&loser_addr).await.unwrap();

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
