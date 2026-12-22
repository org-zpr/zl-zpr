//! Fake database backend for testing.

use dashmap::{DashMap, DashSet};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use tokio::sync::RwLock;
use tokio::time::Instant;

use crate::db::{DbConnection, DbOp, DbResult, Fenced, LockAcquired, LockDescriptor};

/// Fault-injection mode for a specific write op, used by write-through tests.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FaultMode {
    /// No fault: op behaves normally.
    #[default]
    None,
    /// Return an error without applying the mutation.
    Reject,
    /// Apply the mutation but still return an error (simulates an ambiguous
    /// commit where the reply was lost).
    ApplyThenError,
    /// As `ApplyThenError`, for the next call only: the fault then clears.
    /// Honoured by `hset`, and by `atomic_pipeline` as a key fault
    /// ([FakeDb::set_key_fault]).
    ApplyThenErrorOnce,
}

#[allow(dead_code)]
pub struct FakeDb {
    store: DashMap<String, Entry>,

    /// How many times each key was modified, raised by [FakeDb::touch] only.
    /// A count is never reset or removed, not even with its key: a key deleted
    /// and written again would otherwise come back to a count it had before.
    writes: DashMap<String, u64>,

    // All the operations take read lock except *_atomic ones which take write lock.
    lock: RwLock<()>,

    // Sticky fault injected on the corresponding op until reset. std Mutex is
    // fine: no await is held across it.
    set_ex_fault: std::sync::Mutex<FaultMode>,
    del_fault: std::sync::Mutex<FaultMode>,
    hset_fault: std::sync::Mutex<FaultMode>,
    exists_fault: std::sync::Mutex<FaultMode>,
    scan_fault: std::sync::Mutex<FaultMode>,
    /// Sticky fault on keys starting with a prefix ([FakeDb::set_key_fault]).
    key_fault: std::sync::Mutex<Option<(String, FaultMode)>>,
    /// See [FakeDb::once_fault_hit].
    once_fault_hit: std::sync::Mutex<Option<std::collections::BTreeMap<String, String>>>,
    /// How many of the next fenced commits find a watched key written
    /// between their read and their EXEC ([FakeDb::fire_watch]).
    watch_fires: std::sync::atomic::AtomicU32,
    /// Set by [FakeDb::hold_next_commit]: the next fenced commit is held.
    hold_next: std::sync::atomic::AtomicBool,
    /// A fenced commit held in flight, its fence and ops, until
    /// [FakeDb::land_held] sends it.
    held: std::sync::Mutex<Option<HeldCommit>>,
    /// The locks taken through [DbConnection::acquire_lock], released by
    /// [DbConnection::shutdown_cleanup] as the ValKey store's are.
    locks: std::sync::Mutex<Vec<LockDescriptor>>,
}

/// A fenced commit held in flight ([FakeDb::hold_next_commit]).
struct HeldCommit {
    fence: Vec<(String, Option<String>)>,
    /// The keys of the fence and the other keys the commit writes, each once.
    watched: Vec<WatchedKey>,
    ops: Vec<DbOp>,
}

/// A key as it was when a held commit began to watch it.
struct WatchedKey {
    key: String,
    /// Its count in [FakeDb::writes].
    writes: u64,
    /// Whether it existed, and had not expired.
    live: bool,
}

#[allow(dead_code)]
struct Entry {
    value: FakeDbValue,
    exp: Instant,
}

#[allow(dead_code)]
enum FakeDbValue {
    Str(String),
    Bin(Vec<u8>),
    Hash(DashMap<String, String>),
    Set(DashSet<String>),
}

impl FakeDb {
    #[allow(dead_code)]
    pub fn new() -> Self {
        FakeDb {
            store: DashMap::new(),
            writes: DashMap::new(),
            lock: RwLock::new(()),
            set_ex_fault: std::sync::Mutex::new(FaultMode::None),
            del_fault: std::sync::Mutex::new(FaultMode::None),
            hset_fault: std::sync::Mutex::new(FaultMode::None),
            exists_fault: std::sync::Mutex::new(FaultMode::None),
            scan_fault: std::sync::Mutex::new(FaultMode::None),
            key_fault: std::sync::Mutex::new(None),
            once_fault_hit: std::sync::Mutex::new(None),
            watch_fires: 0.into(),
            hold_next: false.into(),
            held: std::sync::Mutex::new(None),
            locks: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Hold the next fenced commit in flight, as a real store's EXEC can be
    /// on a connection whose reply the caller gave up on: it answers with an
    /// error and applies nothing until [FakeDb::land_held] sends it.
    #[allow(dead_code)]
    pub fn hold_next_commit(&self) {
        self.hold_next
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Land the commit [FakeDb::hold_next_commit] held: it is checked and
    /// applied now, as a late EXEC would be, past any fault injected since.
    /// It lands only if no key it watches, those of its fence included, was
    /// modified ([FakeDb::touch]) or expired since the hold; otherwise it
    /// answers [Fenced::Aborted]. The fence's values are checked after that,
    /// so a commit whose fence was already wrong at the hold answers
    /// [Fenced::Moved] if no key it watches changed since. Neither applies
    /// anything.
    ///
    /// ## Panics
    /// No commit is held.
    #[allow(dead_code)]
    pub async fn land_held(&self) -> DbResult<Fenced> {
        let held = self.held.lock().unwrap().take().expect("a held commit");
        self.exec_past_faults(&held.ops, Some(&held.fence), &held.watched, FaultMode::None)
            .await
    }

    /// Make the next `times` fenced commits abort as a real store's do when a
    /// watched key is written between their read and their EXEC (the
    /// instance lock renewed, say): nothing applies and the commit answers
    /// [Fenced::Aborted].
    #[allow(dead_code)]
    pub fn fire_watch(&self, times: u32) {
        self.watch_fires
            .store(times, std::sync::atomic::Ordering::SeqCst);
    }

    /// Inject a fault mode on the next (and subsequent) `set_ex` calls.
    #[allow(dead_code)]
    pub fn set_set_ex_fault(&self, mode: FaultMode) {
        *self.set_ex_fault.lock().unwrap() = mode;
    }

    /// Inject a fault mode on the next (and subsequent) `del` calls.
    #[allow(dead_code)]
    pub fn set_del_fault(&self, mode: FaultMode) {
        *self.del_fault.lock().unwrap() = mode;
    }

    /// Inject a fault on the next (and subsequent) `exists` calls: a read
    /// fault (any mode other than `None` fails the read).
    #[allow(dead_code)]
    pub fn set_exists_fault(&self, mode: FaultMode) {
        *self.exists_fault.lock().unwrap() = mode;
    }

    /// Inject a fault on the next (and subsequent) `scan_match_all` calls: a read
    /// fault (any mode other than `None` fails the read).
    #[allow(dead_code)]
    pub fn set_scan_fault(&self, mode: FaultMode) {
        *self.scan_fault.lock().unwrap() = mode;
    }

    /// Inject a fault mode on the next (and subsequent) `hset` calls.
    #[allow(dead_code)]
    pub fn set_hset_fault(&self, mode: FaultMode) {
        *self.hset_fault.lock().unwrap() = mode;
    }

    /// Inject a fault mode on every key starting with `prefix`, until a call with
    /// [FaultMode::None] clears it (zl-zipline#290). Honoured by `set_ex`,
    /// `hset_nx` (`Reject` only), by
    /// `atomic_pipeline` when any of its ops touches a matching key (`Reject` fails
    /// the whole pipeline before any op applies, `ApplyThenError` applies all of
    /// it, then errors, and `ApplyThenErrorOnce` does so once and then clears
    /// the key fault), by `incr` (`ApplyThenErrorOnce` only, a lost reply) and
    /// by `hget` and `get` (`Reject` only, a failed read). So a
    /// test can fail one kind of write -- the visa records, the policy -- while
    /// the rest of the store keeps working.
    #[allow(dead_code)]
    pub fn set_key_fault(&self, prefix: &str, mode: FaultMode) {
        *self.key_fault.lock().unwrap() = match mode {
            FaultMode::None => None,
            mode => Some((prefix.to_string(), mode)),
        };
    }

    /// Every key starting with one of `prefixes`, with its value rendered as text
    /// (hash fields and set members sorted), so a test can compare what is
    /// persisted before and after a step.
    #[allow(dead_code)]
    pub fn dump(&self, prefixes: &[&str]) -> std::collections::BTreeMap<String, String> {
        self.store
            .iter()
            .filter(|e| prefixes.iter().any(|p| e.key().starts_with(p)))
            .map(|e| {
                let value = match &e.value().value {
                    FakeDbValue::Str(v) => v.clone(),
                    FakeDbValue::Bin(v) => format!("{v:?}"),
                    FakeDbValue::Hash(h) => {
                        let fields: std::collections::BTreeMap<_, _> = h
                            .iter()
                            .map(|f| (f.key().clone(), f.value().clone()))
                            .collect();
                        format!("{fields:?}")
                    }
                    FakeDbValue::Set(set) => {
                        let members: std::collections::BTreeSet<_> =
                            set.iter().map(|m| m.clone()).collect();
                        format!("{members:?}")
                    }
                };
                (e.key().clone(), value)
            })
            .collect()
    }

    /// What the store held under the prefix of an
    /// [FaultMode::ApplyThenErrorOnce] key fault right after the write that hit it
    /// was applied, before its error was returned; `None` if no write hit one.
    #[allow(dead_code)]
    pub fn once_fault_hit(&self) -> Option<std::collections::BTreeMap<String, String>> {
        self.once_fault_hit.lock().unwrap().clone()
    }

    /// The fault injected on `key` by [FakeDb::set_key_fault], if any.
    fn key_fault_for(&self, key: &str) -> FaultMode {
        match &*self.key_fault.lock().unwrap() {
            Some((prefix, mode)) if key.starts_with(prefix.as_str()) => *mode,
            _ => FaultMode::None,
        }
    }
}

/// The error an injected fault surfaces: a transport error (a reset
/// connection), as a store that stopped answering gives. Never a per-key data
/// error, so a fault reads as "the store failed", not "this key is malformed".
fn injected_fault_err() -> redis::RedisError {
    std::io::Error::new(std::io::ErrorKind::ConnectionReset, "injected fault").into()
}

/// The error a real server returns for a command run against a key holding
/// the wrong kind of value: a `WRONGTYPE` reply about that one key.
fn wrong_type_err() -> redis::RedisError {
    redis::make_extension_error(
        "WRONGTYPE".to_string(),
        Some("Operation against a key holding the wrong kind of value".to_string()),
    )
}

/// The error a real server returns for an HSET with no field.
fn empty_hset_err() -> redis::RedisError {
    redis::make_extension_error(
        "ERR".to_string(),
        Some("wrong number of arguments for 'hset' command".to_string()),
    )
}

impl Entry {
    #[allow(dead_code)]
    fn new(value: FakeDbValue) -> Self {
        Entry {
            value,
            exp: Instant::now() + std::time::Duration::from_secs(86400), // + 1 day
        }
    }

    #[allow(dead_code)]
    fn new_ex(value: FakeDbValue, seconds: u64) -> Self {
        Entry {
            value,
            exp: Instant::now() + std::time::Duration::from_secs(seconds),
        }
    }

    /// Whether the entry has not expired.
    fn is_live(&self) -> bool {
        Instant::now() <= self.exp
    }
}

#[allow(dead_code)]
impl FakeDb {
    /// Count a modification of `key`, under the caller's lock. Every write to
    /// the store calls this exactly when ValKey would mark the key modified,
    /// which aborts a transaction that WATCHes it. Measured on ValKey 9.0.6:
    ///
    /// | Aborts the transaction            | Lets it land                     |
    /// |-----------------------------------|----------------------------------|
    /// | SET, same value                   | no write                         |
    /// | HSET, same value                  | HSETNX, field already present    |
    /// | DEL, key exists                   | DEL, key absent                  |
    /// | EXPIRE, key exists                | EXPIRE, key absent               |
    /// | FLUSHDB, key existed              | FLUSHDB, key absent              |
    /// | the key expires after the WATCH   | HDEL, field absent               |
    /// |                                   | SADD, member already present     |
    /// |                                   | SREM, member absent              |
    ///
    /// Absent includes a key that had expired by the WATCH, and a hash or set
    /// that had lost its last entry: a DEL of it lets the transaction land,
    /// and an HSETNX that makes it anew aborts it.
    ///
    /// An expiry is not a write, so it is not counted here:
    /// [FakeDb::is_modified] checks for it.
    fn touch(&self, key: &str) {
        *self.writes.entry(key.to_string()).or_default() += 1;
    }

    /// `key` as it is now, for a commit that begins to watch it, under the
    /// caller's lock.
    fn watch(&self, key: &str) -> WatchedKey {
        WatchedKey {
            key: key.to_string(),
            writes: self.writes.get(key).map_or(0, |count| *count),
            live: self.is_live(key),
        }
    }

    /// Whether the key was modified, or expired, since it was `watched`, under
    /// the caller's lock.
    fn is_modified(&self, watched: &WatchedKey) -> bool {
        let now = self.watch(&watched.key);
        now.writes != watched.writes || (watched.live && !now.live)
    }

    /// Whether `key` exists and has not expired, under the caller's lock.
    fn is_live(&self, key: &str) -> bool {
        self.store.get(key).is_some_and(|entry| entry.is_live())
    }

    /// Remove the entry of `key` if it has expired, under the caller's lock.
    /// The key was gone already, so this is not a write and is not counted. A
    /// write calls it first, to act on an absent key as ValKey does.
    fn remove_if_expired(&self, key: &str) {
        self.store.remove_if(key, |_, entry| !entry.is_live());
    }

    /// As [DbConnection::exists], under the caller's lock, with its injected
    /// fault: a read checks existence through this, never through `exists`,
    /// which takes the lock again. The lock is fair, so a second read waits
    /// behind a writer queued after the first, which waits for the first:
    /// both hang.
    async fn checked_exists_with_lock(&self, key: &str) -> DbResult<bool> {
        if *self.exists_fault.lock().unwrap() != FaultMode::None {
            return Err(injected_fault_err());
        }
        self.exists_with_lock(key).await
    }

    async fn exists_with_lock(&self, key: &str) -> DbResult<bool> {
        self.remove_if_expired(key);
        Ok(self.store.contains_key(key))
    }

    /// Apply one pipeline `op`, as the command it stands for, under the
    /// caller's write lock.
    async fn apply_with_lock(&self, op: &DbOp) -> DbResult<()> {
        match op {
            DbOp::Del(key) => self.del_with_lock(key).await,
            DbOp::SetBin { key, value } => self.set_bin_with_lock(key, value).await,
            DbOp::SRem { set_key, member } => self.srem_with_lock(set_key, member).await,
            DbOp::SAdd { set_key, member } => self.sadd_with_lock(set_key, member),
            DbOp::HSetNx {
                hash_key,
                field,
                value,
            } => self.hset_nx_with_lock(hash_key, field, value).map(|_| ()),
            DbOp::HSet {
                hash_key,
                field,
                value,
            } => self.hset_with_lock(hash_key, field, value).await,
            DbOp::HSetMultiple {
                hash_key,
                field_values,
            } => self.hset_multiple_with_lock(hash_key, field_values).await,
            DbOp::ExpireAt { key, at } => {
                let left = at.duration_since(std::time::SystemTime::now());
                // A time already past deletes the key, as PEXPIRE 0 does.
                let seconds = left.map_or(0, |left| left.as_secs().max(1) as i64);
                self.expire_with_lock(key, seconds).await
            }
            DbOp::HDel { hash_key, field } => self.hdel_with_lock(hash_key, field),
        }
    }

    /// Run `ops` as one transaction, if every key of `fence` (when given)
    /// holds the value given with it ([DbConnection::fenced_commit]), with the
    /// faults injected on their keys.
    async fn exec(
        &self,
        ops: &[DbOp],
        fence: Option<&[(String, Option<String>)]>,
    ) -> DbResult<Fenced> {
        // Models Redis MULTI/EXEC atomicity: a Reject fails the whole pipeline
        // before any op applies, so callers can test the all-or-nothing contract.
        let keyed = ops
            .iter()
            .map(|op| self.key_fault_for(op.key()))
            .find(|mode| *mode != FaultMode::None)
            .unwrap_or_default();
        if keyed == FaultMode::Reject || *self.set_ex_fault.lock().unwrap() == FaultMode::Reject {
            return Err(injected_fault_err());
        }
        self.exec_past_faults(ops, fence, &[], keyed).await
    }

    /// [Self::exec] once its `Reject` faults are passed: check the keys a held
    /// commit `watched` (none for any other commit) and the fence, and apply
    /// `ops`, under one write lock, then answer as the `keyed` fault says.
    async fn exec_past_faults(
        &self,
        ops: &[DbOp],
        fence: Option<&[(String, Option<String>)]>,
        watched: &[WatchedKey],
        keyed: FaultMode,
    ) -> DbResult<Fenced> {
        use std::sync::atomic::Ordering::SeqCst;
        let _wlock = self.lock.write().await;
        if watched.iter().any(|key| self.is_modified(key)) {
            return Ok(Fenced::Aborted);
        }
        if let Some(fence) = fence {
            let fired = self
                .watch_fires
                .try_update(SeqCst, SeqCst, |left| left.checked_sub(1))
                .is_ok();
            if fired {
                return Ok(Fenced::Aborted);
            }
            for (key, expected) in fence {
                if self.get_with_lock(key)? != *expected {
                    return Ok(Fenced::Moved);
                }
            }
        }
        // ValKey refuses an HSET with no field as it is queued, and then runs
        // none of the transaction.
        let has_empty_hset = ops.iter().any(
            |op| matches!(op, DbOp::HSetMultiple { field_values, .. } if field_values.is_empty()),
        );
        if has_empty_hset {
            return Err(empty_hset_err());
        }
        // EXEC runs every queued command even when one fails (a key of the
        // wrong type), and reports the failure after: so does this.
        let mut failed = Ok(());
        for op in ops {
            let applied = self.apply_with_lock(op).await;
            if failed.is_ok() {
                failed = applied;
            }
        }
        match keyed {
            FaultMode::ApplyThenError => Err(injected_fault_err()),
            FaultMode::ApplyThenErrorOnce => {
                let prefix = self.key_fault.lock().unwrap().take().map(|(p, _)| p);
                if let Some(prefix) = prefix {
                    *self.once_fault_hit.lock().unwrap() = Some(self.dump(&[&prefix]));
                }
                Err(injected_fault_err())
            }
            _ => failed.map(|()| Fenced::Landed),
        }
    }

    /// The string at `key`, if any, under the caller's lock.
    fn get_with_lock(&self, key: &str) -> DbResult<Option<String>> {
        match self.store.get(key) {
            Some(entry) if entry.is_live() => match &entry.value {
                FakeDbValue::Str(s) => Ok(Some(s.clone())),
                FakeDbValue::Bin(b) => Ok(Some(String::from_utf8_lossy(b).to_string())),
                _ => Err(wrong_type_err()),
            },
            _ => Ok(None),
        }
    }

    /// Delete a key without taking the outer lock (caller holds it). An
    /// absent key is a no-op.
    async fn del_with_lock(&self, key: &str) -> DbResult<()> {
        self.remove_if_expired(key);
        if self.store.remove(key).is_some() {
            self.touch(key);
        }
        Ok(())
    }

    /// Set a binary value without taking the outer lock (caller holds it).
    async fn set_bin_with_lock(&self, key: &str, value: &[u8]) -> DbResult<()> {
        self.store.insert(
            key.to_string(),
            Entry::new(FakeDbValue::Bin(value.to_vec())),
        );
        self.touch(key);
        Ok(())
    }

    /// Remove a hash field without taking the outer lock (caller holds it).
    /// An absent field or key is a no-op, as in redis HDEL. A hash left with
    /// no field is removed.
    fn hdel_with_lock(&self, key: &str, field: &str) -> DbResult<()> {
        self.remove_if_expired(key);
        let removed = match self.store.get(key) {
            Some(entry) => match &entry.value {
                FakeDbValue::Hash(h) => h.remove(field).is_some(),
                _ => return Err(wrong_type_err()),
            },
            None => false,
        };
        if removed {
            self.remove_if_emptied(key);
            self.touch(key);
        }
        Ok(())
    }

    /// Remove `key` if it is a hash or set that has lost its last entry, as
    /// ValKey does, under the caller's lock. The caller counts the write that
    /// emptied it.
    fn remove_if_emptied(&self, key: &str) {
        self.store.remove_if(key, |_, entry| match &entry.value {
            FakeDbValue::Hash(h) => h.is_empty(),
            FakeDbValue::Set(s) => s.is_empty(),
            FakeDbValue::Str(_) | FakeDbValue::Bin(_) => false,
        });
    }

    async fn hset_with_lock(&self, key: &str, field: &str, value: &str) -> DbResult<()> {
        self.remove_if_expired(key);
        let entry = self
            .store
            .entry(key.to_string())
            .or_insert_with(|| Entry::new(FakeDbValue::Hash(DashMap::new())));
        match &entry.value {
            FakeDbValue::Hash(h) => {
                h.insert(field.to_string(), value.to_string());
                self.touch(key);
                Ok(())
            }
            _ => Err(wrong_type_err()),
        }
    }

    /// Set several hash fields without taking the outer lock (caller holds
    /// it). No field at all is an error that writes nothing, as in ValKey.
    async fn hset_multiple_with_lock(
        &self,
        key: &str,
        field_values: &[(String, String)],
    ) -> DbResult<()> {
        if field_values.is_empty() {
            return Err(empty_hset_err());
        }
        self.remove_if_expired(key);
        let entry = self
            .store
            .entry(key.to_string())
            .or_insert_with(|| Entry::new(FakeDbValue::Hash(DashMap::new())));
        match &entry.value {
            FakeDbValue::Hash(h) => {
                for (field, value) in field_values {
                    h.insert(field.to_string(), value.to_string());
                }
                self.touch(key);
                Ok(())
            }
            _ => Err(wrong_type_err()),
        }
    }

    /// Add a member to a set, creating the set if it does not exist, without
    /// taking the outer lock (caller holds it).
    fn sadd_with_lock(&self, key: &str, member: &str) -> DbResult<()> {
        self.remove_if_expired(key);
        let entry = self
            .store
            .entry(key.to_string())
            .or_insert_with(|| Entry::new(FakeDbValue::Set(DashSet::new())));
        match &entry.value {
            FakeDbValue::Set(s) => {
                if s.insert(member.to_string()) {
                    self.touch(key);
                }
                Ok(())
            }
            _ => Err(wrong_type_err()),
        }
    }

    /// Set a hash field only if it is absent, without taking the outer lock
    /// (caller holds it). Returns true when this call set it.
    fn hset_nx_with_lock(&self, key: &str, field: &str, value: &str) -> DbResult<bool> {
        self.remove_if_expired(key);
        let entry = self
            .store
            .entry(key.to_string())
            .or_insert_with(|| Entry::new(FakeDbValue::Hash(DashMap::new())));
        match &entry.value {
            FakeDbValue::Hash(h) => {
                let mut set_by_this_call = false;
                h.entry(field.to_string()).or_insert_with(|| {
                    set_by_this_call = true;
                    value.to_string()
                });
                if set_by_this_call {
                    self.touch(key);
                }
                Ok(set_by_this_call)
            }
            _ => Err(wrong_type_err()),
        }
    }

    /// Remove a member from a set without taking the outer lock (caller holds
    /// it). An absent member or key is a no-op. A set left with no member is
    /// removed.
    async fn srem_with_lock(&self, key: &str, member: &str) -> DbResult<()> {
        self.remove_if_expired(key);
        let removed = match self.store.get(key) {
            Some(entry) => match &entry.value {
                FakeDbValue::Set(s) => s.remove(member).is_some(),
                _ => return Err(wrong_type_err()),
            },
            None => false,
        };
        if removed {
            self.remove_if_emptied(key);
            self.touch(key);
        }
        Ok(())
    }

    /// Set a key's lifetime without taking the outer lock (caller holds it).
    /// An absent key is a no-op; a lifetime of zero or less deletes the key.
    async fn expire_with_lock(&self, key: &str, seconds: i64) -> DbResult<()> {
        if !self.exists_with_lock(key).await? {
            return Ok(());
        }
        if seconds <= 0 {
            return self.del_with_lock(key).await;
        }
        if let Some(mut entry) = self.store.get_mut(key) {
            entry.exp = Instant::now() + std::time::Duration::from_secs(seconds as u64);
            self.touch(key);
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl DbConnection for FakeDb {
    /// Release every lock this store took, as the ValKey store does.
    async fn shutdown_cleanup(&self) -> DbResult<()> {
        let locks = std::mem::take(&mut *self.locks.lock().expect("fake lock list poisoned"));
        for desc in locks {
            self.release_lock(&desc).await?;
        }
        Ok(())
    }

    /// True if the key exists (and not expired).  As a side effect this removes the
    /// key if it is expired before returning false.
    async fn exists(&self, key: &str) -> DbResult<bool> {
        let _rlock = self.lock.read().await;
        self.checked_exists_with_lock(key).await
    }

    /// Set a string value.
    async fn set(&self, key: &str, value: &str) -> DbResult<()> {
        let _rlock = self.lock.read().await;
        self.store.insert(
            key.to_string(),
            Entry::new(FakeDbValue::Str(value.to_string())),
        );
        self.touch(key);
        Ok(())
    }

    /// Set a string value with expiration.
    async fn set_ex(&self, key: &str, value: &str, seconds: u64) -> DbResult<()> {
        let fault = match self.key_fault_for(key) {
            FaultMode::None => *self.set_ex_fault.lock().unwrap(),
            keyed => keyed,
        };
        if fault == FaultMode::Reject {
            return Err(injected_fault_err());
        }
        let _rlock = self.lock.read().await;
        self.store.insert(
            key.to_string(),
            Entry::new_ex(FakeDbValue::Str(value.to_string()), seconds),
        );
        self.touch(key);
        if fault == FaultMode::ApplyThenError {
            return Err(injected_fault_err());
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> DbResult<Option<String>> {
        if self.key_fault_for(key) == FaultMode::Reject {
            return Err(injected_fault_err());
        }
        let _rlock = self.lock.read().await;
        if !self.checked_exists_with_lock(key).await? {
            return Ok(None);
        }
        if let Some(entry) = self.store.get(key) {
            match &entry.value {
                FakeDbValue::Str(s) => Ok(Some(s.clone())),
                FakeDbValue::Bin(b) => Ok(Some(String::from_utf8_lossy(b).to_string())),
                _ => Err(wrong_type_err()),
            }
        } else {
            Ok(None)
        }
    }

    /// Set a binary value.
    async fn set_bin(&self, key: &str, value: &[u8]) -> DbResult<()> {
        let _rlock = self.lock.read().await;
        self.set_bin_with_lock(key, value).await
    }

    /// Set a binary value with expiration.
    async fn set_bin_ex(&self, key: &str, value: &[u8], seconds: u64) -> DbResult<()> {
        let _rlock = self.lock.read().await;
        self.store.insert(
            key.to_string(),
            Entry::new_ex(FakeDbValue::Bin(value.to_vec()), seconds),
        );
        self.touch(key);
        Ok(())
    }

    /// Get a binary value.
    /// TODO: What does rust redis return when key is not found?
    async fn get_bin(&self, key: &str) -> DbResult<Vec<u8>> {
        let _rlock = self.lock.read().await;
        if !self.checked_exists_with_lock(key).await? {
            return Err(redis::RedisError::from((
                redis::ErrorKind::UnexpectedReturnType,
                "key not found",
            )));
        }
        if let Some(entry) = self.store.get(key) {
            match &entry.value {
                FakeDbValue::Bin(b) => Ok(b.clone()),
                FakeDbValue::Str(s) => Ok(s.as_bytes().to_vec()),
                _ => Err(wrong_type_err()),
            }
        } else {
            Err(redis::RedisError::from((
                redis::ErrorKind::UnexpectedReturnType,
                "key not found",
            )))
        }
    }

    /// Delete a key.
    async fn del(&self, key: &str) -> DbResult<()> {
        let fault = *self.del_fault.lock().unwrap();
        if fault == FaultMode::Reject {
            return Err(injected_fault_err());
        }
        let _rlock = self.lock.read().await;
        self.del_with_lock(key).await?;
        if fault == FaultMode::ApplyThenError {
            return Err(injected_fault_err());
        }
        Ok(())
    }

    /// Get all members of a set.  Returns empty set if key does not exist.
    async fn smembers(&self, key: &str) -> DbResult<HashSet<String>> {
        let _rlock = self.lock.read().await;
        if !self.checked_exists_with_lock(key).await? {
            return Ok(HashSet::new());
        }
        if let Some(entry) = self.store.get(key) {
            match &entry.value {
                FakeDbValue::Set(s) => {
                    let mut result = HashSet::new();
                    for item in s.iter() {
                        result.insert(item.key().clone());
                    }
                    Ok(result)
                }
                _ => Err(wrong_type_err()),
            }
        } else {
            Ok(HashSet::new())
        }
    }

    async fn sismember(&self, key: &str, member: &str) -> DbResult<bool> {
        let _rlock = self.lock.read().await;
        if !self.checked_exists_with_lock(key).await? {
            return Ok(false);
        }
        if let Some(entry) = self.store.get(key) {
            match &entry.value {
                FakeDbValue::Set(s) => Ok(s.contains(member)),
                _ => Err(wrong_type_err()),
            }
        } else {
            Ok(false)
        }
    }

    /// Get a field from a hash.
    async fn hget(&self, key: &str, field: &str) -> DbResult<Option<String>> {
        if self.key_fault_for(key) == FaultMode::Reject {
            return Err(injected_fault_err());
        }
        let _rlock = self.lock.read().await;
        if !self.checked_exists_with_lock(key).await? {
            return Ok(None);
        }
        if let Some(entry) = self.store.get(key) {
            match &entry.value {
                FakeDbValue::Hash(h) => Ok(h.get(field).map(|v| v.value().clone())),
                _ => Err(wrong_type_err()),
            }
        } else {
            Ok(None)
        }
    }

    /// Get all fields and values from a hash. Returns empty map if key does not exist.
    async fn hgetall(&self, key: String) -> DbResult<HashMap<String, String>> {
        let _rlock = self.lock.read().await;
        if !self.checked_exists_with_lock(&key).await? {
            return Ok(HashMap::new());
        }
        if let Some(entry) = self.store.get(&key) {
            match &entry.value {
                FakeDbValue::Hash(h) => {
                    let mut result = HashMap::new();
                    for item in h.iter() {
                        result.insert(item.key().clone(), item.value().clone());
                    }
                    Ok(result)
                }
                _ => Err(wrong_type_err()),
            }
        } else {
            Ok(HashMap::new())
        }
    }

    /// Set a field in a hash.
    async fn hset(&self, key: &str, field: &str, value: &str) -> DbResult<()> {
        let fault = {
            let mut slot = self.hset_fault.lock().unwrap();
            let fault = *slot;
            if fault == FaultMode::ApplyThenErrorOnce {
                *slot = FaultMode::None;
            }
            fault
        };
        if fault == FaultMode::Reject {
            return Err(injected_fault_err());
        }
        let _rlock = self.lock.read().await;
        self.hset_with_lock(key, field, value).await?;
        if matches!(
            fault,
            FaultMode::ApplyThenError | FaultMode::ApplyThenErrorOnce
        ) {
            return Err(injected_fault_err());
        }
        Ok(())
    }

    /// Remove a field from a hash. Absent field or key is a no-op (HDEL).
    async fn hdel(&self, key: &str, field: &str) -> DbResult<()> {
        let _rlock = self.lock.read().await;
        self.hdel_with_lock(key, field)
    }

    /// Set the hash field only if the field with that name does not already exist.
    /// Returns true when this call set it (mirrors redis HSETNX).
    async fn hset_nx(&self, key: &str, field: &str, value: &str) -> DbResult<bool> {
        if self.key_fault_for(key) == FaultMode::Reject {
            return Err(injected_fault_err());
        }
        let _rlock = self.lock.read().await;
        self.hset_nx_with_lock(key, field, value)
    }

    /// Set multiple hash fields at once.
    async fn hset_multiple(&self, key: &str, field_values: &[(&str, &str)]) -> DbResult<()> {
        let _rlock = self.lock.read().await;
        let owned: Vec<(String, String)> = field_values
            .iter()
            .map(|(f, v)| (f.to_string(), v.to_string()))
            .collect();
        self.hset_multiple_with_lock(key, &owned).await
    }

    /// Add a member to a set, creating the set if it does not exist.
    async fn sadd(&self, key: &str, member: &str) -> DbResult<()> {
        let _rlock = self.lock.read().await;
        self.sadd_with_lock(key, member)
    }

    /// Increment number stored at key by `by` amount. If key does not exist, it is set to 0 before incrementing.
    async fn incr(&self, key: &str, by: u64) -> DbResult<u64> {
        let _rlock = self.lock.read().await;
        self.remove_if_expired(key);
        let mut entry = self
            .store
            .entry(key.to_string())
            .or_insert_with(|| Entry::new(FakeDbValue::Str("0".to_string())));
        match &entry.value {
            FakeDbValue::Str(s) => {
                let mut num: u64 = s.parse().map_err(|_| {
                    redis::RedisError::from((
                        redis::ErrorKind::UnexpectedReturnType,
                        "value is not an integer",
                    ))
                })?;
                num += by;
                entry.value = FakeDbValue::Str(num.to_string());
                self.touch(key);
                if self.key_fault_for(key) == FaultMode::ApplyThenErrorOnce {
                    self.key_fault.lock().unwrap().take();
                    return Err(injected_fault_err());
                }
                Ok(num)
            }
            _ => Err(wrong_type_err()),
        }
    }

    /// Set key expiration in seconds.
    async fn expire(&self, key: &str, seconds: i64) -> DbResult<()> {
        let _rlock = self.lock.read().await;
        self.expire_with_lock(key, seconds).await
    }

    /// To simulate atomic we take a lock that prevents all the other operations
    /// from running.
    async fn atomic_pipeline(&self, ops: &[DbOp]) -> DbResult<()> {
        self.exec(ops, None).await.map(|_| ())
    }

    /// The fence is checked and the ops run under one write lock, so nothing
    /// comes between them, as WATCH ensures on a real store. A fire injected
    /// by [FakeDb::fire_watch] aborts the commit instead.
    async fn fenced_commit(
        &self,
        fence: &[(String, Option<String>)],
        written: &[&str],
        ops: &[DbOp],
    ) -> DbResult<Fenced> {
        if self
            .hold_next
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            let _rlock = self.lock.read().await;
            // A key can be both in the fence and written: watch it once.
            let keys: HashSet<&str> = fence
                .iter()
                .map(|(key, _)| key.as_str())
                .chain(written.iter().copied())
                .collect();
            *self.held.lock().unwrap() = Some(HeldCommit {
                fence: fence.to_vec(),
                watched: keys.into_iter().map(|key| self.watch(key)).collect(),
                ops: ops.to_vec(),
            });
            return Err(injected_fault_err());
        }
        self.exec(ops, Some(fence)).await
    }

    /// The kind of value at each of `keys`, as TYPE names it: "string",
    /// "hash", "set", or "none" for a key that does not exist.
    async fn key_types(&self, keys: &[String]) -> DbResult<Vec<String>> {
        let _rlock = self.lock.read().await;
        let mut types = Vec::with_capacity(keys.len());
        for key in keys {
            let kind = match self.store.get(key) {
                Some(entry) if entry.is_live() => match entry.value {
                    FakeDbValue::Str(_) | FakeDbValue::Bin(_) => "string",
                    FakeDbValue::Hash(_) => "hash",
                    FakeDbValue::Set(_) => "set",
                },
                _ => "none",
            };
            types.push(kind.to_string());
        }
        Ok(types)
    }

    /// Return the set of keys that match the pattern.
    async fn scan_match_all(&self, pattern: String) -> DbResult<Vec<String>> {
        if *self.scan_fault.lock().unwrap() != FaultMode::None {
            return Err(injected_fault_err());
        }
        let _rlock = self.lock.read().await;
        let mut results = Vec::new();
        let pattern = pattern.replace("*", ".*");
        let re = Regex::new(&pattern).map_err(|e| {
            redis::RedisError::from((
                redis::ErrorKind::UnexpectedReturnType,
                "invalid pattern regex",
                e.to_string(),
            ))
        })?;
        for key in self.store.iter().map(|e| e.key().clone()) {
            if re.is_match(&key) {
                results.push(key);
            }
        }
        Ok(results)
    }

    async fn clear_state(&self) -> DbResult<()> {
        let _wlock = self.lock.write().await;
        for entry in self.store.iter().filter(|entry| entry.is_live()) {
            self.touch(entry.key());
        }
        self.store.clear();
        Ok(())
    }

    async fn acquire_lock(&self, desc: &LockDescriptor) -> DbResult<LockAcquired> {
        // Exclusive, as the store runs a lock script: the check and the
        // write it decides are one step.
        let _wlock = self.lock.write().await;
        let taken = match self.live_lock_value(desc) {
            None => LockAcquired::Taken,
            Some(held) if desc.same_identity(&held) => LockAcquired::TakenOver,
            Some(_) => return Ok(LockAcquired::Refused),
        };
        self.store.insert(
            desc.key().to_string(),
            Entry {
                value: FakeDbValue::Str(desc.value().to_string()),
                exp: Instant::now() + desc.timeout,
            },
        );
        self.touch(desc.key());
        self.locks
            .lock()
            .expect("fake lock list poisoned")
            .push(desc.clone());
        Ok(taken)
    }

    async fn renew_lock(&self, desc: &LockDescriptor) -> DbResult<bool> {
        // Exclusive, as the store runs a lock script: the check and the
        // write it decides are one step.
        let _wlock = self.lock.write().await;
        if self.live_lock_value(desc).as_deref() != Some(desc.value()) {
            return Ok(false);
        }
        if let Some(mut entry) = self.store.get_mut(desc.key()) {
            entry.exp = Instant::now() + desc.timeout;
            self.touch(desc.key());
        }
        Ok(true)
    }

    async fn release_lock(&self, desc: &LockDescriptor) -> DbResult<bool> {
        // Exclusive, as the store runs a lock script: the check and the
        // write it decides are one step.
        let _wlock = self.lock.write().await;
        match self.live_lock_value(desc) {
            None => Ok(true),
            Some(held) if held == desc.value() => {
                self.store.remove(desc.key());
                self.touch(desc.key());
                Ok(true)
            }
            Some(_) => Ok(false),
        }
    }
}

impl FakeDb {
    /// The value the lock `desc` names holds, unless it is absent or expired.
    ///
    /// ## Panics
    /// If the lock key holds something other than a string.
    fn live_lock_value(&self, desc: &LockDescriptor) -> Option<String> {
        let entry = self.store.get(desc.key())?;
        if !entry.is_live() {
            return None;
        }
        match &entry.value {
            FakeDbValue::Str(held) => Some(held.clone()),
            _ => panic!("found a lock value that is not a string"),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use std::time::Duration;

    /// A read never waits on a writer queued behind its own read lock: the
    /// lock is fair, so a read that took it twice (once itself, once for an
    /// existence check) waited behind a writer that waited for the first,
    /// and both hung (the flaky VSS delivery tests: the visa store's write
    /// from the VSS workers' thread met a read on the test's). Reads and
    /// fenced commits from two threads must all finish.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn test_reads_and_writes_from_two_threads_never_hang() {
        let db = std::sync::Arc::new(FakeDb::new());
        db.set("k", "v").await.unwrap();
        db.hset("h", "f", "v").await.unwrap();
        db.sadd("s", "m").await.unwrap();
        let writer = {
            let db = db.clone();
            tokio::spawn(async move {
                for _ in 0..20_000 {
                    let op = DbOp::SetBin {
                        key: "w".to_string(),
                        value: b"v".to_vec(),
                    };
                    db.atomic_pipeline(&[op]).await.unwrap();
                }
            })
        };
        let reads = async {
            for _ in 0..20_000 {
                db.get("k").await.unwrap();
                db.hget("h", "f").await.unwrap();
                db.hgetall("h".to_string()).await.unwrap();
                db.smembers("s").await.unwrap();
                db.sismember("s", "m").await.unwrap();
            }
        };
        tokio::time::timeout(Duration::from_secs(20), async {
            reads.await;
            writer.await.unwrap();
        })
        .await
        .expect("no read or write hung");
    }

    #[tokio::test]
    async fn test_fake_db_set_get() {
        let db = FakeDb::new();
        db.set("key1", "value1").await.unwrap();
        let val = db.get("key1").await.unwrap();
        assert_eq!(val, Some("value1".to_string()));
    }

    #[tokio::test]
    async fn test_fake_db_set_bin_get_bin_roundtrip() {
        let db = FakeDb::new();
        let payload = b"hello\xffworld";
        db.set_bin("bin:key", payload).await.unwrap();
        let got = db.get_bin("bin:key").await.unwrap();
        assert_eq!(got, payload);
    }

    #[tokio::test(start_paused = true)]
    async fn test_fake_db_set_bin_expires() {
        let db = FakeDb::new();
        db.set_bin_ex("bin:exp", b"data", 1).await.unwrap();
        tokio::time::advance(Duration::from_secs(2)).await;
        let exists = db.exists("bin:exp").await.unwrap();
        assert!(!exists);
    }

    /// Verifies a string value set with set_ex disappears after its TTL elapses.
    #[tokio::test(start_paused = true)]
    async fn test_fake_db_set_ex_expires() {
        let db = FakeDb::new();
        db.set_ex("str:exp", "data", 1).await.unwrap();
        assert_eq!(db.get("str:exp").await.unwrap(), Some("data".to_string()));
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(!db.exists("str:exp").await.unwrap());
    }

    #[tokio::test]
    async fn test_fake_db_hash_ops() {
        let db = FakeDb::new();
        db.hset("hash:key", "field1", "value1").await.unwrap();
        db.hset_multiple("hash:key", &[("field2", "value2"), ("field3", "value3")])
            .await
            .unwrap();
        db.hset_nx("hash:key", "field1", "newvalue").await.unwrap();

        let val1 = db.hget("hash:key", "field1").await.unwrap();
        assert_eq!(val1, Some("value1".to_string()));
        let all = db.hgetall("hash:key".to_string()).await.unwrap();
        assert_eq!(all.get("field2"), Some(&"value2".to_string()));
        assert_eq!(all.get("field3"), Some(&"value3".to_string()));
    }

    #[tokio::test]
    async fn test_fake_db_set_ops_and_smembers() {
        let db = FakeDb::new();
        db.sadd("set:key", "a").await.unwrap();
        db.sadd("set:key", "b").await.unwrap();
        let members = db.smembers("set:key").await.unwrap();
        assert!(members.contains("a"));
        assert!(members.contains("b"));
    }

    #[tokio::test]
    async fn test_fake_db_incr_and_expire() {
        let db = FakeDb::new();
        let v1 = db.incr("counter", 1).await.unwrap();
        let v2 = db.incr("counter", 3).await.unwrap();
        assert_eq!(v1, 1);
        assert_eq!(v2, 4);

        db.set("temp", "value").await.unwrap();
        db.expire("temp", 0).await.unwrap();
        let exists = db.exists("temp").await.unwrap();
        assert!(!exists);
    }

    #[tokio::test]
    async fn test_fake_db_atomic_pipeline() {
        let db = FakeDb::new();
        db.set("key:del", "value").await.unwrap();
        db.sadd("set:key", "a").await.unwrap();

        let ops = vec![
            DbOp::Del("key:del".to_string()),
            DbOp::SRem {
                set_key: "set:key".to_string(),
                member: "a".to_string(),
            },
            DbOp::HSet {
                hash_key: "hash:key".to_string(),
                field: "field".to_string(),
                value: "value".to_string(),
            },
        ];

        db.atomic_pipeline(&ops).await.unwrap();

        let exists = db.exists("key:del").await.unwrap();
        assert!(!exists);
        let members = db.smembers("set:key").await.unwrap();
        assert!(!members.contains("a"));
        let field = db.hget("hash:key", "field").await.unwrap();
        assert_eq!(field, Some("value".to_string()));
    }

    #[tokio::test]
    async fn test_fake_db_scan_match_all() {
        let db = FakeDb::new();
        db.set("svc:one", "1").await.unwrap();
        db.set("svc:two", "2").await.unwrap();
        db.set("other:one", "3").await.unwrap();

        let mut results = db.scan_match_all("svc:*".to_string()).await.unwrap();
        results.sort();
        assert_eq!(results, vec!["svc:one".to_string(), "svc:two".to_string()]);
    }

    #[tokio::test]
    async fn test_fake_db_clear_state() {
        let db = FakeDb::new();
        db.set("key1", "value1").await.unwrap();
        db.sadd("set:key", "a").await.unwrap();
        db.hset("hash:key", "field", "value").await.unwrap();

        db.clear_state().await.unwrap();

        assert!(!db.exists("key1").await.unwrap());
        assert!(!db.exists("set:key").await.unwrap());
        assert!(!db.exists("hash:key").await.unwrap());
        let keys = db.scan_match_all("*".to_string()).await.unwrap();
        assert!(keys.is_empty());
    }

    #[tokio::test]
    async fn test_sismember() {
        let db = FakeDb::new();

        // Member present.
        db.sadd("set:key", "a").await.unwrap();
        db.sadd("set:key", "b").await.unwrap();
        assert!(db.sismember("set:key", "a").await.unwrap());
        assert!(db.sismember("set:key", "b").await.unwrap());

        // Member absent.
        assert!(!db.sismember("set:key", "c").await.unwrap());

        // Key does not exist.
        assert!(!db.sismember("no:such:key", "a").await.unwrap());

        // Wrong type returns an error.
        db.set("string:key", "value").await.unwrap();
        let err = db.sismember("string:key", "a").await.unwrap_err();
        assert_eq!(err.code(), Some("WRONGTYPE"));
    }

    #[tokio::test]
    async fn test_fake_db_type_errors() {
        let db = FakeDb::new();
        db.set("string:key", "value").await.unwrap();

        let err = db.hget("string:key", "field").await.unwrap_err();
        assert_eq!(err.code(), Some("WRONGTYPE"));

        let err = db.smembers("string:key").await.unwrap_err();
        assert_eq!(err.code(), Some("WRONGTYPE"));
    }

    fn make_lock(ident: &str) -> LockDescriptor {
        LockDescriptor::new(
            crate::db::LockType::VsInstance,
            ident.to_string(),
            Duration::from_secs(60),
        )
    }

    // --- acquire_lock, renew_lock, release_lock (lock value per process) ---

    /// An absent lock is taken.
    #[tokio::test]
    async fn test_lock_acquire_fresh() {
        let db = FakeDb::new();
        let lock = make_lock("owner-a");
        assert_eq!(db.acquire_lock(&lock).await.unwrap(), LockAcquired::Taken);
        assert_eq!(
            db.get(lock.key()).await.unwrap().as_deref(),
            Some(lock.value())
        );
    }

    /// The process holding the lock renews it.
    #[tokio::test]
    async fn test_lock_renew_own_lock() {
        let db = FakeDb::new();
        let lock = make_lock("owner-a");
        db.acquire_lock(&lock).await.unwrap();
        assert!(db.renew_lock(&lock).await.unwrap());
    }

    /// A lock held by another identity is refused.
    #[tokio::test]
    async fn test_lock_blocked_by_other_owner() {
        let db = FakeDb::new();
        let lock_a = make_lock("owner-a");
        let lock_b = make_lock("owner-b");
        db.acquire_lock(&lock_a).await.unwrap();
        assert_eq!(
            db.acquire_lock(&lock_b).await.unwrap(),
            LockAcquired::Refused
        );
        assert!(!db.renew_lock(&lock_b).await.unwrap());
    }

    /// A startup acquire takes over a lock an earlier process of the same
    /// identity left behind, at once; the earlier process's renewal then
    /// finds the lock lost, and its release leaves the new lock alone.
    #[tokio::test]
    async fn test_lock_same_identity_start_takes_over() {
        let db = FakeDb::new();
        let earlier = make_lock("owner-a");
        let later = make_lock("owner-a");
        assert_ne!(earlier.value(), later.value(), "one value per process");
        db.acquire_lock(&earlier).await.unwrap();
        assert_eq!(
            db.acquire_lock(&later).await.unwrap(),
            LockAcquired::TakenOver
        );
        assert!(
            !db.renew_lock(&earlier).await.unwrap(),
            "the earlier process lost it"
        );
        assert!(!db.release_lock(&earlier).await.unwrap());
        assert_eq!(
            db.get(later.key()).await.unwrap().as_deref(),
            Some(later.value())
        );
        assert!(db.renew_lock(&later).await.unwrap());
    }

    /// A renewal never takes over, not even a lock of the same identity:
    /// two live processes would trade it back and forth.
    #[tokio::test]
    async fn test_lock_renew_never_takes_over() {
        let db = FakeDb::new();
        let earlier = make_lock("owner-a");
        let later = make_lock("owner-a");
        db.acquire_lock(&later).await.unwrap();
        assert!(!db.renew_lock(&earlier).await.unwrap());
        assert_eq!(
            db.get(later.key()).await.unwrap().as_deref(),
            Some(later.value())
        );
        // Nor does it take an absent lock.
        db.release_lock(&later).await.unwrap();
        assert!(!db.renew_lock(&earlier).await.unwrap());
        assert_eq!(db.get(earlier.key()).await.unwrap(), None);
    }

    /// An expired lock of another identity is taken.
    #[tokio::test(start_paused = true)]
    async fn test_lock_takeover_after_expiry() {
        let db = FakeDb::new();
        let lock_a = make_lock("owner-a");
        let lock_b = make_lock("owner-b");
        db.acquire_lock(&lock_a).await.unwrap();
        // Advance past the 60-second TTL.
        tokio::time::advance(Duration::from_secs(61)).await;
        assert_eq!(db.acquire_lock(&lock_b).await.unwrap(), LockAcquired::Taken);
    }

    /// A released lock can be taken by another identity.
    #[tokio::test]
    async fn test_lock_release_own_lock() {
        let db = FakeDb::new();
        let lock = make_lock("owner-a");
        db.acquire_lock(&lock).await.unwrap();
        assert!(db.release_lock(&lock).await.unwrap());
        let lock_b = make_lock("owner-b");
        assert_eq!(db.acquire_lock(&lock_b).await.unwrap(), LockAcquired::Taken);
    }

    /// A release by another identity leaves the lock held.
    #[tokio::test]
    async fn test_lock_release_not_owner() {
        let db = FakeDb::new();
        let lock_a = make_lock("owner-a");
        let lock_b = make_lock("owner-b");
        db.acquire_lock(&lock_a).await.unwrap();
        assert!(!db.release_lock(&lock_b).await.unwrap());
        assert_eq!(
            db.acquire_lock(&lock_b).await.unwrap(),
            LockAcquired::Refused
        );
    }

    /// Releasing a lock that was never taken succeeds (idempotent).
    #[tokio::test]
    async fn test_lock_release_nonexistent() {
        let db = FakeDb::new();
        let lock = make_lock("owner-a");
        assert!(db.release_lock(&lock).await.unwrap());
    }

    // --- hold_next_commit, land_held (what aborts a late EXEC) ---

    /// Hold a commit on `fence` and `written` in flight. Once it lands it
    /// sets the key "landed".
    async fn hold(db: &FakeDb, fence: &[(String, Option<String>)], written: &[&str]) {
        let op = DbOp::SetBin {
            key: "landed".to_string(),
            value: b"v".to_vec(),
        };
        db.hold_next_commit();
        let unanswered = db.fenced_commit(fence, written, &[op]).await;
        assert!(unanswered.is_err(), "a held commit gets no reply");
    }

    /// Land the commit [hold] held, and check that it applied if and only if
    /// it says so.
    async fn land(db: &FakeDb) -> Fenced {
        let outcome = db.land_held().await.unwrap();
        let applied = db.exists("landed").await.unwrap();
        assert_eq!(applied, outcome == Fenced::Landed, "{outcome:?}");
        outcome
    }

    /// A store with one key of each kind: the string "k", the hash "h" with
    /// the field "f", and the set "s" with the member "m".
    async fn store_with_each_kind() -> FakeDb {
        let db = FakeDb::new();
        db.set("k", "v").await.unwrap();
        db.hset("h", "f", "v").await.unwrap();
        db.sadd("s", "m").await.unwrap();
        db
    }

    /// Writing the value a watched key already holds aborts the commit.
    #[tokio::test]
    async fn test_held_commit_aborts_on_a_same_value_rewrite() {
        let db = store_with_each_kind().await;
        hold(&db, &[], &["k"]).await;
        db.set("k", "v").await.unwrap();
        assert_eq!(land(&db).await, Fenced::Aborted);
    }

    /// A watched key that changed and changed back aborts the commit, also
    /// when it was deleted (alone or with the whole store) in between.
    #[tokio::test]
    async fn test_held_commit_aborts_on_a_change_and_back() {
        for between in ["rewrite", "delete", "clear"] {
            let db = store_with_each_kind().await;
            hold(&db, &[], &["k"]).await;
            match between {
                "rewrite" => db.set("k", "other").await.unwrap(),
                "delete" => db.del("k").await.unwrap(),
                _ => db.clear_state().await.unwrap(),
            }
            db.set("k", "v").await.unwrap();
            assert_eq!(land(&db).await, Fenced::Aborted, "{between}");
        }
    }

    /// A hash can be watched, and a rewrite of a field with its own value
    /// aborts the commit.
    #[tokio::test]
    async fn test_held_commit_aborts_on_a_hash_rewrite() {
        let db = store_with_each_kind().await;
        hold(&db, &[], &["h"]).await;
        db.hset("h", "f", "v").await.unwrap();
        assert_eq!(land(&db).await, Fenced::Aborted);
    }

    /// The fence's keys are watched as the written ones are: a renewal of the
    /// instance lock, or a rewrite of the log position, aborts the commit
    /// though the fence's values still hold.
    #[tokio::test]
    async fn test_held_commit_aborts_on_a_write_to_its_fence() {
        for write in ["renewal", "position"] {
            let db = FakeDb::new();
            let lock = make_lock("owner-a");
            db.acquire_lock(&lock).await.unwrap();
            db.set("position", "7").await.unwrap();
            let fence = [
                (lock.key().to_string(), Some(lock.value().to_string())),
                ("position".to_string(), Some("7".to_string())),
            ];
            hold(&db, &fence, &["position"]).await;
            match write {
                "renewal" => assert!(db.renew_lock(&lock).await.unwrap()),
                _ => db.set("position", "7").await.unwrap(),
            }
            assert_eq!(land(&db).await, Fenced::Aborted, "{write}");
        }
    }

    /// A commit held with a fence that was already wrong still answers that
    /// the fence moved.
    #[tokio::test]
    async fn test_held_commit_with_a_wrong_fence_moved() {
        let db = store_with_each_kind().await;
        hold(&db, &[("k".to_string(), None)], &[]).await;
        assert_eq!(land(&db).await, Fenced::Moved);
    }

    /// A watched key that expires aborts the commit, though nothing wrote it,
    /// whether or not a read has removed the expired entry.
    #[tokio::test(start_paused = true)]
    async fn test_held_commit_aborts_when_a_watched_key_expires() {
        for read_after_expiry in [false, true] {
            let db = FakeDb::new();
            db.set_ex("k", "v", 1).await.unwrap();
            hold(&db, &[], &["k"]).await;
            tokio::time::advance(Duration::from_secs(2)).await;
            if read_after_expiry {
                assert_eq!(db.get("k").await.unwrap(), None);
            }
            assert_eq!(land(&db).await, Fenced::Aborted);
        }
    }

    /// Each command that changes a watched key aborts the commit, and none
    /// that changes nothing does ([FakeDb::touch] has the table).
    #[tokio::test]
    async fn test_held_commit_aborts_only_on_a_change() {
        let text = |s: &str| s.to_string();
        let del = |key: &str| DbOp::Del(text(key));
        let expire = |key: &str| DbOp::ExpireAt {
            key: text(key),
            at: std::time::SystemTime::now() + Duration::from_secs(60),
        };
        let hset_nx = |field: &str| DbOp::HSetNx {
            hash_key: text("h"),
            field: text(field),
            value: text("v"),
        };
        let hset_multiple = DbOp::HSetMultiple {
            hash_key: text("h"),
            field_values: vec![(text("f"), text("v"))],
        };
        let hdel = |field: &str| DbOp::HDel {
            hash_key: text("h"),
            field: text(field),
        };
        let sadd = |member: &str| DbOp::SAdd {
            set_key: text("s"),
            member: text(member),
        };
        let srem = |member: &str| DbOp::SRem {
            set_key: text("s"),
            member: text(member),
        };
        let set_bin = DbOp::SetBin {
            key: text("k"),
            value: b"v".to_vec(),
        };
        let cases = [
            ("no write", vec![], Fenced::Landed),
            ("DEL, absent key", vec![del("none")], Fenced::Landed),
            ("EXPIRE, absent key", vec![expire("none")], Fenced::Landed),
            ("HSETNX, field present", vec![hset_nx("f")], Fenced::Landed),
            ("HDEL, absent field", vec![hdel("none")], Fenced::Landed),
            ("SADD, member present", vec![sadd("m")], Fenced::Landed),
            ("SREM, absent member", vec![srem("none")], Fenced::Landed),
            ("SET", vec![set_bin], Fenced::Aborted),
            ("DEL", vec![del("k")], Fenced::Aborted),
            ("EXPIRE", vec![expire("k")], Fenced::Aborted),
            ("HSETNX", vec![hset_nx("new")], Fenced::Aborted),
            ("HSET, many", vec![hset_multiple], Fenced::Aborted),
            ("HDEL", vec![hdel("f")], Fenced::Aborted),
            ("SADD", vec![sadd("new")], Fenced::Aborted),
            ("SREM", vec![srem("m")], Fenced::Aborted),
        ];
        for (command, ops, expected) in cases {
            let db = store_with_each_kind().await;
            hold(&db, &[], &["k", "h", "s", "none"]).await;
            db.atomic_pipeline(&ops).await.unwrap();
            assert_eq!(land(&db).await, expected, "{command}");
        }
    }

    /// Clearing the store counts for the keys it held, and for no other.
    #[tokio::test]
    async fn test_held_commit_and_a_cleared_store() {
        for (key, expected) in [("k", Fenced::Aborted), ("none", Fenced::Landed)] {
            let db = store_with_each_kind().await;
            hold(&db, &[], &[key]).await;
            db.clear_state().await.unwrap();
            assert_eq!(land(&db).await, expected, "{key}");
        }
    }

    /// An instance-lock call that is refused writes nothing, so it lets the
    /// commit land; a release, or a take-over by a later process, aborts it.
    #[tokio::test]
    async fn test_held_commit_and_the_instance_lock() {
        let cases = [
            ("refused calls", Fenced::Landed),
            ("release", Fenced::Aborted),
            ("take over", Fenced::Aborted),
        ];
        for (call, expected) in cases {
            let db = FakeDb::new();
            let (lock, other) = (make_lock("owner-a"), make_lock("owner-b"));
            db.acquire_lock(&lock).await.unwrap();
            hold(&db, &[], &[lock.key()]).await;
            match call {
                "refused calls" => {
                    let refused = db.acquire_lock(&other).await.unwrap();
                    assert_eq!(refused, LockAcquired::Refused);
                    assert!(!db.renew_lock(&other).await.unwrap());
                    assert!(!db.release_lock(&other).await.unwrap());
                }
                "release" => assert!(db.release_lock(&lock).await.unwrap()),
                _ => {
                    let taken = db.acquire_lock(&make_lock("owner-a")).await.unwrap();
                    assert_eq!(taken, LockAcquired::TakenOver);
                }
            }
            assert_eq!(land(&db).await, expected, "{call}");
        }
    }

    /// The writes with no pipeline op of their own count too: a counter
    /// raised, and a value set with a lifetime.
    #[tokio::test]
    async fn test_held_commit_aborts_on_the_other_writes() {
        for write in ["incr", "set_ex", "set_bin_ex"] {
            let db = FakeDb::new();
            db.set("k", "1").await.unwrap();
            hold(&db, &[], &["k"]).await;
            match write {
                "incr" => assert_eq!(db.incr("k", 1).await.unwrap(), 2),
                "set_ex" => db.set_ex("k", "1", 60).await.unwrap(),
                _ => db.set_bin_ex("k", b"1", 60).await.unwrap(),
            }
            assert_eq!(land(&db).await, Fenced::Aborted, "{write}");
        }
    }

    /// A key already gone at the hold is absent, whatever entry the fake
    /// still keeps for it: deleting it changes nothing, and adding to it
    /// makes a new key.
    #[tokio::test(start_paused = true)]
    async fn test_held_commit_and_a_key_already_expired() {
        for (command, expected) in [("DEL", Fenced::Landed), ("HSETNX", Fenced::Aborted)] {
            let db = store_with_each_kind().await;
            db.expire("h", 1).await.unwrap();
            tokio::time::advance(Duration::from_secs(2)).await;
            hold(&db, &[], &["h"]).await;
            match command {
                "DEL" => db.del("h").await.unwrap(),
                _ => assert!(db.hset_nx("h", "f", "v").await.unwrap()),
            }
            assert_eq!(land(&db).await, expected, "{command}");
        }
    }

    /// A hash or set that loses its last entry is gone, so deleting it then
    /// changes nothing.
    #[tokio::test]
    async fn test_held_commit_and_an_emptied_key() {
        let db = store_with_each_kind().await;
        db.hdel("h", "f").await.unwrap();
        let srem = DbOp::SRem {
            set_key: "s".to_string(),
            member: "m".to_string(),
        };
        db.atomic_pipeline(&[srem]).await.unwrap();
        hold(&db, &[], &["h", "s"]).await;
        db.del("h").await.unwrap();
        db.del("s").await.unwrap();
        assert_eq!(land(&db).await, Fenced::Landed);
    }

    /// An HSET with no field is refused, as ValKey refuses it: it writes
    /// nothing, makes no empty hash, and lets the commit land.
    #[tokio::test]
    async fn test_held_commit_and_a_refused_empty_hset() {
        let db = store_with_each_kind().await;
        hold(&db, &[], &["h", "none"]).await;
        assert!(db.hset_multiple("h", &[]).await.is_err());
        assert!(db.hset_multiple("none", &[]).await.is_err());
        // In a pipeline it is refused as it is queued, so no op applies.
        let del = DbOp::Del("h".to_string());
        let empty = DbOp::HSetMultiple {
            hash_key: "none".to_string(),
            field_values: vec![],
        };
        assert!(db.atomic_pipeline(&[del, empty]).await.is_err());
        assert!(db.exists("h").await.unwrap());
        assert!(!db.exists("none").await.unwrap());
        assert_eq!(land(&db).await, Fenced::Landed);
    }
}
