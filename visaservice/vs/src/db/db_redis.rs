use redis::AsyncCommands;
use redis::Script;
use std::collections::{HashMap, HashSet};
use tokio::sync::Mutex;

use crate::db::{DbConnection, DbOp, DbResult, Fenced, LockAcquired, LockDescriptor};

/// The connection the journal's applier commits on
/// ([DbConnection::fenced_commit]). Not a `ConnectionManager`: that one
/// reconnects by itself, and an EXEC it sent on a new connection would run
/// with no WATCH, unconditionally.
pub type ApplierConn = redis::aio::MultiplexedConnection;

/// How long the applier's connection waits for a reply before the commit
/// counts as unanswered, as the `ConnectionManager`'s default.
const APPLIER_RESPONSE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// How long opening the applier's connection may take.
const APPLIER_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1);

pub struct RedisDb {
    client: redis::Client,
    mgr: redis::aio::ConnectionManager,
    locks: Mutex<HashSet<LockDescriptor>>,
    /// The applier's own connection, once opened; `None` after an error
    /// dropped it ([DbConnection::fenced_commit]).
    applier: Mutex<Option<ApplierConn>>,
}

impl RedisDb {
    /// The store behind `client`: every command but the journal's commits
    /// goes through `mgr`, a connection manager over the same client.
    pub fn new(client: redis::Client, mgr: redis::aio::ConnectionManager) -> Self {
        RedisDb {
            client,
            mgr,
            locks: Mutex::new(HashSet::new()),
            applier: Mutex::new(None),
        }
    }

    /// Open a new connection for the applier ([ApplierConn]).
    pub async fn open_applier_conn(&self) -> DbResult<ApplierConn> {
        let config = redis::AsyncConnectionConfig::new()
            .set_connection_timeout(Some(APPLIER_CONNECT_TIMEOUT))
            .set_response_timeout(Some(APPLIER_RESPONSE_TIMEOUT));
        self.client
            .get_multiplexed_async_connection_with_config(&config)
            .await
    }

    /// Clear a lock from redis.
    /// Returns TRUE if we were able to release a lock specified by the descriptor, or if no lock exists.
    /// Returns FALSE only if the lock exists and is not "ours".
    async fn release_lock_in_redis(&self, desc: &LockDescriptor) -> DbResult<bool> {
        let mut conn = self.mgr.clone();
        let script = Script::new(
            r"
                local current = redis.call('GET', KEYS[1])
                if current == false then
                    return 2
                elseif current == ARGV[1] then
                    return redis.call('DEL', KEYS[1])
                else
                    return 0
                end
        ",
        );
        // Script returns:
        //   0 if lock exists but is not ours
        //   1 if lock existed, was ours and was deleted
        //   2 if lock didn't exist to begin with

        let res: i64 = script
            .key(&desc.key)
            .arg(&desc.value)
            .invoke_async(&mut conn)
            .await?;
        Ok(res >= 1)
    }
}

#[async_trait::async_trait]
impl DbConnection for RedisDb {
    async fn exists(&self, key: &str) -> DbResult<bool> {
        let mut conn = self.mgr.clone();
        let foo: bool = conn.exists(key).await?;
        Ok(foo)
    }

    async fn set(&self, key: &str, value: &str) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.set(key, value).await?;
        Ok(())
    }

    async fn set_ex(&self, key: &str, value: &str, seconds: u64) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.set_ex(key, value, seconds).await?;
        Ok(())
    }

    async fn get(&self, key: &str) -> DbResult<Option<String>> {
        let mut conn = self.mgr.clone();
        let res: Option<String> = conn.get(key).await?;
        Ok(res)
    }

    async fn set_bin(&self, key: &str, value: &[u8]) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.set(key, value).await?;
        Ok(())
    }

    async fn set_bin_ex(&self, key: &str, value: &[u8], seconds: u64) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.set_ex(key, value, seconds).await?;
        Ok(())
    }

    async fn get_bin(&self, key: &str) -> DbResult<Vec<u8>> {
        let mut conn = self.mgr.clone();
        let res: Vec<u8> = conn.get(key).await?;
        Ok(res)
    }

    async fn del(&self, key: &str) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.del(key).await?;
        Ok(())
    }

    async fn smembers(&self, key: &str) -> DbResult<HashSet<String>> {
        let mut conn = self.mgr.clone();
        let res: HashSet<String> = conn.smembers(key).await?;
        Ok(res)
    }

    async fn sismember(&self, key: &str, member: &str) -> DbResult<bool> {
        let mut conn = self.mgr.clone();
        let res: bool = conn.sismember(key, member).await?;
        Ok(res)
    }

    async fn hget(&self, key: &str, field: &str) -> DbResult<Option<String>> {
        let mut conn = self.mgr.clone();
        let res: Option<String> = conn.hget(key, field).await?;
        Ok(res)
    }

    async fn hgetall(&self, key: String) -> DbResult<HashMap<String, String>> {
        let mut conn = self.mgr.clone();
        let res: HashMap<String, String> = conn.hgetall(key).await?;
        Ok(res)
    }

    async fn hset(&self, key: &str, field: &str, value: &str) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.hset(key, field, value).await?;
        Ok(())
    }

    async fn hset_nx(&self, key: &str, field: &str, value: &str) -> DbResult<bool> {
        let mut conn = self.mgr.clone();
        // Redis HSETNX returns 1 when the field was set by this call, 0 when it
        // already existed; surface that as the claim result.
        let set: bool = conn.hset_nx(key, field, value).await?;
        Ok(set)
    }

    async fn hset_multiple(&self, key: &str, field_values: &[(&str, &str)]) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.hset_multiple(key, field_values).await?;
        Ok(())
    }

    async fn hdel(&self, key: &str, field: &str) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.hdel(key, field).await?;
        Ok(())
    }

    async fn sadd(&self, key: &str, member: &str) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.sadd(key, member).await?;
        Ok(())
    }

    async fn incr(&self, key: &str, by: u64) -> DbResult<u64> {
        let mut conn = self.mgr.clone();
        let res: u64 = conn.incr(key, by).await?;
        Ok(res)
    }

    async fn expire(&self, key: &str, seconds: i64) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.expire(key, seconds).await?;
        Ok(())
    }

    async fn atomic_pipeline(&self, ops: &[DbOp]) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = pipeline_of(ops).query_async(&mut conn).await?;
        Ok(())
    }

    async fn fenced_commit(
        &self,
        fence: &[(String, Option<String>)],
        ops: &[DbOp],
    ) -> DbResult<Fenced> {
        let mut slot = self.applier.lock().await;
        // Taken out while in use: if this call is dropped part way, or fails,
        // the connection goes with it and is never used again.
        let mut conn = match slot.take() {
            Some(conn) => conn,
            None => self.open_applier_conn().await?,
        };
        let fenced = fenced_commit_on(&mut conn, fence, ops).await?;
        *slot = Some(conn);
        Ok(fenced)
    }

    async fn key_types(&self, keys: &[String]) -> DbResult<Vec<String>> {
        let mut pipe = redis::pipe();
        for key in keys {
            pipe.cmd("TYPE").arg(key);
        }
        let mut conn = self.mgr.clone();
        pipe.query_async(&mut conn).await
    }

    async fn scan_match_all(&self, pattern: String) -> DbResult<Vec<String>> {
        let mut conn = self.mgr.clone();
        let mut results = Vec::new();

        // Redis SCAN_MATCH can return duplicate keys so we de-dupe before returning.
        let mut seen = HashSet::new();

        let mut iter: redis::AsyncIter<String> = conn.scan_match(pattern).await?;
        while let Some(key_res) = iter.next_item().await {
            let key = key_res?;
            if seen.insert(key.clone()) {
                results.push(key);
            }
        }

        Ok(results)
    }

    async fn clear_state(&self) -> DbResult<()> {
        let mut conn = self.mgr.clone();
        let _: () = conn.flushdb().await?;
        Ok(())
    }

    async fn shutdown_cleanup(&self) -> DbResult<()> {
        // Note that this holds the lock across the redis I/O calls. Best
        // effort: every lock is tried, and the last error is returned.
        let mut released = Ok(());
        for ldesc in self.locks.lock().await.drain() {
            if let Err(e) = self.release_lock_in_redis(&ldesc).await {
                released = Err(e);
            }
        }
        released
    }

    async fn acquire_lock(&self, desc: &LockDescriptor) -> DbResult<LockAcquired> {
        // Note that this holds the lock across the redis I/O call.
        let mut locks_guard = self.locks.lock().await;
        let mut conn = self.mgr.clone();
        // ARGV: our value, the timeout in ms, the length of the token that
        // starts every value, and our identity.
        let script = Script::new(
            r"
                local current = redis.call('GET', KEYS[1])
                local token_len = tonumber(ARGV[3])
                if current == false then
                    redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
                    return 1
                elseif string.sub(current, token_len + 1, token_len + 1) == ':'
                    and string.sub(current, token_len + 2) == ARGV[4] then
                    -- An earlier process of this identity: take it over.
                    redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
                    return 2
                else
                    -- Another identity holds it.
                    return 0
                end
            ",
        );
        let res: i64 = script
            .key(&desc.key)
            .arg(&desc.value)
            .arg(desc.timeout.as_millis() as u64)
            .arg(LockDescriptor::TOKEN_LEN)
            .arg(&desc.ident)
            .invoke_async(&mut conn)
            .await?;
        let taken = match res {
            1 => LockAcquired::Taken,
            2 => LockAcquired::TakenOver,
            _ => return Ok(LockAcquired::Refused),
        };
        locks_guard.insert(desc.clone());
        Ok(taken)
    }

    async fn renew_lock(&self, desc: &LockDescriptor) -> DbResult<bool> {
        let mut conn = self.mgr.clone();
        let script = Script::new(
            r"
                if redis.call('GET', KEYS[1]) == ARGV[1] then
                    redis.call('PEXPIRE', KEYS[1], ARGV[2])
                    return 1
                end
                return 0
            ",
        );
        let res: i64 = script
            .key(&desc.key)
            .arg(&desc.value)
            .arg(desc.timeout.as_millis() as u64)
            .invoke_async(&mut conn)
            .await?;
        Ok(res == 1)
    }

    async fn release_lock(&self, desc: &LockDescriptor) -> DbResult<bool> {
        // Note that this holds the lock across the redis I/O call.
        let mut locks_guard = self.locks.lock().await;
        let released = self.release_lock_in_redis(desc).await?;

        // May as well remove from our memory since it definately isn't in the DB.
        locks_guard.remove(desc);

        // Note: LUA script returns 2 when lock doesn't exist to begin with.
        Ok(released)
    }
}

/// The redis pipeline for [DbConnection::atomic_pipeline]: `ops` in order, as one
/// MULTI/EXEC transaction, so a dropped connection or a crash never leaves part of
/// them applied (zl-zipline#290).
fn pipeline_of(ops: &[DbOp]) -> redis::Pipeline {
    let mut piper = redis::pipe();
    piper.atomic();
    for op in ops {
        match op {
            DbOp::Del(key) => {
                piper.del(key);
            }
            DbOp::SetBin { key, value } => {
                piper.set(key, value.as_slice());
            }
            DbOp::SRem { set_key, member } => {
                piper.srem(set_key, member);
            }
            DbOp::SAdd { set_key, member } => {
                piper.sadd(set_key, member);
            }
            DbOp::HSetNx {
                hash_key,
                field,
                value,
            } => {
                piper.hset_nx(hash_key, field, value);
            }
            DbOp::HSet {
                hash_key,
                field,
                value,
            } => {
                piper.hset(hash_key, field, value);
            }
            DbOp::HSetMultiple {
                hash_key,
                field_values,
            } => {
                piper.hset_multiple(hash_key, field_values);
            }
            DbOp::ExpireAt { key, at } => {
                // Sent as the time left on this host's clock, worked out at
                // each send: a store whose clock differs keeps the lifetime,
                // and a commit sent again later does not extend it.
                piper.pexpire(key, millis_until(*at));
            }
            DbOp::HDel { hash_key, field } => {
                piper.hdel(hash_key, field);
            }
        }
    }
    piper
}

/// The milliseconds from now until `at`, for PEXPIRE; 0 (the key is deleted)
/// for a time already past.
fn millis_until(at: std::time::SystemTime) -> i64 {
    at.duration_since(std::time::SystemTime::now())
        .map_or(0, |left| {
            i64::try_from(left.as_millis()).unwrap_or(i64::MAX)
        })
}

/// The first half of a fenced commit on `conn`: WATCH the keys of `fence`,
/// then read them. Whether they hold the values given with them; if not, the
/// watch is dropped again.
pub(crate) async fn watch_fence(
    conn: &mut ApplierConn,
    fence: &[(String, Option<String>)],
) -> DbResult<bool> {
    let keys: Vec<&str> = fence.iter().map(|(key, _)| key.as_str()).collect();
    // One round trip: the store runs the WATCH before the reads that follow
    // it in the pipeline. GET, not MGET: MGET answers nil for a key of
    // another kind, which would pass for an absent key; GET fails on it.
    let mut reads = redis::pipe();
    reads.cmd("WATCH").arg(&keys).ignore();
    for key in &keys {
        reads.get(key);
    }
    let held: Vec<Option<String>> = reads.query_async(conn).await?;
    let expected = fence.iter().map(|(_, value)| value);
    if held.iter().eq(expected) {
        return Ok(true);
    }
    let _: () = redis::cmd("UNWATCH").query_async(conn).await?;
    Ok(false)
}

/// The second half: send `ops` as one MULTI/EXEC on `conn`, which holds the
/// watch [watch_fence] set. [Fenced::Aborted] if the store refused to run it
/// because a watched key changed (EXEC answered nil).
pub(crate) async fn exec_fenced(conn: &mut ApplierConn, ops: &[DbOp]) -> DbResult<Fenced> {
    let ran: Option<redis::Value> = pipeline_of(ops).query_async(conn).await?;
    Ok(match ran {
        Some(_) => Fenced::Landed,
        None => Fenced::Aborted,
    })
}

/// A whole fenced commit on `conn` ([DbConnection::fenced_commit]).
async fn fenced_commit_on(
    conn: &mut ApplierConn,
    fence: &[(String, Option<String>)],
    ops: &[DbOp],
) -> DbResult<Fenced> {
    if !watch_fence(conn, fence).await? {
        return Ok(Fenced::Moved);
    }
    exec_fenced(conn, ops).await
}

#[cfg(test)]
mod tests {
    use super::*;

    /// zl-zipline#290 (local codex P1): `atomic_pipeline` must be atomic, as its
    /// callers rely on (e.g. a policy write's container, `phash` and `vinst`), so it
    /// is sent as one MULTI/EXEC transaction, not as separate commands.
    #[test]
    fn test_atomic_pipeline_is_a_transaction() {
        let packed = pipeline_of(&[DbOp::HSet {
            hash_key: "policy:current".into(),
            field: "vinst".into(),
            value: "2".into(),
        }])
        .get_packed_pipeline();
        let text = String::from_utf8_lossy(&packed);
        assert!(text.contains("MULTI") && text.contains("EXEC"), "{text}");
    }
}
