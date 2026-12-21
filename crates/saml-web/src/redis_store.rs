use std::{
    collections::VecDeque,
    fmt,
    num::TryFromIntError,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime},
};

use redis::{aio::MultiplexedConnection, AsyncConnectionConfig, Client};
use saml_rs::{ReplayCache, ReplayKey, SamlError};
use sha2::{Digest, Sha256};
use tokio::{
    runtime::{Handle, Id},
    sync::OnceCell,
};

use crate::store::{PendingStore, StoreError};

const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RUNTIMES: usize = 512;

struct RuntimeConnection {
    runtime: Id,
    connection: OnceCell<MultiplexedConnection>,
}

/// Shared pending state and replay protection on a single Redis 7 or newer server.
///
/// Point every replica at the same primary, database and namespace. Synchronize
/// the application and Redis clocks. Configure durable writes and
/// `maxmemory-policy noeviction`. Losing a live key during eviction, restart or
/// failover can allow a replay. Redis holds sensitive pending data in plaintext.
/// Restrict access to the database. Grant `EVAL`, `TIME`, `GET`, `GETRANGE`,
/// `SET`, `DEL`, `PEXPIREAT`, `ZADD`, `ZCARD`, `ZREM` and `ZREMRANGEBYLEX`
/// on all store keys. The `redis` feature does not enable TLS. Use a private
/// Unix socket or a separately protected connection.
///
/// Pending operations use Tokio. [`ReplayCache`] methods block and must run on
/// a blocking worker. One Lua script checks all the keys in an SSO exchange
/// before writing any of them. An I/O error can leave writes in place. The
/// store never retries an uncertain operation or falls back to local state.
/// [`ReplayCache::check_and_store_live`] checks expiry against the Redis clock
/// inside the same script as the write.
#[derive(Clone)]
pub struct RedisStore {
    client: Client,
    connections: Arc<Mutex<VecDeque<Arc<RuntimeConnection>>>>,
    namespace: [u8; 32],
    pending_capacity: usize,
}

impl fmt::Debug for RedisStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RedisStore")
            .field("pending_capacity", &self.pending_capacity)
            .finish_non_exhaustive()
    }
}

impl RedisStore {
    /// Configure a store without connecting. Clones share one multiplexed
    /// connection per Tokio runtime. The store caches up to 512 connections
    /// and evicts the oldest when another runtime needs one. Replay calls
    /// outside Tokio use a fresh connection for their temporary runtime.
    ///
    /// Use a stable, nonempty `namespace` and the same `pending_capacity` on
    /// every replica. The limit applies to pending exchanges across the whole
    /// namespace. Set the Redis memory limit to bound replay storage.
    /// Connection and I/O timeouts are two seconds each to limit how long an
    /// unresponsive server can occupy a worker.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Unavailable`] for an invalid URL or empty namespace.
    pub fn new(url: &str, namespace: &str, pending_capacity: usize) -> Result<Self, StoreError> {
        if namespace.trim().is_empty() {
            return Err(StoreError::unavailable("empty Redis namespace"));
        }
        Ok(Self {
            connections: Arc::default(),
            client: Client::open(url).map_err(StoreError::unavailable)?,
            namespace: Sha256::digest(namespace).into(),
            pending_capacity,
        })
    }

    async fn connect(&self) -> redis::RedisResult<MultiplexedConnection> {
        let config = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(IO_TIMEOUT))
            .set_response_timeout(Some(IO_TIMEOUT));
        self.client
            .get_multiplexed_async_connection_with_config(&config)
            .await
    }

    fn runtime_connection(&self) -> redis::RedisResult<Arc<RuntimeConnection>> {
        let runtime = Handle::current().id();
        let mut entries = self
            .connections
            .lock()
            .map_err(|_| std::io::Error::other("Redis connection cache poisoned"))?;
        if let Some(entry) = entries.iter().find(|entry| entry.runtime == runtime) {
            return Ok(Arc::clone(entry));
        }
        if entries.len() == MAX_RUNTIMES {
            entries.pop_front();
        }
        let entry = Arc::new(RuntimeConnection {
            runtime,
            connection: OnceCell::new(),
        });
        entries.push_back(Arc::clone(&entry));
        Ok(entry)
    }

    async fn query<T: redis::FromRedisValue>(&self, command: &redis::Cmd) -> redis::RedisResult<T> {
        let entry = self.runtime_connection()?;
        let connection = tokio::time::timeout(
            IO_TIMEOUT,
            entry.connection.get_or_try_init(|| self.connect()),
        )
        .await
        .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        let result = command.query_async(&mut connection.clone()).await;
        if result.is_err() {
            if let Ok(mut entries) = self.connections.lock() {
                entries.retain(|cached| !Arc::ptr_eq(cached, &entry));
            }
        }
        result
    }

    fn key(&self, family: &[u8], key: &str) -> Vec<u8> {
        [
            b"saml-rs-axum:",
            family,
            &self.namespace,
            &Sha256::digest(key)[..],
        ]
        .concat()
    }
}

// Redis TIME has microsecond precision and PXAT takes whole milliseconds.
// Fixed-width nanoseconds sort exactly in Lua. Round the cleanup deadline up.
fn timestamp(time: SystemTime) -> Result<(String, i64), TryFromIntError> {
    let nanos = time
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    Ok((
        format!("{nanos:029}"),
        i64::try_from(nanos.div_ceil(1_000_000))?,
    ))
}

const INSERT: &str = r"
local now = string.format('%020d%06d000', unpack(redis.call('TIME')))
if ARGV[1] > now then now = ARGV[1] end
local deadline, ttl, capacity, value = ARGV[2], ARGV[3], tonumber(ARGV[4]), ARGV[5]
if deadline <= now then return 'expired' end
local key, index = KEYS[1], KEYS[2]
if redis.call('GETRANGE', key, 0, #now - 1) > now then return 'conflict' end
if not redis.acl_check_cmd('SET', key, deadline .. value, 'PXAT', ttl)
    or not redis.acl_check_cmd('ZADD', index, 0, deadline .. key)
    or not redis.acl_check_cmd('PEXPIREAT', index, ttl, 'NX')
    or not redis.acl_check_cmd('PEXPIREAT', index, ttl, 'GT') then
    return redis.error_reply('SAML_WRITE_DENIED missing pending write permission')
end
redis.call('ZREMRANGEBYLEX', index, '-', '[' .. now .. string.char(255))
if redis.call('ZCARD', index) >= capacity then return 'full' end
redis.call('ZADD', index, 0, deadline .. key)
redis.call('PEXPIREAT', index, ttl, 'NX')
redis.call('PEXPIREAT', index, ttl, 'GT')
redis.call('SET', key, deadline .. value, 'PXAT', ttl)
return 'inserted'
";

const TAKE: &str = r"
local key, index = KEYS[1], KEYS[2]
local record = redis.call('GET', key)
if not record then return false end
local now = string.format('%020d%06d000', unpack(redis.call('TIME')))
local deadline = string.sub(record, 1, #now)
if not redis.acl_check_cmd('DEL', key) or not redis.acl_check_cmd('ZREM', index, deadline .. key) then
    return redis.error_reply('SAML_REMOVE_DENIED missing pending removal permission')
end
local removed = redis.call('ZREM', index, deadline .. key)
redis.call('DEL', key)
if deadline <= now or deadline <= ARGV[1] then return false end
if removed ~= 1 then return redis.error_reply('missing pending index entry') end
return string.sub(record, #now + 1)
";

#[async_trait::async_trait]
impl PendingStore for RedisStore {
    async fn insert(
        &self,
        key: &str,
        value: Vec<u8>,
        now: SystemTime,
        expires_at: SystemTime,
    ) -> Result<(), StoreError> {
        let (now, _) = timestamp(now).map_err(StoreError::unavailable)?;
        let (deadline, expires_ms) = timestamp(expires_at).map_err(StoreError::unavailable)?;
        let status: String = self
            .query(
                redis::cmd("EVAL")
                    .arg(INSERT)
                    .arg(2)
                    .arg(self.key(b"pending:", key))
                    .arg(self.key(b"expirations:", ""))
                    .arg(now)
                    .arg(deadline)
                    .arg(expires_ms)
                    .arg(self.pending_capacity)
                    .arg(value),
            )
            .await
            .map_err(StoreError::unavailable)?;
        match status.as_str() {
            "inserted" => Ok(()),
            "full" => Err(StoreError::Full),
            "conflict" => Err(StoreError::Conflict),
            "expired" => Err(StoreError::unavailable("pending deadline has passed")),
            _ => Err(StoreError::unavailable("unexpected Redis insert result")),
        }
    }

    async fn take(&self, key: &str, now: SystemTime) -> Result<Option<Vec<u8>>, StoreError> {
        let (now, _) = timestamp(now).map_err(StoreError::unavailable)?;
        self.query(
            redis::cmd("EVAL")
                .arg(TAKE)
                .arg(2)
                .arg(self.key(b"pending:", key))
                .arg(self.key(b"expirations:", ""))
                .arg(now),
        )
        .await
        .map_err(StoreError::unavailable)
    }
}

const REPLAY: &str = r"
local now = string.format('%020d%06d000', unpack(redis.call('TIME')))
local writes = {}
for i, key in ipairs(KEYS) do
    local deadline, kind = ARGV[3*i-2], ARGV[3*i]
    if kind == 'live' and deadline <= now then return -2 end
    local existing = redis.call('GET', key)
    if existing and (#existing ~= #now or not string.match(existing, '^%d+$')) then
        return redis.error_reply('invalid replay deadline')
    end
    if writes[key] or (existing and existing > now) then return i end
    if deadline > now then
        if not redis.acl_check_cmd('SET', key, deadline, 'PXAT', ARGV[3*i-1]) then
            return redis.error_reply('missing replay write permission')
        end
        writes[key] = i
    elseif kind == 'assertion' then
        return -1
    end
end
for key, i in pairs(writes) do
    redis.call('SET', key, ARGV[3*i-2], 'PXAT', ARGV[3*i-1])
end
return 0
";

impl ReplayCache for RedisStore {
    fn check_and_store(&mut self, key: ReplayKey, expires_at: SystemTime) -> Result<(), SamlError> {
        self.store_replay(&[(key, expires_at)], false)
    }

    fn check_and_store_sso(
        &mut self,
        response: (ReplayKey, SystemTime),
        mut assertions: Vec<(ReplayKey, SystemTime)>,
    ) -> Result<(), SamlError> {
        assertions.insert(0, response);
        self.store_replay(&assertions, false)
    }

    fn check_and_store_live(
        &mut self,
        key: ReplayKey,
        expires_at: SystemTime,
    ) -> Result<(), SamlError> {
        self.store_replay(&[(key, expires_at)], true)
    }
}

impl RedisStore {
    fn store_replay(
        &self,
        records: &[(ReplayKey, SystemTime)],
        require_live: bool,
    ) -> Result<(), SamlError> {
        let mut command = redis::cmd("EVAL");
        command.arg(REPLAY).arg(records.len());
        for (key, _) in records {
            command.arg(self.key(b"replay:", &key.cache_key()));
        }
        for (key, expires_at) in records {
            let (deadline, expires_ms) =
                timestamp(*expires_at).map_err(SamlError::replay_cache_unavailable)?;
            let kind = if require_live {
                "live"
            } else if matches!(key, ReplayKey::Assertion(_)) {
                "assertion"
            } else {
                "message"
            };
            command.arg(deadline).arg(expires_ms).arg(kind);
        }
        match self.execute(command)? {
            0 => Ok(()),
            -1 => Err(SamlError::replay_cache_unavailable(
                "assertion replay deadline has passed",
            )),
            -2 => Err(SamlError::replay_expired()),
            index => {
                let index = usize::try_from(index).map_err(SamlError::replay_cache_unavailable)?;
                let (key, _) = records.get(index - 1).ok_or_else(|| {
                    SamlError::replay_cache_unavailable("unexpected Redis replay result")
                })?;
                Err(SamlError::ReplayDetected { key: key.clone() })
            }
        }
    }

    fn execute(&self, command: redis::Cmd) -> Result<i64, SamlError> {
        // redis-rs's synchronous UnixStream::connect ignores the connection timeout.
        if let Ok(runtime) = Handle::try_current() {
            let store = self.clone();
            let (send, receive) = std::sync::mpsc::sync_channel(1);
            let task = runtime.spawn(async move {
                let _ = send.send(store.query::<i64>(&command).await);
            });
            return receive
                .recv_timeout(IO_TIMEOUT * 2)
                .map_err(|error| {
                    task.abort();
                    SamlError::replay_cache_unavailable(error)
                })?
                .map_err(SamlError::replay_cache_unavailable);
        }
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(SamlError::replay_cache_unavailable)?;
        let result = runtime.block_on(async {
            let mut connection = self.connect().await?;
            command.query_async(&mut connection).await
        });
        runtime.shutdown_background();
        result.map_err(SamlError::replay_cache_unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires SAML_RS_REDIS_URL with CLIENT ID and CLIENT KILL"]
    fn clones_share_only_live_runtime_connections() -> Result<(), Box<dyn std::error::Error>> {
        let url = std::env::var("SAML_RS_REDIS_URL")?;
        let store = RedisStore::new(&url, &getrandom::u64()?.to_string(), 1)?;
        let runtimes = (0..9)
            .map(|_| {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut id = redis::cmd("CLIENT");
        id.arg("ID");
        let mut ids = Vec::new();
        for runtime in &runtimes {
            let connection = runtime.block_on(store.query::<u64>(&id))?;
            assert!(!ids.contains(&connection));
            ids.push(connection);
        }
        let clone = store.clone();
        for (runtime, expected) in runtimes.iter().zip(&ids) {
            assert_eq!(runtime.block_on(clone.query::<u64>(&id))?, *expected);
        }

        let first = &runtimes[0];
        let original = ids[0];
        let mut admin = redis::Client::open(url)?.get_connection()?;
        let killed: u64 = redis::cmd("CLIENT")
            .arg("KILL")
            .arg("ID")
            .arg(original)
            .query(&mut admin)?;
        assert_eq!(killed, 1);
        let now = SystemTime::UNIX_EPOCH;
        assert!(matches!(
            first.block_on(store.take("missing", now)),
            Err(StoreError::Unavailable(_))
        ));
        assert_eq!(first.block_on(store.take("missing", now))?, None);
        Ok(())
    }
}
