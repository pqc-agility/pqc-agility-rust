//! Connection settings, a bounded connection pool, and TLS.

use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use postgres::types::Type;
use postgres::{Client, NoTls};
use pqc_agility_core::credentials::DatabaseCredentials;
use pqc_agility_core::engine::{StoreError, StoreResult};
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_postgres_rustls::MakeRustlsConnect;
use zeroize::Zeroizing;

use crate::revocation::RevocationChecked;
use crate::timed::TimedTls;
use crate::{db, ident};

/// Connection settings. [`PgConfig::from_env`] reads them from the environment.
#[derive(Clone)]
pub struct PgConfig {
    /// Host name or address.
    pub host: String,
    /// Port.
    pub port: u16,
    /// Database holding the schemas.
    pub database: String,
    /// User (a member of `pqca_runtime`, or of the provisioning or erasure role).
    pub user: String,
    /// Password.
    pub password: Zeroizing<String>,
    /// Metadata schema.
    pub keys_schema: String,
    /// Mode C schema.
    pub subject_schema: String,
    /// Application schema holding the wire replay tables (optional).
    pub app_schema: Option<String>,
    /// `created_by_sm_memb_id` / `last_updated_by_sm_memb_id` for rows this service writes.
    pub actor_id: String,
    /// Require TLS (default; certificate and host name verified). Disable only for local
    /// development.
    pub require_tls: bool,
    /// PEM file with the CA certificates to trust (default: the Mozilla root set).
    pub ca_file: Option<PathBuf>,
    /// PEM file with certificate revocation lists (`{prefix}_CRL_FILE`), checked on every new
    /// connection: a revoked server certificate, a list past its next update time, or no list
    /// from an authority in the server's chain refuses the connection. Read again when it
    /// changes. Not set: no revocation check (short-lived server certificates are then the
    /// control).
    pub crl_file: Option<PathBuf>,
    /// A TLS client certificate for the server to authenticate this service
    /// (`{prefix}_CLIENT_CERT_FILE`, the PEM certificate chain, and `{prefix}_CLIENT_KEY_FILE`,
    /// its PEM private key; both or neither). The server decides whether it requires one.
    pub client_cert: Option<(PathBuf, PathBuf)>,
    /// Lowest TLS version (`{prefix}_TLS_MIN_VERSION`, `1.2` or `1.3`). `None` (not set): TLS 1.2
    /// or 1.3; the production profile of `pqc-agility` then requires TLS 1.3, the only version
    /// with the post-quantum hybrid key exchange. `Some(true)`: TLS 1.3 only. `Some(false)`: TLS 1.2
    /// allowed explicitly, for a server without TLS 1.3.
    pub tls13_only: Option<bool>,
    /// Largest pool size.
    pub pool_max: usize,
    /// Longest time to connect, to wait for a free connection, and for one statement to run. A
    /// server that disappeared from the network is noticed a few seconds after this time.
    pub timeout: Duration,
    /// Credentials that change over time (for example Vault / OpenBao dynamic database users);
    /// when set, they replace `user` and `password`, and connections are retired when their
    /// credentials are due for renewal.
    pub credentials: Option<Arc<dyn DatabaseCredentials>>,
}

impl std::fmt::Debug for PgConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PgConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("require_tls", &self.require_tls)
            .field("tls13_only", &self.tls13_only)
            .finish_non_exhaustive()
    }
}

impl PgConfig {
    /// Defaults: port 5432, database `pqca`, the standard schema names, TLS required, pool of
    /// 10, 5-second timeouts.
    pub fn new(
        host: impl Into<String>,
        user: impl Into<String>,
        password: impl Into<String>,
        actor_id: impl Into<String>,
    ) -> Self {
        Self {
            host: host.into(),
            port: 5432,
            database: "pqca".into(),
            user: user.into(),
            password: Zeroizing::new(password.into()),
            keys_schema: "security_keys".into(),
            subject_schema: "security_subject_keys".into(),
            app_schema: None,
            actor_id: actor_id.into(),
            require_tls: true,
            tls13_only: None,
            ca_file: None,
            crl_file: None,
            client_cert: None,
            pool_max: 10,
            timeout: Duration::from_secs(5),
            credentials: None,
        }
    }

    /// Reads `{prefix}_HOST`, `{prefix}_PORT`, `{prefix}_DATABASE`, `{prefix}_USER`,
    /// `{prefix}_PASSWORD_FILE` (preferred) or `{prefix}_PASSWORD`, `{prefix}_ACTOR_ID`,
    /// `{prefix}_APP_SCHEMA`, `{prefix}_KEYS_SCHEMA`, `{prefix}_SUBJECT_SCHEMA`,
    /// `{prefix}_REQUIRE_TLS` (`false` to disable), `{prefix}_CA_FILE`, `{prefix}_CRL_FILE`,
    /// `{prefix}_CLIENT_CERT_FILE` and `{prefix}_CLIENT_KEY_FILE`, `{prefix}_POOL_MAX`,
    /// `{prefix}_TIMEOUT_MS`.
    pub fn from_env(prefix: &str) -> StoreResult<Self> {
        Self::from_lookup(prefix, |name| std::env::var(name).ok())
    }

    /// [`Self::from_env`], with each variable read through `get`.
    fn from_lookup(prefix: &str, get: impl Fn(&str) -> Option<String>) -> StoreResult<Self> {
        let var = |name: &str| get(&format!("{prefix}_{name}")).filter(|v| !v.is_empty());
        let need = |name: &'static str| {
            var(name).ok_or(StoreError::invalid_input(format!(
                "{prefix}_{name} is required"
            )))
        };
        let password = match var("PASSWORD_FILE") {
            Some(path) => {
                let raw = Zeroizing::new(std::fs::read_to_string(&path).map_err(|_| {
                    StoreError::invalid_input(format!(
                        "{prefix}_PASSWORD_FILE cannot be read: {path}"
                    ))
                })?);
                raw.trim_end_matches(['\r', '\n']).to_owned()
            }
            // Optional here: dynamic credentials may supply them (checked when the pool opens).
            None => var("PASSWORD").unwrap_or_default(),
        };
        let mut c = Self::new(
            need("HOST")?,
            var("USER").unwrap_or_default(),
            password,
            need("ACTOR_ID")?,
        );
        if let Some(p) = var("PORT") {
            c.port = p.parse().map_err(|_| {
                StoreError::invalid_input(format!("{prefix}_PORT must be a port number"))
            })?;
        }
        if let Some(d) = var("DATABASE") {
            c.database = d;
        }
        let raw = |name: &str| get(&format!("{prefix}_{name}"));
        c.app_schema = schema_setting(prefix, "APP_SCHEMA", raw("APP_SCHEMA"))?;
        if let Some(s) = schema_setting(prefix, "KEYS_SCHEMA", raw("KEYS_SCHEMA"))? {
            c.keys_schema = s;
        }
        if let Some(s) = schema_setting(prefix, "SUBJECT_SCHEMA", raw("SUBJECT_SCHEMA"))? {
            c.subject_schema = s;
        }
        c.require_tls = var("REQUIRE_TLS").is_none_or(|v| v != "false");
        c.ca_file = var("CA_FILE").map(PathBuf::from);
        c.crl_file = var("CRL_FILE").map(PathBuf::from);
        c.client_cert = match (var("CLIENT_CERT_FILE"), var("CLIENT_KEY_FILE")) {
            (None, None) => None,
            (Some(cert), Some(key)) => Some((PathBuf::from(cert), PathBuf::from(key))),
            _ => {
                return Err(StoreError::invalid_input(format!(
                    "{prefix}_CLIENT_CERT_FILE and {prefix}_CLIENT_KEY_FILE are set together"
                )));
            }
        };
        c.tls13_only = match var("TLS_MIN_VERSION").as_deref() {
            None => None,
            Some("1.3") => Some(true),
            Some("1.2") => Some(false),
            Some(_) => {
                return Err(StoreError::invalid_input(format!(
                    "{prefix}_TLS_MIN_VERSION must be 1.2 or 1.3"
                )));
            }
        };
        if let Some(n) = var("POOL_MAX") {
            c.pool_max = n.parse().map_err(|_| {
                StoreError::invalid_input(format!("{prefix}_POOL_MAX must be a number"))
            })?;
        }
        if let Some(ms) = var("TIMEOUT_MS") {
            c.timeout = Duration::from_millis(ms.parse().map_err(|_| {
                StoreError::invalid_input(format!("{prefix}_TIMEOUT_MS must be a number"))
            })?);
        }
        Ok(c)
    }

    /// Opens a connection pool with these settings.
    pub fn pool(&self) -> StoreResult<PgPool> {
        for schema in [
            Some(&self.keys_schema),
            Some(&self.subject_schema),
            self.app_schema.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            ident(schema)?;
        }
        if !pqc_agility_core::ids::is_canonical_uuid(&self.actor_id) {
            return Err(StoreError::invalid_input(
                "ACTOR_ID must be a lowercase UUID",
            ));
        }
        // With a client certificate, the server may authenticate by the certificate alone
        // (`cert` in pg_hba.conf), so the password may be empty.
        if self.credentials.is_none()
            && (self.user.is_empty() || (self.password.is_empty() && self.client_cert.is_none()))
        {
            return Err(StoreError::invalid_input(
                "USER and PASSWORD (or a client certificate, or dynamic credentials) are required",
            ));
        }
        let mut config = postgres::Config::new();
        config
            .host(&self.host)
            .port(self.port)
            .dbname(&self.database)
            .user(&self.user)
            .password(self.password.as_bytes())
            .connect_timeout(self.timeout)
            // A server that is gone answers no probes; the statement timeout runs on the server.
            .tcp_user_timeout(self.timeout)
            // Whole seconds: Linux refuses 0, and no connection would open.
            .keepalives_idle(self.timeout.max(Duration::from_secs(1)))
            .keepalives_interval(Duration::from_secs(1))
            .keepalives_retries(3)
            .application_name("pqc-agility");
        let tls = if self.require_tls {
            config.ssl_mode(postgres::config::SslMode::Require);
            Some(TimedTls {
                tls: self.tls()?,
                limit: self.timeout.saturating_add(ANSWER_MARGIN),
            })
        } else {
            config.ssl_mode(postgres::config::SslMode::Disable);
            None
        };
        Ok(PgPool {
            inner: Arc::new(PoolInner {
                config,
                tls,
                credentials: self.credentials.clone(),
                max: self.pool_max.max(1),
                wait: self.timeout,
                state: Mutex::new(PoolState {
                    idle: Vec::new(),
                    open: 0,
                    broken_at: None,
                    abandoned: 0,
                }),
                freed: Condvar::new(),
            }),
        })
    }

    /// TLS 1.2+ (TLS 1.3 only with `tls13_only`) with certificate and host-name verification over the aws-lc-rs provider, whose
    /// default key-exchange groups put the post-quantum hybrid X25519MLKEM768 first (used when the
    /// server offers it, for example PostgreSQL built with OpenSSL 3.5 or later).
    fn tls(&self) -> StoreResult<MakeRustlsConnect> {
        let mut roots = RootCertStore::empty();
        match &self.ca_file {
            Some(path) => {
                for cert in CertificateDer::pem_file_iter(path).map_err(|_| {
                    StoreError::invalid_input(format!("CA_FILE cannot be read: {}", path.display()))
                })? {
                    let cert = cert.map_err(|_| {
                        StoreError::invalid_input(format!("CA_FILE is not PEM: {}", path.display()))
                    })?;
                    roots
                        .add(cert)
                        .map_err(|_| StoreError::invalid_input("CA_FILE certificate rejected"))?;
                }
            }
            None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone());
        let builder = if self.tls13_only == Some(true) {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(|_| StoreError::invalid_input("TLS configuration"))?;
        let config = match &self.crl_file {
            None => builder.with_root_certificates(roots),
            // The standard check plus the revocation lists (crate::revocation).
            Some(path) => builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(
                    RevocationChecked::open(Arc::new(roots), provider, path.clone())
                        .map_err(StoreError::invalid_input)?,
                )),
        };
        let config = match &self.client_cert {
            None => config.with_no_client_auth(),
            Some((cert, key)) => {
                let (chain, key) = client_identity(cert, key)?;
                config.with_client_auth_cert(chain, key).map_err(|_| {
                    StoreError::invalid_input("CLIENT_KEY_FILE does not match CLIENT_CERT_FILE")
                })?
            }
        };
        Ok(MakeRustlsConnect::new(config))
    }
}

/// Reads a client certificate chain and its private key (PEM).
fn client_identity(
    cert: &std::path::Path,
    key: &std::path::Path,
) -> StoreResult<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let chain = CertificateDer::pem_file_iter(cert)
        .map_err(|_| {
            StoreError::invalid_input(format!(
                "CLIENT_CERT_FILE cannot be read: {}",
                cert.display()
            ))
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            StoreError::invalid_input(format!("CLIENT_CERT_FILE is not PEM: {}", cert.display()))
        })?;
    if chain.is_empty() {
        return Err(StoreError::invalid_input(format!(
            "CLIENT_CERT_FILE holds no certificate: {}",
            cert.display()
        )));
    }
    let key = PrivateKeyDer::from_pem_file(key).map_err(|_| {
        StoreError::invalid_input(format!(
            "CLIENT_KEY_FILE cannot be read or is not a PEM private key: {}",
            key.display()
        ))
    })?;
    Ok((chain, key))
}

/// A connection idle for longer than this is checked before it is used again: the server may have
/// restarted, or a network device dropped it, and the client learns that only from its next request.
const CHECK_AFTER_IDLE: Duration = Duration::from_secs(1);

/// How much longer than the statement timeout the client waits, so that the server's own error
/// arrives first.
const ANSWER_MARGIN: Duration = Duration::from_secs(1);

struct Idle {
    client: Client,
    /// When the connection must be retired (dynamic credentials).
    retire_at: Option<Instant>,
    since: Instant,
}

struct PoolState {
    idle: Vec<Idle>,
    open: usize,
    /// When a connection last turned out broken: a server restart or a network cut usually
    /// breaks every connection at once, so each one idle since then is checked before use.
    broken_at: Option<Instant>,
    /// Connection attempts still running after their caller stopped waiting; they no longer
    /// count in `open`.
    abandoned: usize,
}

impl PoolState {
    fn note_broken(&mut self) {
        self.broken_at = Some(Instant::now());
    }

    /// Whether a connection idle since `since` must be checked before use.
    fn suspect(&self, since: Instant) -> bool {
        since.elapsed() >= CHECK_AFTER_IDLE || self.broken_at.is_some_and(|b| since <= b)
    }
}

struct PoolInner {
    config: postgres::Config,
    tls: Option<TimedTls>,
    credentials: Option<Arc<dyn DatabaseCredentials>>,
    max: usize,
    wait: Duration,
    state: Mutex<PoolState>,
    freed: Condvar,
}

impl PoolInner {
    fn state(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a connection, with the current dynamic credentials when configured.
    fn connect(&self) -> StoreResult<(Client, Option<Instant>)> {
        let (config, retire_at) = match &self.credentials {
            Some(source) => {
                let c = source.current()?;
                let mut config = self.config.clone();
                config.user(&c.username).password(c.password.as_bytes());
                (config, c.renew_at)
            }
            None => (self.config.clone(), None),
        };
        let mut client = match &self.tls {
            Some(tls) => config.connect(tls.clone()),
            None => config.connect(NoTls),
        }
        .map_err(connect_error)?;
        // Not in the startup options, which PgBouncer refuses by default. 0 would mean no limit.
        let ms = self.wait.as_millis().clamp(1, 2_147_483_647).to_string();
        client
            .query_typed(
                "SELECT set_config('statement_timeout', $1, false)",
                &[(&ms, Type::TEXT)],
            )
            .map_err(db)?;
        Ok((client, retire_at))
    }
}

/// Whether a connection's credentials are due for renewal.
fn due(retire_at: Option<Instant>) -> bool {
    retire_at.is_some_and(|t| Instant::now() >= t)
}

/// A bounded pool of connections; a connection returns to the pool when its guard is dropped.
#[derive(Clone)]
pub struct PgPool {
    inner: Arc<PoolInner>,
}

impl std::fmt::Debug for PgPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgPool")
    }
}

impl PgPool {
    /// A connection: an idle one, a new one while fewer than `pool_max` are open, or the next
    /// one returned within the timeout.
    pub fn get(&self) -> StoreResult<PgConn> {
        let inner = &self.inner;
        // One limit for the whole call, however often another thread is faster.
        let start = Instant::now();
        let left = || inner.wait.saturating_sub(start.elapsed());
        let mut st = inner.state();
        loop {
            while let Some(idle) = st.idle.pop() {
                let check = st.suspect(idle.since);
                // The check is a round trip, and closing takes time: not while holding the lock.
                drop(st);
                let mut conn = PgConn {
                    client: Some(idle.client),
                    retire_at: idle.retire_at,
                    pool: inner.clone(),
                };
                if conn.usable(check, left()) {
                    return Ok(conn);
                }
                conn.discard();
                st = inner.state();
                st.note_broken();
            }
            if st.open < inner.max {
                if st.abandoned >= inner.max.saturating_mul(2) {
                    // Twice as many attempts as the pool holds are waiting for a server that
                    // accepted them and says nothing: do not start more threads. Below that, new
                    // attempts can reach a server that answers again.
                    return Err(StoreError::unavailable(
                        "postgres connection attempts are not answered",
                    ));
                }
                st.open = st.open.saturating_add(1);
                drop(st);
                return Self::connect(inner.clone(), left());
            }
            let wait = left();
            if wait.is_zero() {
                return Err(StoreError::busy("postgres pool exhausted"));
            }
            st = inner
                .freed
                .wait_timeout(st, wait)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Connects on another thread, because the driver has no time limit for a server that accepts
    /// the connection and then says nothing (a proxy that holds it, for example). The caller holds
    /// a place in `open`. When its wait ends first, the attempt gives that place up and counts as
    /// abandoned, so new attempts can start as soon as the server answers again; an abandoned
    /// attempt that connects later joins the pool if there is room, and closes otherwise.
    fn connect(pool: Arc<PoolInner>, wait: Duration) -> StoreResult<PgConn> {
        let claim = Arc::new(Mutex::new(Claim::Waiting));
        let (done, result) = mpsc::sync_channel(1);
        let (thread_pool, thread_claim) = (pool.clone(), claim.clone());
        let started = std::thread::Builder::new()
            .name("pqca-pg-connect".into())
            .spawn(move || {
                let connected = thread_pool.connect();
                let mut claim = lock(&thread_claim);
                if *claim == Claim::Abandoned {
                    drop(claim);
                    thread_pool.adopt(connected.ok());
                    return;
                }
                *claim = Claim::Taken;
                drop(claim);
                // The caller's place in `open` goes with the guard; a failed attempt gives it up.
                let sent = match connected {
                    Ok((client, retire_at)) => Ok(PgConn {
                        client: Some(client),
                        retire_at,
                        pool: thread_pool.clone(),
                    }),
                    Err(e) => {
                        thread_pool.release_place();
                        Err(e)
                    }
                };
                // A guard the caller no longer receives returns its connection to the pool.
                let _ = done.send(sent);
            });
        if started.is_err() {
            pool.release_place();
            return Err(StoreError::unavailable("cannot start a thread to connect"));
        }
        if let Ok(connected) = result.recv_timeout(wait) {
            return connected;
        }
        let mut c = lock(&claim);
        if *c == Claim::Taken {
            // Ready just as the wait ended.
            drop(c);
            return result
                .recv()
                .map_err(|_| StoreError::unavailable("postgres connection timed out"))?;
        }
        *c = Claim::Abandoned;
        drop(c);
        {
            let mut st = pool.state();
            st.abandoned = st.abandoned.saturating_add(1);
        }
        pool.release_place();
        Err(StoreError::unavailable("postgres connection timed out"))
    }
}

/// Who gets a connection attempt's result.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim {
    /// The caller is still waiting.
    Waiting,
    /// The result is on its way to the caller.
    Taken,
    /// The caller stopped waiting.
    Abandoned,
}

fn lock(claim: &Mutex<Claim>) -> MutexGuard<'_, Claim> {
    claim.lock().unwrap_or_else(PoisonError::into_inner)
}

impl PoolInner {
    /// Gives up one place in `open`.
    fn release_place(&self) {
        let mut st = self.state();
        st.open = st.open.saturating_sub(1);
        drop(st);
        self.freed.notify_one();
    }

    /// An abandoned attempt has ended: its connection joins the pool if there is room.
    fn adopt(&self, connected: Option<(Client, Option<Instant>)>) {
        let surplus = {
            let mut st = self.state();
            st.abandoned = st.abandoned.saturating_sub(1);
            match connected {
                Some((client, retire_at)) if st.open < self.max => {
                    st.open = st.open.saturating_add(1);
                    st.idle.push(Idle {
                        client,
                        retire_at,
                        since: Instant::now(),
                    });
                    None
                }
                other => other,
            }
        };
        // Closing takes a round trip: not while holding the lock.
        drop(surplus);
        self.freed.notify_one();
    }
}

/// A pooled connection.
pub struct PgConn {
    client: Option<Client>,
    retire_at: Option<Instant>,
    pool: Arc<PoolInner>,
}

impl std::fmt::Debug for PgConn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PgConn")
    }
}

impl PgConn {
    /// Whether an idle connection can be used; `check` asks the server first.
    fn usable(&mut self, check: bool, wait: Duration) -> bool {
        let retired = due(self.retire_at);
        self.client.as_mut().is_some_and(|client| {
            !client.is_closed() && !retired && (!check || client.is_valid(wait).is_ok())
        })
    }

    /// Closes the connection instead of returning it to the pool.
    fn discard(mut self) {
        drop(self.client.take());
    }

    /// The client (always present until the guard is dropped).
    pub fn client(&mut self) -> StoreResult<&mut Client> {
        self.client
            .as_mut()
            .ok_or(StoreError::unavailable("connection already returned"))
    }
}

impl Drop for PgConn {
    fn drop(&mut self) {
        let client = self.client.take();
        let broken = client.as_ref().is_some_and(Client::is_closed);
        let keep = client.filter(|client| !client.is_closed() && !due(self.retire_at));
        let mut st = self.pool.state();
        if broken {
            st.note_broken();
        }
        match keep {
            Some(client) => st.idle.push(Idle {
                client,
                retire_at: self.retire_at,
                since: Instant::now(),
            }),
            None => st.open = st.open.saturating_sub(1),
        }
        drop(st);
        self.pool.freed.notify_one();
    }
}

/// Maps a failed connection: a server that does not accept TLS, or a TLS handshake that fails, is
/// named in the message (the kind stays `Unavailable`); anything else maps as any driver error.
/// Only fixed text is used, never the driver's.
fn connect_error(e: postgres::Error) -> StoreError {
    if e.code().is_some() {
        return db(e);
    }
    let mut text = e.to_string();
    let mut source = std::error::Error::source(&e);
    while let Some(s) = source {
        text.push_str(": ");
        text.push_str(&s.to_string());
        source = s.source();
    }
    if text.contains("server does not support TLS") {
        StoreError::unavailable(
            "postgres unavailable: the server does not accept TLS connections; turn TLS on at \
             the server (in development only, <prefix>_REQUIRE_TLS=false connects without it)",
        )
    } else if text.contains("invalid peer certificate: Revoked") {
        StoreError::unavailable(
            "postgres unavailable: the server's certificate is revoked (a list in \
             <prefix>_CRL_FILE names it)",
        )
    } else if text.contains("certificate revocation list expired")
        || text.contains("ExpiredRevocationList")
    {
        StoreError::unavailable(
            "postgres unavailable: a revocation list in <prefix>_CRL_FILE is past its next \
             update time; put the authority's current list in the file",
        )
    } else if text.contains("UnknownRevocationStatus") {
        StoreError::unavailable(
            "postgres unavailable: <prefix>_CRL_FILE has no list from an authority in the \
             server's certificate chain; add each authority's current list",
        )
    } else if let Some(reason) = [
        "CRL_FILE unreadable",
        "CRL_FILE is not PEM",
        "CRL_FILE holds no revocation list",
        "CRL_FILE holds a list that cannot be parsed",
    ]
    .into_iter()
    .find(|r| text.contains(r))
    {
        StoreError::unavailable(format!(
            "postgres unavailable: <prefix>_{reason}; new connections are refused until the \
             file is fixed"
        ))
    } else if text.contains("TLS handshake") {
        StoreError::unavailable(
            "postgres unavailable: the TLS handshake failed; check that <prefix>_CA_FILE names \
             the authority that signed the server's certificate, and that the host name matches it",
        )
    } else {
        db(e)
    }
}

/// A schema setting (`KEYS_SCHEMA`, `SUBJECT_SCHEMA`): unset keeps the default; set but empty is
/// refused, as it would otherwise fall back to the default schema unnoticed.
fn schema_setting(prefix: &str, name: &str, raw: Option<String>) -> StoreResult<Option<String>> {
    match raw {
        // The application schema has no default: unset, the operations that need it say so.
        Some(v) if v.is_empty() => Err(StoreError::invalid_input(format!(
            "{prefix}_{name} is set but empty: name the schema, or unset it{}",
            if name == "APP_SCHEMA" {
                ""
            } else {
                " to use the default"
            }
        ))),
        other => Ok(other),
    }
}

#[cfg(test)]
mod schema_setting_tests {
    #![allow(clippy::unwrap_used)]
    use super::{PgConfig, schema_setting};

    #[test]
    fn a_client_certificate_needs_both_files() {
        let read = |cert: Option<&'static str>, key: Option<&'static str>| {
            PgConfig::from_lookup("P", move |name| match name {
                "P_HOST" => Some("db".to_owned()),
                "P_ACTOR_ID" => Some("actor".to_owned()),
                "P_CLIENT_CERT_FILE" => cert.map(str::to_owned),
                "P_CLIENT_KEY_FILE" => key.map(str::to_owned),
                _ => None,
            })
        };
        for (cert, key) in [(Some("c.pem"), None), (None, Some("k.pem"))] {
            let e = read(cert, key).err().unwrap();
            assert_eq!(
                e.message(),
                "P_CLIENT_CERT_FILE and P_CLIENT_KEY_FILE are set together"
            );
        }
        assert!(read(None, None).unwrap().client_cert.is_none());
        let both = read(Some("c.pem"), Some("k.pem"))
            .unwrap()
            .client_cert
            .unwrap();
        assert_eq!(
            (both.0.to_str(), both.1.to_str()),
            (Some("c.pem"), Some("k.pem"))
        );
    }

    #[test]
    fn an_empty_app_schema_is_refused_when_the_settings_are_read() {
        let read = |app: Option<&'static str>| {
            PgConfig::from_lookup("P", move |name| match name {
                "P_HOST" => Some("db".to_owned()),
                "P_ACTOR_ID" => Some("actor".to_owned()),
                "P_APP_SCHEMA" => app.map(str::to_owned),
                _ => None,
            })
        };
        let e = read(Some("")).unwrap_err();
        assert_eq!(e.kind().reason().as_str(), "invalid_input");
        assert!(
            e.message().contains("P_APP_SCHEMA is set but empty"),
            "{}",
            e.message()
        );
        assert_eq!(read(None).unwrap().app_schema, None);
        assert_eq!(
            read(Some("app")).unwrap().app_schema.as_deref(),
            Some("app")
        );
    }

    #[test]
    fn an_empty_schema_setting_is_refused_and_an_unset_one_keeps_the_default() {
        assert_eq!(schema_setting("P", "KEYS_SCHEMA", None).unwrap(), None);
        assert_eq!(
            schema_setting("P", "KEYS_SCHEMA", Some("keys_b".into())).unwrap(),
            Some("keys_b".into())
        );
        let e = schema_setting("P", "APP_SCHEMA", Some(String::new())).unwrap_err();
        assert_eq!(e.kind().reason().as_str(), "invalid_input");
        assert!(
            e.message()
                .ends_with("P_APP_SCHEMA is set but empty: name the schema, or unset it"),
            "{}",
            e.message()
        );
        let e = schema_setting("P", "SUBJECT_SCHEMA", Some(String::new())).unwrap_err();
        assert_eq!(e.kind().reason().as_str(), "invalid_input");
        assert!(
            e.message().contains("P_SUBJECT_SCHEMA is set but empty"),
            "{}",
            e.message()
        );
    }
}
