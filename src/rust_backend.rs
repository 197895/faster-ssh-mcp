use std::{
    collections::HashMap,
    hash::Hash,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use russh::{
    Channel, ChannelMsg, Sig,
    client::{self, Handle},
    keys::{self, PrivateKeyWithHashAlg},
};
use serde_json::{Value, json};
use tokio::{
    sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, oneshot},
    time::{Instant as TokioInstant, timeout_at},
};

const MAX_CAPTURE_BYTES: usize = 65_536;
const MAX_COMPLETE_CAPTURE_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_TIMEOUT_SECONDS: f64 = 30.0;

const RESOLUTION_CACHE_TTL: Duration = Duration::from_secs(30);
const MAX_RESOLUTION_CACHE_ENTRIES: usize = 256;

// Diagnostics stay on stderr; MCP stdout must remain a JSON-RPC stream.
struct ConnectionTiming {
    previous: Instant,
    enabled: bool,
}

impl ConnectionTiming {
    fn new() -> Self {
        Self {
            previous: Instant::now(),
            enabled: std::env::var_os("FASTER_SSH_TRACE_CONNECT").is_some(),
        }
    }

    fn mark(&mut self, phase: &str) {
        if self.enabled {
            eprintln!(
                "ssh_connect_timing {phase} {:.3}ms",
                self.previous.elapsed().as_secs_f64() * 1000.0
            );
        }
        self.previous = Instant::now();
    }
}

type SharedConnection = Arc<PooledConnection>;
type ConnectionSlot = Arc<Mutex<Option<SharedConnection>>>;
type ResolutionSlot = Arc<Mutex<Option<(Instant, ResolvedTarget)>>>;

struct SpareChannel {
    channel: Option<Channel<client::Msg>>,
    _permit: Option<OwnedSemaphorePermit>,
    created: Instant,
}

impl SpareChannel {
    fn into_channel(mut self) -> Channel<client::Msg> {
        self.channel
            .take()
            .expect("channel was already transferred")
    }
}

impl std::ops::Deref for SpareChannel {
    type Target = Channel<client::Msg>;

    fn deref(&self) -> &Self::Target {
        self.channel
            .as_ref()
            .expect("channel was already transferred")
    }
}

impl std::ops::DerefMut for SpareChannel {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.channel
            .as_mut()
            .expect("channel was already transferred")
    }
}

impl Drop for SpareChannel {
    fn drop(&mut self) {
        if let Some(channel) = self.channel.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let permit = self._permit.take();
            runtime.spawn(async move {
                let _permit = permit;
                let _ = channel.close().await;
            });
        }
    }
}

struct PooledConnection {
    handle: Handle<HostKeyVerifier>,
    spare: Mutex<Vec<SpareChannel>>,
    slots: Arc<Semaphore>,
    parked: Notify,
    refilling: AtomicBool,
}

impl PooledConnection {
    fn new(handle: Handle<HostKeyVerifier>) -> Self {
        Self {
            handle,
            spare: Mutex::new(Vec::new()),
            slots: Arc::new(Semaphore::new(8)),
            parked: Notify::new(),
            refilling: AtomicBool::new(false),
        }
    }

    async fn exec_channel(self: &Arc<Self>) -> Result<SpareChannel, SessionError> {
        loop {
            // Register before checking the pool so a refill cannot be missed.
            let parked = self.parked.notified();
            tokio::pin!(parked);
            parked.as_mut().enable();
            let spare = self.spare.lock().await.pop();
            if let Some(mut spare) = spare {
                // An unopened channel must have no pending messages. Discard
                // server-closed/expired spares before sending any command.
                let unusable = tokio::select! {
                    biased;
                    _ = spare.wait() => true,
                    _ = std::future::ready(()) => false,
                };
                if !unusable && spare.created.elapsed() < Duration::from_secs(30) {
                    return Ok(spare);
                }
                continue;
            }
            let permit = tokio::select! {
                permit = self.slots.clone().acquire_owned() => permit
                    .map_err(|e| SessionError::Failed(e.to_string()))?,
                _ = &mut parked => continue,
            };
            return open_session(self, Some(permit), None).await;
        }
    }

    fn refill(self: &Arc<Self>) {
        if self.refilling.swap(true, Ordering::AcqRel) {
            return;
        }
        let connection = self.clone();
        tokio::spawn(async move {
            // Best effort only: never queue ahead of a real command for a slot.
            for _ in 0..2 {
                if connection.handle.is_closed() || connection.spare.lock().await.len() >= 2 {
                    break;
                }
                let Ok(permit) = connection.slots.clone().try_acquire_owned() else {
                    break;
                };
                let deadline = TokioInstant::now() + Duration::from_secs(3);
                let Ok(channel) = open_session(&connection, Some(permit), Some(deadline)).await
                else {
                    break;
                };
                connection.spare.lock().await.push(channel);
                connection.parked.notify_one();
            }
            connection.refilling.store(false, Ordering::Release);
        });
    }
}

pub struct RustSshBackend {
    connections: Mutex<HashMap<ConnectionKey, ConnectionSlot>>,
    resolutions: Mutex<HashMap<ResolutionKey, ResolutionSlot>>,
}

impl Default for RustSshBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl RustSshBackend {
    pub fn new() -> Self {
        Self {
            connections: Mutex::new(HashMap::new()),
            resolutions: Mutex::new(HashMap::new()),
        }
    }

    pub async fn open_channel(&self, arguments: &Value) -> Result<Channel<client::Msg>, String> {
        let mut arguments = arguments.clone();
        arguments["command"] = json!("true");
        let args = ExecArguments::parse(&arguments)?;
        let deadline = TokioInstant::now() + Duration::from_secs(30);
        let open = async {
            let resolved = self
                .resolve_target(&args, Some(deadline))
                .await
                .map_err(|error| match error {
                    ResolveError::TimedOut => "SSH target resolution timed out.".to_string(),
                    ResolveError::Failed(error) => error,
                })?;
            let connection = self
                .connection(&resolved, &resolved.connection_key(), Some(deadline))
                .await
                .map_err(|error| match error {
                    ConnectionError::TimedOut => "SSH connection timed out.".to_string(),
                    ConnectionError::Failed(error) => error,
                })?;
            open_session(&connection, None, Some(deadline))
                .await
                .map(SpareChannel::into_channel)
                .map_err(|error| match error {
                    SessionError::TimedOut => "Opening SSH channel timed out.".to_string(),
                    SessionError::Failed(error) => error,
                })
        };
        timeout_at(deadline, open)
            .await
            .map_err(|_| "Opening SSH channel timed out.".to_string())?
    }

    pub async fn open_shell(&self, arguments: &Value) -> Result<Channel<client::Msg>, String> {
        // Reuse command validation, environment quoting, and the pooled connection.
        let mut arguments = arguments.clone();
        let shell = arguments
            .get("shell")
            .and_then(Value::as_str)
            .map(str::to_string);
        arguments["command"] = json!(
            shell
                .as_deref()
                .map(|shell| format!("exec {} -i", shell_quote(shell)))
                .unwrap_or_else(|| "exec \"${SHELL:-/bin/sh}\" -i".to_string())
        );
        arguments["shell"] = Value::Null;
        let args = ExecArguments::parse(&arguments)?;
        let mut channel = self.open_channel(&arguments).await?;
        let setup = async {
            channel
                .request_pty(true, "xterm-256color", 120, 40, 0, 0, &[])
                .await
                .map_err(|e| e.to_string())?;
            loop {
                match channel.wait().await {
                    Some(ChannelMsg::Success) => break,
                    Some(ChannelMsg::Failure | ChannelMsg::Close) | None => {
                        return Err("Remote PTY request was rejected.".to_string());
                    }
                    _ => {}
                }
            }
            if args.cwd.is_none() && args.env.is_empty() && shell.is_none() {
                channel
                    .request_shell(false)
                    .await
                    .map_err(|e| e.to_string())?;
            } else {
                channel
                    .exec(false, build_remote_command(&args))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        };
        tokio::time::timeout(Duration::from_secs(30), setup)
            .await
            .map_err(|_| "Starting remote shell timed out.".to_string())??;
        Ok(channel)
    }

    pub async fn exec(&self, arguments: &Value) -> Result<Value, String> {
        if arguments
            .get("extra_ssh_args")
            .and_then(Value::as_array)
            .is_some_and(|args| !args.is_empty())
        {
            return crate::rust_transport::exec(arguments).await;
        }
        self.exec_with_capture(arguments, MAX_CAPTURE_BYTES, false, false, None)
            .await
    }

    /// File and image consumers must never mistake truncated or lossy data for a full file.
    pub async fn exec_complete(&self, arguments: &Value) -> Result<Value, String> {
        self.exec_with_capture(arguments, MAX_COMPLETE_CAPTURE_BYTES, true, true, None)
            .await
    }

    pub async fn exec_input(&self, arguments: &Value, input: &[u8]) -> Result<Value, String> {
        self.exec_with_capture(
            arguments,
            MAX_COMPLETE_CAPTURE_BYTES,
            true,
            true,
            Some(input),
        )
        .await
    }

    pub async fn exec_complete_lossy(&self, arguments: &Value) -> Result<Value, String> {
        self.exec_with_capture(arguments, MAX_COMPLETE_CAPTURE_BYTES, true, false, None)
            .await
    }

    async fn exec_with_capture(
        &self,
        arguments: &Value,
        capture_limit: usize,
        require_complete: bool,
        strict_utf8: bool,
        input: Option<&[u8]>,
    ) -> Result<Value, String> {
        let args = ExecArguments::parse(arguments)?;
        let started = Instant::now();
        let deadline = args
            .timeout
            .map(|timeout| {
                TokioInstant::now()
                    .checked_add(timeout)
                    .ok_or_else(|| "'timeout' is too large.".to_string())
            })
            .transpose()?;

        let resolved = match self.resolve_target(&args, deadline).await {
            Ok(resolved) => resolved,
            Err(ResolveError::TimedOut) => {
                return Ok(result(&args, None, None, "", "", true, started.elapsed()));
            }
            Err(ResolveError::Failed(error)) => {
                if !require_complete && error.starts_with("ProxyCommand and ProxyJump") {
                    return crate::rust_transport::exec(arguments).await;
                }
                return Err(error);
            }
        };
        let connection_key = resolved.connection_key();

        let connection = match self.connection(&resolved, &connection_key, deadline).await {
            Ok(connection) => connection,
            Err(ConnectionError::TimedOut) => {
                return Ok(result(&args, None, None, "", "", true, started.elapsed()));
            }
            Err(ConnectionError::Failed(error)) => return Err(error),
        };

        // Handle supports concurrent channel requests; do not hold a mutex while
        // waiting for the server's channel-open acknowledgement.
        let mut channel = {
            let open = connection.exec_channel();
            let opened = if let Some(deadline) = deadline {
                timeout_at(deadline, open)
                    .await
                    .unwrap_or(Err(SessionError::TimedOut))
            } else {
                open.await
            };
            match opened {
                Ok(channel) => channel,
                Err(SessionError::TimedOut) => {
                    return Ok(result(&args, None, None, "", "", true, started.elapsed()));
                }
                Err(SessionError::Failed(error)) => return Err(error),
            }
        };

        if args.tty {
            let request = channel.request_pty(false, "xterm-256color", 80, 24, 0, 0, &[]);
            if let Some(deadline) = deadline {
                match timeout_at(deadline, request).await {
                    Ok(result) => result.map_err(|error| error.to_string())?,
                    Err(_) => {
                        let _ = channel.close().await;
                        return Ok(result(&args, None, None, "", "", true, started.elapsed()));
                    }
                }
            } else {
                request.await.map_err(|error| error.to_string())?;
            }
        }

        let remote_command = build_remote_command(&args);
        let request = channel.exec(false, remote_command);
        if let Some(deadline) = deadline {
            match timeout_at(deadline, request).await {
                Ok(result) => result.map_err(|error| error.to_string())?,
                Err(_) => {
                    let _ = channel.close().await;
                    return Ok(result(&args, None, None, "", "", true, started.elapsed()));
                }
            }
        } else {
            request.await.map_err(|error| error.to_string())?;
        }

        let send = async {
            if let Some(input) = input {
                channel.data(input).await.map_err(|e| e.to_string())?;
            }
            channel.eof().await.map_err(|e| e.to_string())
        };
        if let Some(deadline) = deadline {
            match timeout_at(deadline, send).await {
                Ok(result) => result?,
                Err(_) => {
                    let _ = channel.close().await;
                    return Ok(result(&args, None, None, "", "", true, started.elapsed()));
                }
            }
        } else {
            send.await?;
        }
        let captured = collect_output(&mut channel, deadline, capture_limit).await;
        // Refill after completion; no remote command is executed speculatively.
        connection.refill();
        let timed_out = captured.timed_out;
        if timed_out {
            let _ = channel.signal(Sig::TERM).await;
            let _ = channel.close().await;
        }

        let stdout_truncated = captured.stdout.truncated;
        let stderr_truncated = captured.stderr.truncated;
        if require_complete && (stdout_truncated || stderr_truncated) {
            return Err(format!(
                "Remote output exceeds the {capture_limit}-byte capture limit; refusing to use incomplete file data."
            ));
        }
        let stdout = if strict_utf8 {
            String::from_utf8(captured.stdout.data).map_err(|_| {
                "Remote output is not valid UTF-8; refusing to use lossy file data.".to_string()
            })?
        } else {
            String::from_utf8_lossy(&captured.stdout.data).into_owned()
        };
        let stderr = String::from_utf8_lossy(&captured.stderr.data).into_owned();
        let mut value = result(
            &args,
            captured.exit_code,
            captured.signal,
            &stdout,
            &stderr,
            timed_out,
            started.elapsed(),
        );
        value["stdout_truncated"] = json!(stdout_truncated);
        value["stderr_truncated"] = json!(stderr_truncated);
        Ok(value)
    }

    async fn connection(
        &self,
        resolved: &ResolvedTarget,
        key: &ConnectionKey,
        deadline: Option<TokioInstant>,
    ) -> Result<SharedConnection, ConnectionError> {
        let connect = async {
            // Serialize authentication only for the same endpoint. Other hosts
            // and established connections never wait for this host's handshake.
            let slot = self
                .connections
                .lock()
                .await
                .entry(key.clone())
                .or_insert_with(|| Arc::new(Mutex::new(None)))
                .clone();
            let mut cached = slot.lock().await;
            if let Some(connection) = cached
                .as_ref()
                .filter(|connection| !connection.handle.is_closed())
            {
                return Ok(connection.clone());
            }
            let connection = Arc::new(PooledConnection::new(
                connect_and_authenticate(resolved)
                    .await
                    .map_err(ConnectionError::Failed)?,
            ));
            *cached = Some(connection.clone());
            Ok(connection)
        };

        if let Some(deadline) = deadline {
            timeout_at(deadline, connect)
                .await
                .map_err(|_| ConnectionError::TimedOut)?
        } else {
            connect.await
        }
    }

    async fn resolve_target(
        &self,
        args: &ExecArguments,
        deadline: Option<TokioInstant>,
    ) -> Result<ResolvedTarget, ResolveError> {
        let resolve = async {
            let key = ResolutionKey::from(args);
            let slot = {
                let mut cache = self.resolutions.lock().await;
                if !cache.contains_key(&key) && cache.len() >= MAX_RESOLUTION_CACHE_ENTRIES {
                    // Bound aliases retained in memory; in-flight users keep
                    // their Arc and are unaffected by removing a map entry.
                    if let Some(oldest_key) = cache.keys().next().cloned() {
                        cache.remove(&oldest_key);
                    }
                }
                cache
                    .entry(key)
                    .or_insert_with(|| Arc::new(Mutex::new(None)))
                    .clone()
            };
            cached_target(&slot, resolve_target(args, deadline)).await
        };
        if let Some(deadline) = deadline {
            timeout_at(deadline, resolve)
                .await
                .map_err(|_| ResolveError::TimedOut)?
        } else {
            resolve.await
        }
    }
}

async fn cached_target(
    slot: &ResolutionSlot,
    resolve: impl std::future::Future<Output = Result<ResolvedTarget, ResolveError>>,
) -> Result<ResolvedTarget, ResolveError> {
    let mut cached = slot.lock().await;
    if let Some((_, target)) = cached
        .as_ref()
        .filter(|(created, _)| created.elapsed() < RESOLUTION_CACHE_TTL)
    {
        return Ok(target.clone());
    }
    let target = resolve.await?;
    *cached = Some((Instant::now(), target.clone()));
    Ok(target)
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ResolutionKey {
    target: String,
    port: Option<u16>,
    identity_file: Option<String>,
    known_hosts_file: Option<String>,
    strict_host_key_checking: Option<String>,
}

impl From<&ExecArguments> for ResolutionKey {
    fn from(args: &ExecArguments) -> Self {
        Self {
            target: args.target.clone(),
            port: args.port,
            identity_file: args.identity_file.clone(),
            known_hosts_file: args.known_hosts_file.clone(),
            strict_host_key_checking: args.strict_host_key_checking.clone(),
        }
    }
}

struct ExecArguments {
    target: String,
    command: String,
    cwd: Option<String>,
    env: HashMap<String, String>,
    shell: Option<String>,
    timeout: Option<Duration>,
    tty: bool,
    port: Option<u16>,
    identity_file: Option<String>,
    known_hosts_file: Option<String>,
    strict_host_key_checking: Option<String>,
}

impl ExecArguments {
    fn parse(value: &Value) -> Result<Self, String> {
        let object = value
            .as_object()
            .ok_or_else(|| "Tool arguments must be a JSON object.".to_string())?;
        let target = required_string(object, "target")?;
        required_string(object, "command")?;
        let command = object["command"].as_str().unwrap().to_string();

        if let Some(extra) = object
            .get("extra_ssh_args")
            .filter(|value| !value.is_null())
        {
            let values = extra
                .as_array()
                .ok_or("'extra_ssh_args' must be an array of strings.")?;
            if !values.is_empty() {
                return Err("'extra_ssh_args' is not supported by the Rust backend; configure supported options in SSH config.".to_string());
            }
        }

        let cwd = optional_string(object, "cwd")?;
        let shell = optional_string(object, "shell")?;
        let identity_file = optional_string(object, "identity_file")?;
        let known_hosts_file = optional_string(object, "known_hosts_file")?;

        let mut env = HashMap::new();
        if let Some(value) = object.get("env").filter(|value| !value.is_null()) {
            let values = value
                .as_object()
                .ok_or_else(|| "'env' must be an object mapping strings to strings.".to_string())?;
            for (name, value) in values {
                if !valid_env_name(name) {
                    return Err(
                        "Environment variable names in 'env' must match [A-Za-z_][A-Za-z0-9_]*."
                            .to_string(),
                    );
                }
                let value = value.as_str().ok_or_else(|| {
                    format!("Environment variable '{name}' must have a string value.")
                })?;
                reject_nul("env value", value)?;
                env.insert(name.clone(), value.to_string());
            }
        }

        let timeout = match object.get("timeout").filter(|value| !value.is_null()) {
            None => Some(Duration::from_secs_f64(DEFAULT_TIMEOUT_SECONDS)),
            Some(value) => {
                let seconds = value
                    .as_f64()
                    .filter(|seconds| seconds.is_finite() && *seconds >= 0.0);
                let seconds = seconds
                    .ok_or_else(|| "'timeout' must be a non-negative finite number.".to_string())?;
                Some(
                    Duration::try_from_secs_f64(seconds)
                        .map_err(|_| "'timeout' is too large.".to_string())?,
                )
            }
        };

        let tty = match object.get("tty").filter(|value| !value.is_null()) {
            None => false,
            Some(Value::Bool(value)) => *value,
            Some(_) => return Err("'tty' must be a boolean.".to_string()),
        };

        let port = match object.get("port").filter(|value| !value.is_null()) {
            None => None,
            Some(value) => {
                let port = value
                    .as_u64()
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port > 0)
                    .ok_or_else(|| "'port' must be an integer between 1 and 65535.".to_string())?;
                Some(port)
            }
        };

        let strict_host_key_checking = match object
            .get("strict_host_key_checking")
            .filter(|value| !value.is_null())
        {
            None => None,
            Some(Value::Bool(true)) => Some("yes".to_string()),
            Some(Value::Bool(false)) => Some("no".to_string()),
            Some(Value::String(value)) => {
                let value = value.trim().to_ascii_lowercase();
                if !["yes", "no", "ask", "accept-new", "off"].contains(&value.as_str()) {
                    return Err(
                        "'strict_host_key_checking' must be a boolean or one of: yes, no, ask, accept-new, off."
                            .to_string(),
                    );
                }
                Some(value)
            }
            Some(_) => {
                return Err("'strict_host_key_checking' must be a boolean or string.".to_string());
            }
        };

        Ok(Self {
            target,
            command,
            cwd,
            env,
            shell,
            timeout,
            tty,
            port,
            identity_file,
            known_hosts_file,
            strict_host_key_checking,
        })
    }
}

fn required_string(object: &serde_json::Map<String, Value>, name: &str) -> Result<String, String> {
    let value = object
        .get(name)
        .ok_or_else(|| format!("'{name}' is required."))?
        .as_str()
        .ok_or_else(|| format!("'{name}' must be a string."))?;
    let value = value.trim();
    if value.is_empty() {
        return Err(format!("'{name}' must be a non-empty string."));
    }
    reject_nul(name, value)?;
    Ok(value.to_string())
}

fn optional_string(
    object: &serde_json::Map<String, Value>,
    name: &str,
) -> Result<Option<String>, String> {
    let Some(value) = object.get(name).filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let value = value
        .as_str()
        .ok_or_else(|| format!("'{name}' must be a string."))?;
    reject_nul(name, value)?;
    if value.trim().is_empty() {
        return Err(format!("'{name}' must be a non-empty string."));
    }
    if value.contains(['\r', '\n']) {
        return Err(format!("'{name}' cannot contain newline characters."));
    }
    Ok(Some(value.trim().to_string()))
}

fn reject_nul(name: &str, value: &str) -> Result<(), String> {
    if value.contains('\0') {
        Err(format!("'{name}' cannot contain NUL bytes."))
    } else {
        Ok(())
    }
}

fn valid_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn build_remote_command(args: &ExecArguments) -> String {
    if args.cwd.is_none() && args.env.is_empty() && args.shell.is_none() {
        return args.command.clone();
    }

    let mut script_parts = args
        .env
        .iter()
        .map(|(name, value)| format!("export {name}={}", shell_quote(value)))
        .collect::<Vec<_>>();
    let body = if let Some(cwd) = &args.cwd {
        format!("cd {} && {}", shell_quote(cwd), args.command)
    } else {
        args.command.clone()
    };
    script_parts.push(body);
    format!(
        "exec {} -c {}",
        shell_quote(args.shell.as_deref().unwrap_or("sh")),
        shell_quote(&script_parts.join("; "))
    )
}

pub fn prepare_command(arguments: &Value) -> Result<String, String> {
    let mut arguments = arguments.clone();
    arguments["extra_ssh_args"] = Value::Null;
    Ok(build_remote_command(&ExecArguments::parse(&arguments)?))
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ConnectionKey {
    host: String,
    port: u16,
    username: String,
    host_key_name: String,
    identity_files: Vec<String>,
    known_hosts_files: Vec<String>,
    strict: String,
    use_agent: bool,
    identity_agent: Option<String>,
}

#[derive(Clone, Debug)]
struct ResolvedTarget {
    host: String,
    port: u16,
    username: String,
    host_key_name: String,
    identity_files: Vec<PathBuf>,
    known_hosts_files: Vec<PathBuf>,
    strict: String,
    use_agent: bool,
    identity_agent: Option<String>,
}

impl ResolvedTarget {
    fn connection_key(&self) -> ConnectionKey {
        ConnectionKey {
            host: self.host.clone(),
            port: self.port,
            username: self.username.clone(),
            host_key_name: self.host_key_name.clone(),
            strict: self.strict.clone(),
            use_agent: self.use_agent,
            identity_agent: self.identity_agent.clone(),
            identity_files: self
                .identity_files
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect(),
            known_hosts_files: self
                .known_hosts_files
                .iter()
                .map(|path| path.to_string_lossy().into_owned())
                .collect(),
        }
    }
}

#[derive(Debug)]
enum ResolveError {
    TimedOut,
    Failed(String),
}

async fn resolve_target(
    args: &ExecArguments,
    deadline: Option<TokioInstant>,
) -> Result<ResolvedTarget, ResolveError> {
    let mut timing = ConnectionTiming::new();
    let mut command = crate::rust_transport::command("ssh");
    command.args(["-G", "-T", "--", &args.target]);
    command.kill_on_drop(true);

    let output = if let Some(deadline) = deadline {
        match timeout_at(deadline, command.output()).await {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => {
                return Err(ResolveError::Failed(format!(
                    "Could not run 'ssh -G' to resolve the target: {error}"
                )));
            }
            Err(_) => return Err(ResolveError::TimedOut),
        }
    } else {
        command.output().await.map_err(|error| {
            ResolveError::Failed(format!(
                "Could not run 'ssh -G' to resolve the target: {error}"
            ))
        })?
    };
    if !output.status.success() {
        return Err(ResolveError::Failed(format!(
            "'ssh -G' could not resolve target '{}': {}",
            args.target,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    timing.mark("openssh_config");
    let config = parse_ssh_config(&String::from_utf8_lossy(&output.stdout));

    let proxy_command = config.get("proxycommand").map(String::as_str);
    let proxy_jump = config.get("proxyjump").map(String::as_str);
    if proxy_command.is_some_and(|value| value != "none")
        || proxy_jump.is_some_and(|value| value != "none")
    {
        return Err(ResolveError::Failed(
            "ProxyCommand and ProxyJump are not supported by the Rust backend.".to_string(),
        ));
    }

    let strict = args
        .strict_host_key_checking
        .as_deref()
        .or_else(|| config.get("stricthostkeychecking").map(String::as_str))
        .unwrap_or("ask")
        .to_ascii_lowercase();

    let host = config
        .get("hostname")
        .filter(|host| !host.is_empty())
        .cloned()
        .unwrap_or_else(|| {
            args.target
                .rsplit('@')
                .next()
                .unwrap_or(&args.target)
                .to_string()
        });
    let username = config
        .get("user")
        .filter(|user| !user.is_empty())
        .cloned()
        .or_else(|| {
            args.target
                .split_once('@')
                .map(|(username, _)| username.to_string())
        })
        .ok_or_else(|| {
            ResolveError::Failed(
                "No SSH username was resolved; set 'user' in SSH config or use user@host."
                    .to_string(),
            )
        })?;
    let port = args.port.unwrap_or_else(|| {
        config
            .get("port")
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(22)
    });
    let host_key_name = config
        .get("hostkeyalias")
        .filter(|alias| !alias.is_empty() && *alias != "none")
        .cloned()
        .unwrap_or_else(|| host.clone());

    let identity_files = if let Some(path) = &args.identity_file {
        vec![expand_path(path).map_err(ResolveError::Failed)?]
    } else {
        let paths = config
            .get("identityfile")
            .map(|value| value.split('\n').map(str::to_string).collect::<Vec<_>>())
            .unwrap_or_default();

        paths
            .into_iter()
            .filter(|path| path != "none")
            .map(|path| expand_path(&path).map_err(ResolveError::Failed))
            .collect::<Result<Vec<_>, _>>()?
    };
    let known_hosts_files = if let Some(path) = &args.known_hosts_file {
        vec![expand_path(path).map_err(ResolveError::Failed)?]
    } else {
        let paths = config
            .get("userknownhostsfile")
            .map(|value| {
                value
                    .split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if (paths.is_empty() || paths.iter().any(|path| path == "none"))
            && !matches!(strict.as_str(), "no" | "off")
        {
            return Err(ResolveError::Failed(
                "SSH config disables known-hosts checking; this backend requires a known_hosts file."
                    .to_string(),
            ));
        }
        paths
            .into_iter()
            .filter(|path| path != "none")
            .map(|path| expand_path(&path).map_err(ResolveError::Failed))
            .collect::<Result<Vec<_>, _>>()?
    };

    Ok(ResolvedTarget {
        host,
        port,
        username,
        host_key_name,
        identity_files,
        known_hosts_files,
        strict,
        use_agent: args.identity_file.is_none()
            && config
                .get("identitiesonly")
                .is_none_or(|value| value != "yes"),
        identity_agent: config
            .get("identityagent")
            .filter(|value| *value != "SSH_AUTH_SOCK")
            .cloned(),
    })
}

fn parse_ssh_config(output: &str) -> HashMap<String, String> {
    let mut config: HashMap<String, String> = HashMap::new();
    for line in output.lines() {
        let Some((name, value)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let value = value.trim();
        let name = name.to_ascii_lowercase();
        let value = value.trim_matches('"');
        if name == "identityfile" {
            config
                .entry(name)
                .and_modify(|paths| {
                    paths.push('\n');
                    paths.push_str(value);
                })
                .or_insert_with(|| value.to_string());
        } else {
            config.insert(name, value.to_string());
        }
    }
    config
}

fn expand_path(value: &str) -> Result<PathBuf, String> {
    let value = value.trim_matches('"');
    let expanded = if value == "~" {
        dirs::home_dir().ok_or_else(|| "Could not resolve the home directory.".to_string())?
    } else if let Some(suffix) = value
        .strip_prefix("~/")
        .or_else(|| value.strip_prefix("~\\"))
    {
        dirs::home_dir()
            .ok_or_else(|| "Could not resolve the home directory.".to_string())?
            .join(suffix)
    } else if value.contains('%') {
        return Err(format!(
            "Could not expand OpenSSH path token in '{value}'; this path form is unsupported."
        ));
    } else {
        PathBuf::from(value)
    };
    Ok(expanded)
}

struct HostKeyVerifier {
    host: String,
    port: u16,
    known_hosts_files: Vec<PathBuf>,
    strict: String,
}

impl client::Handler for HostKeyVerifier {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let public_key = server_public_key.public_key();
        if matches!(self.strict.as_str(), "no" | "off") {
            return Ok(true);
        }
        let mut found = false;
        for path in &self.known_hosts_files {
            match keys::check_known_hosts_path(&self.host, self.port, &public_key, path) {
                Ok(true) => found = true,
                Ok(false) => {}
                Err(keys::Error::IO(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Ok(false),
            }
        }
        if found {
            return Ok(true);
        }
        if self.strict == "accept-new"
            && let Some(path) = self.known_hosts_files.first()
        {
            if let Some(parent) = path.parent()
                && std::fs::create_dir_all(parent).is_err()
            {
                return Ok(false);
            }
            return Ok(keys::known_hosts::learn_known_hosts_path(
                &self.host,
                self.port,
                &public_key,
                path,
            )
            .is_ok());
        }
        Ok(false)
    }
}

async fn connect_and_authenticate(
    target: &ResolvedTarget,
) -> Result<Handle<HostKeyVerifier>, String> {
    let mut timing = ConnectionTiming::new();
    // Read and decode identities off the async runtime, overlapping disk/key
    // parsing with DNS, TCP and key exchange. Preserve configured key order.
    let paths = target.identity_files.clone();
    let identities = tokio::task::spawn_blocking(move || {
        paths
            .into_iter()
            .map(|path| {
                let key = keys::load_secret_key(&path, None)
                    .map(Arc::new)
                    .map_err(|error| {
                        format!("Could not load SSH identity '{}': {error}", path.display())
                    });
                (path, key)
            })
            .collect::<Vec<_>>()
    });
    let config = client::Config {
        nodelay: true,
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 3,
        ..Default::default()
    };
    let handler = HostKeyVerifier {
        host: target.host_key_name.clone(),
        port: target.port,
        known_hosts_files: target.known_hosts_files.clone(),
        strict: target.strict.clone(),
    };
    let mut handle = client::connect(
        Arc::new(config),
        (target.host.as_str(), target.port),
        handler,
    )
    .await
    .map_err(|error| format!("SSH connection failed: {error}"))?;
    timing.mark("handshake");

    let mut last_error = None;
    let identities = identities
        .await
        .map_err(|error| format!("SSH identity loading task failed: {error}"))?;
    timing.mark("identity_load_wait");
    for (identity_file, key) in identities {
        let key = match key {
            Ok(key) => key,
            Err(error) => {
                last_error = Some(error);
                continue;
            }
        };
        let hash = handle
            .best_supported_rsa_hash()
            .await
            .map_err(|error| format!("Could not negotiate RSA authentication: {error}"))?
            .flatten();
        match handle
            .authenticate_publickey(
                target.username.clone(),
                PrivateKeyWithHashAlg::new(key, hash),
            )
            .await
        {
            Ok(result) if result.success() => {
                timing.mark("publickey_auth");
                return Ok(handle);
            }
            Ok(_) => {
                last_error = Some(format!(
                    "SSH authentication failed using '{}'.",
                    identity_file.display()
                ));
            }
            Err(error) => {
                last_error = Some(format!("SSH authentication failed: {error}"));
            }
        }
    }
    if target.use_agent
        && target.identity_agent.as_deref() != Some("none")
        && let Ok(mut agent) = connect_agent(target.identity_agent.as_deref()).await
        && let Ok(identities) = agent.request_identities().await
    {
        let hash = handle
            .best_supported_rsa_hash()
            .await
            .map_err(|e| e.to_string())?
            .flatten();
        for identity in identities {
            match handle
                .authenticate_publickey_with(
                    target.username.clone(),
                    identity.public_key().into_owned(),
                    hash,
                    &mut agent,
                )
                .await
            {
                Ok(result) if result.success() => return Ok(handle),
                _ => {}
            }
        }
    }
    // Do not spend a round trip probing `none` before a usable key. Keep it
    // as a fallback for servers which explicitly allow unauthenticated access.
    if handle
        .authenticate_none(target.username.clone())
        .await
        .map_err(|e| e.to_string())?
        .success()
    {
        timing.mark("none_auth");
        return Ok(handle);
    }
    Err(last_error.unwrap_or_else(|| {
        "No usable SSH identity was available from identity files or the SSH agent.".to_string()
    }))
}

async fn connect_agent(
    path: Option<&str>,
) -> Result<
    keys::agent::client::AgentClient<Box<dyn keys::agent::client::AgentStream + Send + Unpin>>,
    keys::Error,
> {
    use keys::agent::client::AgentClient;
    #[cfg(unix)]
    {
        if let Some(path) = path {
            Ok(
                AgentClient::connect_uds(expand_path(path).map_err(|_| keys::Error::BadAuthSock)?)
                    .await?
                    .dynamic(),
            )
        } else {
            Ok(AgentClient::connect_env().await?.dynamic())
        }
    }
    #[cfg(windows)]
    {
        Ok(
            AgentClient::connect_named_pipe(path.unwrap_or(r"\\.\pipe\openssh-ssh-agent"))
                .await?
                .dynamic(),
        )
    }
}

enum ConnectionError {
    TimedOut,
    Failed(String),
}

enum SessionError {
    TimedOut,
    Failed(String),
}

async fn open_session(
    connection: &SharedConnection,
    permit: Option<OwnedSemaphorePermit>,
    deadline: Option<TokioInstant>,
) -> Result<SpareChannel, SessionError> {
    let (sender, receiver) = oneshot::channel();
    let connection = connection.clone();
    tokio::spawn(async move {
        if sender.is_closed() {
            return;
        }
        // russh doesn't cancel the remote CHANNEL_OPEN when its waiting future
        // is dropped. Finish it in an owned task, retaining the slot, and close
        // the late channel if the caller timed out or was cancelled meanwhile.
        let opened = connection
            .handle
            .channel_open_session()
            .await
            .map(|channel| SpareChannel {
                channel: Some(channel),
                _permit: permit,
                created: Instant::now(),
            })
            .map_err(|error| SessionError::Failed(error.to_string()));
        // The guard also closes a channel queued in the oneshot if the
        // receiver is cancelled immediately after this send succeeds.
        let _ = sender.send(opened);
    });
    let request = async {
        receiver
            .await
            .map_err(|error| SessionError::Failed(error.to_string()))?
    };
    if let Some(deadline) = deadline {
        timeout_at(deadline, request)
            .await
            .map_err(|_| SessionError::TimedOut)?
    } else {
        request.await
    }
}

#[derive(Default)]
struct CaptureBuffer {
    data: Vec<u8>,
    truncated: bool,
}

impl CaptureBuffer {
    fn push(&mut self, data: &[u8], limit: usize) {
        let remaining = limit.saturating_sub(self.data.len());
        self.truncated |= data.len() > remaining;
        self.data
            .extend_from_slice(&data[..data.len().min(remaining)]);
    }
}

struct CapturedOutput {
    exit_code: Option<u32>,
    signal: Option<u32>,
    stdout: CaptureBuffer,
    stderr: CaptureBuffer,
    timed_out: bool,
}

async fn collect_output(
    channel: &mut Channel<russh::client::Msg>,
    deadline: Option<TokioInstant>,
    capture_limit: usize,
) -> CapturedOutput {
    let mut stdout = CaptureBuffer::default();
    let mut stderr = CaptureBuffer::default();
    let mut exit_code = None;
    let mut signal = None;
    let mut timed_out = false;

    loop {
        let message = if let Some(deadline) = deadline {
            match timeout_at(deadline, channel.wait()).await {
                Ok(message) => message,
                Err(_) => {
                    timed_out = true;
                    break;
                }
            }
        } else {
            channel.wait().await
        };
        match message {
            Some(ChannelMsg::Data { data }) => stdout.push(&data, capture_limit),
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => stderr.push(&data, capture_limit),
            Some(ChannelMsg::ExitStatus { exit_status }) => exit_code = Some(exit_status),
            Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                signal = signal_number(&signal_name);
            }
            Some(ChannelMsg::Close) | None => break,
            _ => {}
        }
    }

    CapturedOutput {
        exit_code,
        signal,
        stdout,
        stderr,
        timed_out,
    }
}

pub(crate) fn signal_number(signal: &Sig) -> Option<u32> {
    match signal {
        Sig::ABRT => Some(6),
        Sig::ALRM => Some(14),
        Sig::FPE => Some(8),
        Sig::HUP => Some(1),
        Sig::ILL => Some(4),
        Sig::INT => Some(2),
        Sig::KILL => Some(9),
        Sig::PIPE => Some(13),
        Sig::QUIT => Some(3),
        Sig::SEGV => Some(11),
        Sig::TERM => Some(15),
        Sig::USR1 => Some(10),
        Sig::Custom(_) => None,
    }
}

fn result(
    args: &ExecArguments,
    exit_code: Option<u32>,
    signal: Option<u32>,
    stdout: &str,
    stderr: &str,
    timed_out: bool,
    elapsed: Duration,
) -> Value {
    json!({
        "ok": exit_code == Some(0) && !timed_out,
        "target": args.target,
        "command": args.command,
        "exit_code": exit_code,
        "signal": signal,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "duration_ms": elapsed.as_millis(),
        "stdout_truncated": false,
        "stderr_truncated": false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolution_cache_isolates_connection_options_but_reuses_commands() {
        let original = json!({"target":"host", "command":"true"});
        let key = ResolutionKey::from(&ExecArguments::parse(&original).unwrap());
        let mut changed = original.clone();
        changed["command"] = json!("pwd");
        changed["cwd"] = json!("/tmp");
        assert_eq!(
            key,
            ResolutionKey::from(&ExecArguments::parse(&changed).unwrap())
        );
        for (name, value) in [
            ("target", json!("other")),
            ("port", json!(2222)),
            ("identity_file", json!("another-key")),
            ("known_hosts_file", json!("another-known-hosts")),
            ("strict_host_key_checking", json!("no")),
        ] {
            let mut changed = original.clone();
            changed[name] = value;
            assert_ne!(
                key,
                ResolutionKey::from(&ExecArguments::parse(&changed).unwrap()),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn resolution_cache_coalesces_refreshes_expires_and_retries_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let slot: ResolutionSlot = Arc::new(Mutex::new(None));
        let calls = AtomicUsize::new(0);
        let resolve = || async {
            calls.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(ResolvedTarget {
                host: "host".into(),
                port: 22,
                username: "user".into(),
                host_key_name: "host".into(),
                identity_files: vec![],
                known_hosts_files: vec![],
                strict: "yes".into(),
                use_agent: false,
                identity_agent: None,
            })
        };
        let (a, b, c) = tokio::join!(
            cached_target(&slot, resolve()),
            cached_target(&slot, resolve()),
            cached_target(&slot, resolve()),
        );
        assert_eq!(a.unwrap().host, "host");
        assert!(b.is_ok() && c.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        slot.lock().await.as_mut().unwrap().0 = Instant::now() - RESOLUTION_CACHE_TTL;
        assert!(
            cached_target(&slot, async { Err(ResolveError::TimedOut) })
                .await
                .is_err()
        );
        assert!(cached_target(&slot, resolve()).await.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn capture_limits_report_overflow_without_losing_the_prefix() {
        let mut buffer = CaptureBuffer::default();
        buffer.push(b"abcd", 4);
        assert!(!buffer.truncated);
        buffer.push(b"e", 4);
        assert!(buffer.truncated);
        assert_eq!(buffer.data, b"abcd");
    }

    #[test]
    fn repeated_identity_files_preserve_order_and_spaces() {
        let config =
            parse_ssh_config("identityfile C:/path with spaces/key\nidentityfile ~/.ssh/second\n");
        assert_eq!(
            config["identityfile"],
            "C:/path with spaces/key\n~/.ssh/second"
        );
        assert!(
            ExecArguments::parse(&json!({"target":"host", "command":"true", "timeout":1e300}))
                .is_err()
        );
    }

    #[test]
    fn validates_required_arguments_and_environment() {
        assert!(ExecArguments::parse(&json!({"target": "host"})).is_err());
        assert!(ExecArguments::parse(&json!({"target": " ", "command": "true"})).is_err());
        assert!(
            ExecArguments::parse(&json!({
                "target": "host",
                "command": "true",
                "env": {"BAD-NAME": "value"}
            }))
            .is_err()
        );
        assert!(
            ExecArguments::parse(&json!({
                "target": "host",
                "command": "true",
                "timeout": -1
            }))
            .is_err()
        );
    }

    #[test]
    fn wraps_command_safely_when_environment_or_cwd_is_set() {
        let args = ExecArguments::parse(&json!({
            "target": "host",
            "command": "printf '%s' \"$VALUE\"",
            "cwd": "/tmp/work dir",
            "env": {"VALUE": "it's safe"}
        }))
        .unwrap();
        assert_eq!(
            build_remote_command(&args),
            r#"exec 'sh' -c 'export VALUE='\''it'\''\'\'''\''s safe'\''; cd '\''/tmp/work dir'\'' && printf '\''%s'\'' "$VALUE"'"#
        );
    }

    #[test]
    fn preserves_plain_commands_and_shapes_result() {
        let args = ExecArguments::parse(&json!({
            "target": "alias",
            "command": "true"
        }))
        .unwrap();
        assert_eq!(build_remote_command(&args), "true");
        let value = result(
            &args,
            Some(0),
            None,
            "out",
            "",
            false,
            Duration::from_millis(12),
        );
        assert_eq!(value["ok"], true);
        assert_eq!(value["target"], "alias");
        assert_eq!(value["command"], "true");
        assert_eq!(value["exit_code"], 0);
        assert_eq!(value["signal"], Value::Null);
        assert_eq!(value["stdout"], "out");
        assert_eq!(value["stderr"], "");
        assert_eq!(value["timed_out"], false);
        assert_eq!(value["duration_ms"], 12);
    }
}
