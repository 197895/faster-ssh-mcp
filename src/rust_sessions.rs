use chrono::{DateTime, Utc};
use russh::{Channel, ChannelMsg, Sig, client};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, VecDeque},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    sync::{Mutex, Notify, mpsc, oneshot},
    time::Instant,
};

const UNREAD_CAP: usize = 1_048_576;

enum Control {
    Write(String, oneshot::Sender<Result<(), String>>),
    Stop(bool, oneshot::Sender<Result<(), String>>),
}

struct Session {
    id: String,
    name: Option<String>,
    target: String,
    auto_close: bool,
    transcript: PathBuf,
    state: Mutex<State>,
    changed: Notify,
    control: mpsc::Sender<Control>,
}

struct State {
    started: DateTime<Utc>,
    activity: DateTime<Utc>,
    ended: Option<DateTime<Utc>>,
    exit_code: Option<u32>,
    signal: Option<u32>,
    reason: Option<String>,
    unread: VecDeque<char>,
    dropped: usize,
    generation: u64,
    transcript_bytes: usize,
}

impl Session {
    fn snapshot(&self, state: &State) -> Value {
        let now = Utc::now();
        let path = self.transcript.to_string_lossy();
        let command = if cfg!(windows) {
            format!(
                "Get-Content -Wait -LiteralPath '{}'",
                path.replace('\'', "''")
            )
        } else {
            format!("tail -f -- '{}'", path.replace('\'', "'\\''"))
        };
        json!({
            "ok": true, "session_id": self.id, "session_name": self.name,
            "target": self.target, "running": state.ended.is_none(), "auto_close": self.auto_close,
            "started_at": state.started.to_rfc3339(), "ended_at": state.ended.map(|date| date.to_rfc3339()),
            "uptime_seconds": (state.ended.unwrap_or(now) - state.started).num_milliseconds().max(0) as f64 / 1000.0,
            "idle_seconds": (now - state.activity).num_milliseconds().max(0) as f64 / 1000.0,
            "exit_code": state.exit_code, "signal": state.signal, "exit_reason": state.reason,
            "pending_output_chars": state.unread.len(), "dropped_output_chars": state.dropped,
            "transcript_size_bytes": state.transcript_bytes,
            "observer": {"mode": "transcript", "transcript_path": path, "command": command},
        })
    }

    async fn read(&self, wait: Duration, max_chars: usize, after: Option<u64>) -> Value {
        let deadline = Instant::now() + wait;
        loop {
            // Register before inspecting state to avoid losing a reader notification.
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mut state = self.state.lock().await;
            if state.ended.is_some()
                || Instant::now() >= deadline
                || (!state.unread.is_empty()
                    && after.is_none_or(|generation| generation != state.generation))
            {
                let count = max_chars.min(state.unread.len());
                let output: String = state.unread.drain(..count).collect();
                let mut snapshot = self.snapshot(&state);
                snapshot["output"] = json!(output);
                snapshot["truncated"] = json!(!state.unread.is_empty());
                return snapshot;
            }
            drop(state);
            let _ = tokio::time::timeout_at(deadline, notified).await;
        }
    }

    async fn append(&self, file: &mut tokio::fs::File, text: &str) -> Result<(), String> {
        if text.is_empty() {
            return Ok(());
        }
        file.write_all(text.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        file.flush().await.map_err(|e| e.to_string())?;
        let mut state = self.state.lock().await;
        state.transcript_bytes += text.len();
        state.activity = Utc::now();
        state.generation += 1;
        state.unread.extend(text.chars());
        let overflow = state.unread.len().saturating_sub(UNREAD_CAP);
        state.unread.drain(..overflow);
        state.dropped += overflow;
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }
}

/// Preserve UTF-8 characters split across SSH packets.
#[derive(Default)]
struct Decoder(Vec<u8>);
impl Decoder {
    fn decode(&mut self, data: &[u8], finish: bool) -> String {
        self.0.extend_from_slice(data);
        let mut result = String::new();
        let mut offset = 0;
        while offset < self.0.len() {
            match std::str::from_utf8(&self.0[offset..]) {
                Ok(text) => {
                    result.push_str(text);
                    offset = self.0.len();
                }
                Err(error) => {
                    let end = offset + error.valid_up_to();
                    result.push_str(std::str::from_utf8(&self.0[offset..end]).unwrap());
                    offset = end;
                    if let Some(length) = error.error_len() {
                        result.push('\u{fffd}');
                        offset += length;
                    } else if finish {
                        result.push('\u{fffd}');
                        offset = self.0.len();
                    } else {
                        break;
                    }
                }
            }
        }
        self.0.drain(..offset);
        result
    }
}

async fn drive(
    session: Arc<Session>,
    mut channel: Channel<client::Msg>,
    mut control: mpsc::Receiver<Control>,
    mut file: tokio::fs::File,
) {
    let mut decoder = Decoder::default();
    let mut failure = None;
    let mut stop_ack = None;
    loop {
        tokio::select! {
            message = channel.wait() => match message {
                Some(ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. }) => {
                    if let Err(error) = session.append(&mut file, &decoder.decode(&data, false)).await {
                        failure = Some(error); break;
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => session.state.lock().await.exit_code = Some(exit_status),
                Some(ChannelMsg::ExitSignal { signal_name, .. }) => session.state.lock().await.signal = crate::rust_backend::signal_number(&signal_name),
                Some(ChannelMsg::Failure) => { failure = Some("Remote shell request failed.".to_string()); break; }
                Some(ChannelMsg::Close) | None => break,
                _ => {},
            },
            command = control.recv() => match command {
                Some(Control::Write(input, ack)) => {
                    let result = channel.data(input.as_bytes()).await.map_err(|e| e.to_string());
                    session.state.lock().await.activity = Utc::now();
                    let _ = ack.send(result);
                }
                Some(Control::Stop(force, ack)) => {
                    session.state.lock().await.reason = Some(if force { "killed" } else { "terminated" }.to_string());
                    let _ = channel.signal(if force { Sig::KILL } else { Sig::TERM }).await;
                    let result = channel.close().await.map_err(|e| e.to_string());
                    stop_ack = Some((ack, result));
                    break;
                }
                None => { let _ = channel.close().await; break; }
            }
        }
    }
    let _ = session.append(&mut file, &decoder.decode(&[], true)).await;
    let _ = channel.close().await;
    let mut state = session.state.lock().await;
    state.ended = Some(Utc::now());
    if let Some(error) = failure {
        state.reason = Some(error);
    }
    if state.reason.is_none() {
        state.reason = Some(
            if state.exit_code == Some(0) {
                "exited"
            } else {
                "failed"
            }
            .to_string(),
        );
    }
    drop(state);
    session.changed.notify_waiters();
    if let Some((ack, result)) = stop_ack {
        let _ = ack.send(result);
    }
}

#[derive(Default)]
pub struct Sessions {
    entries: Mutex<HashMap<String, Arc<Session>>>,
}

fn text<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty() && !s.contains('\0'))
        .ok_or_else(|| format!("'{name}' must be a non-empty string without NUL bytes."))
}

fn read_options(args: &Value, default_wait: f64) -> Result<(Duration, usize), String> {
    let seconds = args
        .get("wait_seconds")
        .filter(|v| !v.is_null())
        .map_or(Some(default_wait), Value::as_f64)
        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0 && *seconds <= 3600.0)
        .ok_or("'wait_seconds' must be between 0 and 3600.")?;
    let max = args
        .get("max_output_chars")
        .filter(|v| !v.is_null())
        .map_or(Some(20_000), Value::as_u64)
        .filter(|max| *max > 0)
        .ok_or("'max_output_chars' must be a positive integer.")?;
    Ok((
        Duration::from_secs_f64(seconds),
        usize::try_from(max).unwrap_or(usize::MAX),
    ))
}

impl Sessions {
    async fn prune(entries: &mut HashMap<String, Arc<Session>>) {
        let now = Utc::now();
        let mut expired = Vec::new();
        for (id, session) in entries.iter() {
            if let Some(ended) = session.state.lock().await.ended
                && (now - ended).num_seconds() > if session.auto_close { 300 } else { 3600 }
            {
                expired.push(id.clone());
            }
        }
        for id in expired {
            entries.remove(&id);
        }
    }

    pub async fn start(
        &self,
        backend: &crate::rust_backend::RustSshBackend,
        args: &Value,
        ensure: bool,
    ) -> Result<Value, String> {
        let target = text(args, "target")?;
        let name = args
            .get("session_name")
            .filter(|v| !v.is_null())
            .map(|_| text(args, "session_name").map(str::to_string))
            .transpose()?;
        let (wait, max) = read_options(args, 1.0)?;
        let mut entries = self.entries.lock().await;
        Self::prune(&mut entries).await;
        let mut matches = Vec::new();
        for session in entries.values() {
            if session.target == target
                && (name.is_none() || session.name == name)
                && session.state.lock().await.ended.is_none()
            {
                matches.push(session.clone());
            }
        }
        if ensure && matches.len() > 1 {
            return Err(
                "Multiple running sessions match; provide a unique session_name.".to_string(),
            );
        }
        if !ensure && name.is_some() && !matches.is_empty() {
            return Err(
                "A running session with this name already exists; use ssh_ensure_session."
                    .to_string(),
            );
        }
        let reused = ensure && !matches.is_empty();
        let session = if reused {
            matches.remove(0)
        } else {
            let id = uuid::Uuid::new_v4().simple().to_string();
            let root = std::env::var_os("FASTER_SSH_STATE_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| {
                    dirs::state_dir()
                        .unwrap_or_else(std::env::temp_dir)
                        .join("faster-ssh-mcp")
                        .join("sessions")
                });
            let directory = root.join(&id);
            tokio::fs::create_dir_all(&directory)
                .await
                .map_err(|e| e.to_string())?;
            let transcript = directory.join("transcript.log");
            let file = tokio::fs::File::create(&transcript)
                .await
                .map_err(|e| e.to_string())?;
            let channel = backend.open_shell(args).await?;
            let (tx, rx) = mpsc::channel(16);
            let now = Utc::now();
            let session = Arc::new(Session {
                id: id.clone(),
                name: name.clone(),
                target: target.to_string(),
                auto_close: args
                    .get("auto_close")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                transcript,
                control: tx,
                changed: Notify::new(),
                state: Mutex::new(State {
                    started: now,
                    activity: now,
                    ended: None,
                    exit_code: None,
                    signal: None,
                    reason: None,
                    unread: VecDeque::new(),
                    dropped: 0,
                    generation: 0,
                    transcript_bytes: 0,
                }),
            });
            tokio::spawn(drive(session.clone(), channel, rx, file));
            entries.insert(id, session.clone());
            session
        };
        drop(entries);
        let mut value = session.read(wait, max, None).await;
        if ensure {
            value["created"] = json!(!reused);
            value["reused"] = json!(reused);
            value["matched_by"] = if reused {
                json!(if name.is_some() {
                    "session_name"
                } else {
                    "target"
                })
            } else {
                Value::Null
            };
        }
        Ok(value)
    }

    pub async fn access(&self, args: &Value, operation: &str) -> Result<Value, String> {
        let id = text(args, "session_id")?;
        let (wait, max) = read_options(args, if operation == "stop" { 2.0 } else { 1.0 })?;
        let session = self
            .entries
            .lock()
            .await
            .get(id)
            .cloned()
            .ok_or_else(|| format!("Unknown session_id '{id}'."))?;
        let state = session.state.lock().await;
        let running = state.ended.is_none();
        let generation = state.generation;
        drop(state);
        if operation == "write" {
            if !running {
                return Err(format!("Session '{id}' has already exited."));
            }
            let input = args
                .get("input")
                .and_then(Value::as_str)
                .ok_or("'input' is required and must be a string.")?;
            let (ack, receiver) = oneshot::channel();
            tokio::time::timeout(Duration::from_secs(10), async {
                session
                    .control
                    .send(Control::Write(input.to_string(), ack))
                    .await
                    .map_err(|_| "Session has exited.".to_string())?;
                receiver
                    .await
                    .map_err(|_| "Session has exited.".to_string())?
            })
            .await
            .map_err(|_| "Session write timed out.".to_string())??;
        } else if operation == "stop" && running {
            let (ack, receiver) = oneshot::channel();
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let _ = tokio::time::timeout(Duration::from_secs(5), async {
                let _ = session.control.send(Control::Stop(force, ack)).await;
                let _ = receiver.await;
            })
            .await;
        }
        let mut value = session
            .read(
                wait,
                max,
                if operation == "write" {
                    Some(generation)
                } else {
                    None
                },
            )
            .await;
        if operation == "stop" {
            value["was_running"] = json!(running);
        }
        Ok(value)
    }

    pub async fn list(&self, args: &Value) -> Result<Value, String> {
        let mut entries = self.entries.lock().await;
        Self::prune(&mut entries).await;
        let mut sessions = Vec::new();
        for session in entries.values() {
            let state = session.state.lock().await;
            if args.get("include_exited").and_then(Value::as_bool) == Some(false)
                && state.ended.is_some()
            {
                continue;
            }
            if args
                .get("target")
                .and_then(Value::as_str)
                .is_some_and(|target| session.target != target)
            {
                continue;
            }
            if args
                .get("session_name")
                .and_then(Value::as_str)
                .is_some_and(|name| session.name.as_deref() != Some(name))
            {
                continue;
            }
            sessions.push(session.snapshot(&state));
        }
        sessions.sort_by(|a, b| a["started_at"].as_str().cmp(&b["started_at"].as_str()));
        Ok(json!({"ok": true, "count": sessions.len(), "sessions": sessions}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_fixture(
        id: &str,
        auto_close: bool,
        ended_ago: Option<i64>,
        transcript: PathBuf,
    ) -> Arc<Session> {
        let (control, _) = mpsc::channel(1);
        let now = Utc::now();
        Arc::new(Session {
            id: id.to_string(),
            name: Some(id.to_string()),
            target: "test-host".to_string(),
            auto_close,
            transcript,
            control,
            changed: Notify::new(),
            state: Mutex::new(State {
                started: now - chrono::Duration::hours(2),
                activity: now,
                ended: ended_ago.map(|seconds| now - chrono::Duration::seconds(seconds)),
                exit_code: ended_ago.map(|_| 0),
                signal: None,
                reason: None,
                unread: VecDeque::new(),
                dropped: 0,
                generation: 0,
                transcript_bytes: 0,
            }),
        })
    }

    #[tokio::test]
    async fn pruning_respects_retention_keeps_running_sessions_and_transcripts() {
        let directory = tempfile::tempdir().unwrap();
        let mut entries = HashMap::new();
        for (id, auto_close, age) in [
            ("auto-expired", true, Some(600)),
            ("normal-retained", false, Some(600)),
            ("normal-expired", false, Some(4000)),
            ("running", true, None),
        ] {
            let path = directory.path().join(format!("{id}.log"));
            std::fs::write(&path, "retained transcript").unwrap();
            entries.insert(id.to_string(), session_fixture(id, auto_close, age, path));
        }
        Sessions::prune(&mut entries).await;
        assert_eq!(entries.len(), 2);
        assert!(entries.contains_key("normal-retained"));
        assert!(entries.contains_key("running"));
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 4);
    }

    #[tokio::test]
    async fn snapshot_preserves_literal_transcript_paths_and_single_status() {
        let path = PathBuf::from("user's [state]").join("transcript.log");
        let session = session_fixture("snapshot", false, None, path.clone());
        let snapshot = session.snapshot(&*session.state.lock().await);
        assert_eq!(snapshot["running"], true);
        assert!(snapshot.get("state").is_none());
        let observer = snapshot["observer"].as_object().unwrap();
        assert_eq!(observer.len(), 3);
        assert_eq!(observer["mode"], "transcript");
        assert_eq!(observer["transcript_path"], path.to_string_lossy().as_ref());
        let command = observer["command"].as_str().unwrap();
        if cfg!(windows) {
            assert!(command.starts_with("Get-Content -Wait -LiteralPath "));
            assert!(command.contains("user''s [state]"));
        } else {
            assert_eq!(command, "tail -f -- 'user'\\''s [state]/transcript.log'");
        }
    }
    #[test]
    fn decodes_split_unicode_and_invalid_sequences() {
        let mut decoder = Decoder::default();
        assert_eq!(decoder.decode(&[0xe4, 0xbd], false), "");
        assert_eq!(decoder.decode(&[0xa0, 0xff], false), "\u{4f60}\u{fffd}");
        assert_eq!(decoder.decode(&[0xe4], false), "");
        assert_eq!(decoder.decode(&[], true), "\u{fffd}");
    }
}
