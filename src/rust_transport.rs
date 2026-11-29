use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::PathBuf,
    process::Stdio,
    time::{Duration, Instant},
};
use tokio::{
    process::{Child, Command},
    sync::Mutex,
};

pub fn string<'a>(args: &'a Value, name: &str) -> Result<&'a str, String> {
    args.get(name)
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty() && !text.contains(['\0', '\r', '\n']))
        .ok_or_else(|| format!("'{name}' must be a non-empty string without NUL or newlines."))
}

fn list(args: &Value, name: &str) -> Result<Vec<String>, String> {
    let Some(value) = args.get(name).filter(|v| !v.is_null()) else {
        return Ok(Vec::new());
    };
    value
        .as_array()
        .ok_or_else(|| format!("'{name}' must be an array of strings."))?
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|s| !s.is_empty() && !s.contains(['\0', '\r', '\n']))
                .map(str::to_string)
                .ok_or_else(|| format!("Invalid string in '{name}'."))
        })
        .collect()
}

fn flag(args: &Value, name: &str, default: bool) -> bool {
    args.get(name).and_then(Value::as_bool).unwrap_or(default)
}

pub fn timeout(args: &Value) -> Result<Duration, String> {
    let seconds = args
        .get("timeout")
        .filter(|v| !v.is_null())
        .map_or(Some(30.0), Value::as_f64)
        .filter(|seconds| seconds.is_finite() && *seconds > 0.0 && *seconds <= 31_536_000.0)
        .ok_or("'timeout' must be a positive number no larger than one year.")?;
    Ok(Duration::from_secs_f64(seconds))
}

fn quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn command(binary: &str) -> Command {
    let mut command = Command::new(binary);
    command.stdin(Stdio::null()).kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    command
}

fn connection_args(args: &Value, port_flag: &str) -> Result<Vec<String>, String> {
    let target = string(args, "target")?;
    if target.starts_with('-') {
        return Err("'target' cannot begin with '-'.".to_string());
    }
    let mut result = vec!["-o".to_string(), "BatchMode=yes".to_string()];
    if let Some(port) = args.get("port").filter(|v| !v.is_null()) {
        let port = port
            .as_u64()
            .filter(|p| (1..=65535).contains(p))
            .ok_or("'port' must be between 1 and 65535.")?;
        result.extend([port_flag.to_string(), port.to_string()]);
    }
    for (key, option) in [
        ("identity_file", "IdentityFile"),
        ("known_hosts_file", "UserKnownHostsFile"),
    ] {
        if args.get(key).is_some_and(|v| !v.is_null()) {
            result.extend(["-o".to_string(), format!("{option}={}", string(args, key)?)]);
        }
    }
    if let Some(strict) = args
        .get("strict_host_key_checking")
        .filter(|v| !v.is_null())
    {
        let strict = match strict {
            Value::Bool(value) => if *value { "yes" } else { "no" }.to_string(),
            Value::String(value) => value.to_ascii_lowercase(),
            _ => return Err("Invalid strict_host_key_checking value.".to_string()),
        };
        if !["yes", "ask", "accept-new", "no", "off"].contains(&strict.as_str()) {
            return Err("Invalid strict_host_key_checking value.".to_string());
        }
        result.extend(["-o".to_string(), format!("StrictHostKeyChecking={strict}")]);
    }
    let extras = list(args, "extra_ssh_args")?;
    for (index, arg) in extras.iter().enumerate() {
        if ["-L", "-R", "-D", "-W"]
            .iter()
            .any(|flag| arg.starts_with(flag))
        {
            return Err(format!("Blocked SSH flag '{arg}'; use ssh_forward."));
        }
        let option = if arg == "-o" {
            extras.get(index + 1).map(String::as_str)
        } else {
            arg.strip_prefix("-o")
        };
        if let Some(option) = option {
            let key = option
                .split(['=', ' ', '\t'])
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            if [
                "proxycommand",
                "localcommand",
                "permitlocalcommand",
                "localforward",
                "remoteforward",
                "dynamicforward",
            ]
            .contains(&key.as_str())
            {
                return Err(format!("Blocked SSH option '{key}'."));
            }
        }
    }
    result.extend(extras);
    Ok(result)
}

async fn run(binary: &str, argv: Vec<String>, args: &Value) -> Result<Value, String> {
    let started = Instant::now();
    let output = tokio::time::timeout(timeout(args)?, command(binary).args(argv).output()).await;
    match output {
        Ok(Ok(output)) => Ok(
            json!({"ok": output.status.success(), "exit_code": output.status.code(), "signal": null,
            "stdout": String::from_utf8_lossy(&output.stdout), "stderr": String::from_utf8_lossy(&output.stderr),
            "timed_out": false, "duration_ms": started.elapsed().as_millis()}),
        ),
        Ok(Err(error)) => Err(format!("Could not run '{binary}': {error}")),
        Err(_) => Ok(
            json!({"ok": false, "exit_code": null, "signal": null, "stdout": "", "stderr": "", "timed_out": true, "duration_ms": started.elapsed().as_millis()}),
        ),
    }
}

fn remote(target: &str, path: &str) -> String {
    let (user, host) = target
        .rsplit_once('@')
        .map_or((String::new(), target), |(user, host)| {
            (format!("{user}@"), host)
        });
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    format!("{user}{host}:{path}")
}

fn local(path: &str, source: bool, recursive: bool) -> Result<String, String> {
    let expanded = shellexpand::tilde(path);
    let path = PathBuf::from(expanded.as_ref());
    let path = if path.is_absolute() {
        path
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    };
    if source && (!path.exists() || (path.is_dir() && !recursive)) {
        return Err(format!(
            "Local source is missing or requires recursive=true: {}",
            path.display()
        ));
    }
    let mut result = path.to_string_lossy().to_string();
    if (expanded.ends_with('/') || expanded.ends_with('\\'))
        && !result.ends_with(std::path::MAIN_SEPARATOR)
    {
        result.push(std::path::MAIN_SEPARATOR);
    }
    Ok(result)
}

pub async fn scp(args: &Value) -> Result<Value, String> {
    let target = string(args, "target")?;
    let direction = string(args, "direction")?;
    let sources = list(args, "sources")?;
    if sources.is_empty() {
        return Err("'sources' must contain at least one path.".to_string());
    }
    let destination = string(args, "destination")?;
    let mut argv = connection_args(args, "-P")?;
    let recursive = flag(args, "recursive", false);
    for (key, option) in [
        ("recursive", "-r"),
        ("preserve_times", "-p"),
        ("legacy_scp", "-O"),
    ] {
        if flag(args, key, false) {
            argv.push(option.to_string());
        }
    }
    argv.push("--".to_string());
    match direction {
        "upload" => {
            for source in &sources {
                argv.push(local(source, true, recursive)?);
            }
            argv.push(remote(target, destination));
        }
        "download" => {
            if sources.len() > 1
                && !PathBuf::from(shellexpand::tilde(destination).as_ref()).is_dir()
            {
                return Err(
                    "Multiple sources require an existing local destination directory.".to_string(),
                );
            }
            argv.extend(sources.iter().map(|source| remote(target, source)));
            argv.push(local(destination, false, false)?);
        }
        _ => return Err("'direction' must be upload or download.".to_string()),
    }
    let mut result = run("scp", argv, args).await?;
    result["target"] = json!(target);
    result["direction"] = json!(direction);
    Ok(result)
}

pub async fn exec(args: &Value) -> Result<Value, String> {
    let target = string(args, "target")?;
    let remote_command = crate::rust_backend::prepare_command(args)?;
    let mut argv = connection_args(args, "-p")?;
    argv.push("-n".to_string());
    argv.push(
        if flag(args, "tty", false) {
            "-tt"
        } else {
            "-T"
        }
        .to_string(),
    );
    argv.extend(["--".to_string(), target.to_string(), remote_command]);
    let mut result = run("ssh", argv, args).await?;
    result["target"] = json!(target);
    result["command"] = args["command"].clone();
    result["stdout_truncated"] = json!(false);
    result["stderr_truncated"] = json!(false);
    Ok(result)
}

pub async fn sync(args: &Value) -> Result<Value, String> {
    let target = string(args, "target")?;
    let source = string(args, "source")?;
    let destination = string(args, "destination")?;
    let direction = string(args, "direction")?;
    let transport = std::iter::once("ssh".to_string())
        .chain(connection_args(args, "-p")?)
        .map(|item| quote(&item))
        .collect::<Vec<_>>()
        .join(" ");
    let mut argv = vec!["-a".to_string()];
    for (key, option, default) in [
        ("compress", "-z", true),
        ("delete", "--delete", false),
        ("dry_run", "--dry-run", false),
    ] {
        if flag(args, key, default) {
            argv.push(option.to_string());
        }
    }
    for pattern in list(args, "exclude")? {
        argv.push(format!("--exclude={pattern}"));
    }
    for arg in list(args, "extra_rsync_args")? {
        if arg.starts_with("-e") || arg.starts_with("--rsh") || arg.starts_with("--rsync-path") {
            return Err(format!("Blocked rsync transport option '{arg}'."));
        }
        argv.push(arg);
    }
    argv.extend(["-e".to_string(), transport, "--".to_string()]);
    match direction {
        "upload" => argv.extend([local(source, true, true)?, remote(target, destination)]),
        "download" => argv.extend([remote(target, source), local(destination, false, false)?]),
        _ => return Err("'direction' must be upload or download.".to_string()),
    }
    let mut result = run("rsync", argv, args).await?;
    result["target"] = json!(target);
    result["direction"] = json!(direction);
    Ok(result)
}

struct Forward {
    child: Child,
    metadata: Value,
    stderr_path: PathBuf,
}
impl Forward {
    fn snapshot(&mut self) -> Result<Value, String> {
        let status = self.child.try_wait().map_err(|e| e.to_string())?;
        let mut value = self.metadata.clone();
        value["running"] = json!(status.is_none());
        value["exit_code"] = json!(status.and_then(|status| status.code()));
        if status.is_some()
            && let Ok(stderr) = std::fs::read_to_string(&self.stderr_path)
        {
            value["stderr"] = json!(stderr);
        }
        Ok(value)
    }
}
impl Drop for Forward {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.stderr_path);
    }
}

#[derive(Default)]
pub struct Forwards {
    entries: Mutex<HashMap<String, Forward>>,
}
impl Forwards {
    pub async fn start(&self, args: &Value) -> Result<Value, String> {
        let target = string(args, "target")?;
        let direction = string(args, "direction")?;
        let flag = match direction {
            "local" => "-L",
            "remote" => "-R",
            _ => return Err("'direction' must be local or remote.".to_string()),
        };
        let port = |name| {
            args.get(name)
                .and_then(Value::as_u64)
                .filter(|p| (1..=65535).contains(p))
                .ok_or_else(|| format!("'{name}' must be between 1 and 65535."))
        };
        let local_port = port("local_port")?;
        let remote_port = port("remote_port")?;
        let host = string(args, "remote_host")?;
        let bind = args
            .get("bind_address")
            .and_then(Value::as_str)
            .unwrap_or("127.0.0.1");
        if bind.contains(['\0', '\r', '\n']) {
            return Err("Invalid bind_address.".to_string());
        }
        let bracket = |host: &str| {
            if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]")
            } else {
                host.to_string()
            }
        };
        let mut argv = connection_args(args, "-p")?;
        argv.extend([
            "-o".to_string(),
            "ExitOnForwardFailure=yes".to_string(),
            "-o".to_string(),
            "ServerAliveInterval=30".to_string(),
            "-N".to_string(),
            flag.to_string(),
            format!(
                "{}:{local_port}:{}:{remote_port}",
                bracket(bind),
                bracket(host)
            ),
            "--".to_string(),
            target.to_string(),
        ]);
        let id = uuid::Uuid::new_v4().simple().to_string();
        let stderr_path = std::env::temp_dir().join(format!("faster-ssh-forward-{id}.log"));
        let stderr = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&stderr_path)
            .map_err(|e| e.to_string())?;
        let child = command("ssh")
            .args(argv)
            .stdout(Stdio::null())
            .stderr(stderr)
            .spawn()
            .map_err(|e| e.to_string())?;
        let mut entry = Forward {
            child,
            stderr_path,
            metadata: json!({"ok": true, "forward_id": id, "target": target, "direction": direction,
            "local_port": local_port, "remote_host": host, "remote_port": remote_port, "bind_address": bind, "started_at": chrono::Utc::now().to_rfc3339()}),
        };
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut value = entry.snapshot()?;
        value["ok"] = value["running"].clone();
        self.entries.lock().await.insert(id, entry);
        Ok(value)
    }

    pub async fn list(&self, args: &Value) -> Result<Value, String> {
        let mut values = Vec::new();
        for entry in self.entries.lock().await.values_mut() {
            let value = entry.snapshot()?;
            if args
                .get("target")
                .and_then(Value::as_str)
                .is_some_and(|target| value["target"] != target)
            {
                continue;
            }
            if !flag(args, "include_stopped", false) && value["running"] == false {
                continue;
            }
            values.push(value);
        }
        Ok(json!({"ok": true, "count": values.len(), "forwards": values}))
    }

    pub async fn stop(&self, args: &Value) -> Result<Value, String> {
        let id = string(args, "forward_id")?;
        let mut entries = self.entries.lock().await;
        let entry = entries
            .get_mut(id)
            .ok_or_else(|| format!("Unknown forward_id '{id}'."))?;
        let running = entry.child.try_wait().map_err(|e| e.to_string())?.is_none();
        if running {
            entry.child.kill().await.map_err(|e| e.to_string())?;
        }
        let mut value = entry.snapshot()?;
        value["was_running"] = json!(running);
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocks_attached_forward_and_local_command_options() {
        for option in [
            json!(["-L8000:host:80"]),
            json!(["-o", "ProxyCommand anything"]),
            json!(["-oLocalCommand=anything"]),
        ] {
            assert!(
                connection_args(&json!({"target":"host", "extra_ssh_args":option}), "-p").is_err()
            );
        }
        assert_eq!(remote("user@::1", "/a b"), "user@[::1]:/a b");
    }
}
