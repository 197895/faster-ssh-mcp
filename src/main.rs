mod rust_backend;
mod rust_files;
mod rust_sessions;
mod rust_sftp;
mod rust_transport;

use std::{collections::BTreeMap, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use clap::Parser;
use rmcp::{
    ErrorData, ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig},
    schemars, tool, tool_handler, tool_router,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ExecArgs {
    #[schemars(description = "OpenSSH target such as host, alias, or user@host.")]
    target: String,
    #[schemars(description = "Command string to execute on the remote host.")]
    command: String,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: Option<BTreeMap<String, String>>,
    #[serde(default)]
    shell: Option<String>,
    #[serde(default)]
    timeout: Option<f64>,
    #[serde(default)]
    tty: Option<bool>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    identity_file: Option<String>,
    #[serde(default)]
    known_hosts_file: Option<String>,
    #[serde(default)]
    strict_host_key_checking: Option<Value>,
    #[serde(default)]
    extra_ssh_args: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct GrepArgs {
    target: String,
    pattern: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    glob: Option<String>,
    #[serde(default)]
    case_insensitive: Option<bool>,
    #[serde(default)]
    output_mode: Option<String>,
    #[serde(default)]
    context: Option<usize>,
    #[serde(default)]
    context_before: Option<usize>,
    #[serde(default)]
    context_after: Option<usize>,
    #[serde(default)]
    head_limit: Option<usize>,
    #[serde(default)]
    timeout: Option<f64>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    identity_file: Option<String>,
    #[serde(default)]
    known_hosts_file: Option<String>,
    #[serde(default)]
    strict_host_key_checking: Option<Value>,
    #[serde(default)]
    extra_ssh_args: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadImageArgs {
    target: String,
    paths: Vec<String>,
    #[serde(default)]
    max_bytes_per_image: Option<usize>,
    #[serde(default)]
    timeout: Option<f64>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    identity_file: Option<String>,
    #[serde(default)]
    known_hosts_file: Option<String>,
    #[serde(default)]
    strict_host_key_checking: Option<Value>,
    #[serde(default)]
    extra_ssh_args: Option<Vec<String>>,
}

// Keep connection fields explicit in each schema so MCP clients see every option.
macro_rules! file_args {
    ($name:ident { $($field:ident: $ty:ty),* $(,)? }) => {
        #[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
        #[serde(deny_unknown_fields)]
        struct $name {
            target: String,
            $($field: $ty,)*
            timeout: Option<f64>,
            port: Option<u16>,
            identity_file: Option<String>,
            known_hosts_file: Option<String>,
            strict_host_key_checking: Option<Value>,
            extra_ssh_args: Option<Vec<String>>,
        }
    };
}

file_args!(ViewArgs {
    path: String,
    view_range: Option<[i64; 2]>,
    force_read_large_files: Option<bool>,
    max_bytes: Option<usize>,
});
file_args!(CreateArgs {
    path: String,
    content: String
});
file_args!(PatchArgs { patch: String });
file_args!(GlobArgs {
    pattern: String,
    path: Option<String>,
    head_limit: Option<usize>,
});
file_args!(ScpArgs {
    direction: String, sources: Vec<String>, destination: String,
    recursive: Option<bool>, preserve_times: Option<bool>, legacy_scp: Option<bool>,
});
file_args!(SyncArgs {
    direction: String, source: String, destination: String,
    delete: Option<bool>, compress: Option<bool>, dry_run: Option<bool>,
    exclude: Option<Vec<String>>, extra_rsync_args: Option<Vec<String>>,
});
file_args!(CopyEndpoint { path: String });
#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct CopyArgs {
    source: CopyEndpoint,
    destination: CopyEndpoint,
    overwrite: Option<bool>,
    timeout: Option<f64>,
}
file_args!(ForwardArgs {
    direction: String, local_port: u16, remote_host: String, remote_port: u16, bind_address: Option<String>,
});
#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListForwardsArgs {
    target: Option<String>,
    include_stopped: Option<bool>,
}
#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct StopForwardArgs {
    forward_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct StartSessionArgs {
    target: String,
    session_name: Option<String>,
    cwd: Option<String>,
    env: Option<BTreeMap<String, String>>,
    shell: Option<String>,
    auto_close: Option<bool>,
    wait_seconds: Option<f64>,
    max_output_chars: Option<usize>,
    port: Option<u16>,
    identity_file: Option<String>,
    known_hosts_file: Option<String>,
    strict_host_key_checking: Option<Value>,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ReadSessionArgs {
    session_id: String,
    wait_seconds: Option<f64>,
    max_output_chars: Option<usize>,
}
#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct WriteSessionArgs {
    session_id: String,
    input: String,
    wait_seconds: Option<f64>,
    max_output_chars: Option<usize>,
}
#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct StopSessionArgs {
    session_id: String,
    force: Option<bool>,
    wait_seconds: Option<f64>,
    max_output_chars: Option<usize>,
}
#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ListSessionArgs {
    target: Option<String>,
    session_name: Option<String>,
    include_exited: Option<bool>,
}

fn arguments<T: Serialize>(args: T) -> Result<Value, ErrorData> {
    serde_json::to_value(args).map_err(|error| ErrorData::internal_error(error.to_string(), None))
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn shield_leading_dash(path: &str) -> String {
    if path.starts_with('-') {
        format!("./{path}")
    } else {
        path.to_string()
    }
}

fn expand_braces(pattern: &str) -> Vec<String> {
    rust_files::expand_braces(pattern)
}

fn image_mime(data: &[u8]) -> Option<&'static str> {
    if data.len() < 12 {
        None
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if data.starts_with(b"\xff\xd8\xff") {
        Some("image/jpeg")
    } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(&b"WEBP"[..]) {
        Some("image/webp")
    } else {
        None
    }
}

fn tool_error(result: Value) -> CallToolResult {
    let message = result
        .get("stderr")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .or_else(|| result.get("message").and_then(Value::as_str))
        .unwrap_or("Remote command failed.");
    let error = json!({
        "ok": false,
        "error_type": "remote_command_error",
        "message": message,
        "details": result,
    });
    let text = serde_json::to_string_pretty(&error).unwrap_or_else(|_| message.to_string());
    let mut response = CallToolResult::error(vec![ContentBlock::text(text)]);
    response.structured_content = Some(error);
    response
}

fn build_grep_command(args: &GrepArgs) -> Result<String, String> {
    if args.target.trim().is_empty() {
        return Err("'target' must be a non-empty string.".to_string());
    }
    if args.pattern.trim().is_empty() || args.pattern.contains('\0') {
        return Err("'pattern' must be a non-empty string without NUL bytes.".to_string());
    }
    if args
        .path
        .as_deref()
        .is_some_and(|path| path.contains('\0') || path.trim().is_empty())
        || args
            .glob
            .as_deref()
            .is_some_and(|glob| glob.contains('\0') || glob.trim().is_empty())
    {
        return Err("'path' and 'glob' cannot be empty or contain NUL bytes.".to_string());
    }
    let mode = args.output_mode.as_deref().unwrap_or("files_with_matches");
    if !matches!(mode, "content" | "files_with_matches" | "count") {
        return Err("'output_mode' must be content, files_with_matches, or count.".to_string());
    }
    if args.head_limit == Some(0) {
        return Err("'head_limit' must be at least one.".to_string());
    }
    let before = args.context.or(args.context_before).unwrap_or(0);
    let after = args.context.or(args.context_after).unwrap_or(0);
    if mode != "content" && (before > 0 || after > 0) {
        return Err("Context options only apply to content mode.".to_string());
    }

    let path = shield_leading_dash(args.path.as_deref().unwrap_or("."));
    let mut command = format!(
        "P={}; if [ ! -e \"$P\" ]; then exit 21; fi; GREP=grep; \
         if command -v ggrep >/dev/null 2>&1; then GREP=ggrep; fi; \
         if printf x | \"$GREP\" -P x >/dev/null 2>&1; then FLAG=-P; else FLAG=-E; fi; \
         exec \"$GREP\" -r -I -H \"$FLAG\"",
        shell_quote(&path)
    );
    command.push_str(match mode {
        "content" => " -n",
        "count" => " -c",
        _ => " -l",
    });
    command.push_str(" --exclude-dir=.git --exclude-dir=.hg --exclude-dir=.svn");
    if args.case_insensitive.unwrap_or(false) {
        command.push_str(" -i");
    }
    if before > 0 && before == after {
        command.push_str(&format!(" -C {}", before));
    } else {
        if before > 0 {
            command.push_str(&format!(" -B {}", before));
        }
        if after > 0 {
            command.push_str(&format!(" -A {}", after));
        }
    }
    if let Some(glob) = &args.glob {
        for variant in expand_braces(glob) {
            command.push_str(&format!(" --include {}", shell_quote(&variant)));
        }
    }
    command.push_str(&format!(" -- {} \"$P\"", shell_quote(&args.pattern)));
    Ok(command)
}

fn parse_grep_content_line(line: &str) -> Option<Value> {
    let bytes = line.as_bytes();
    for (index, separator) in bytes.iter().enumerate() {
        if *separator != b':' && *separator != b'-' {
            continue;
        }
        let digits_start = index + 1;
        let Some(digits_end) = bytes[digits_start..]
            .iter()
            .position(|byte| !byte.is_ascii_digit())
            .map(|offset| digits_start + offset)
        else {
            continue;
        };
        if digits_end == digits_start || bytes.get(digits_end) != Some(separator) {
            continue;
        }
        let line_number = line[digits_start..digits_end].parse::<u64>().ok()?;
        let mut entry = json!({
            "path": &line[..index],
            "line_number": line_number,
            "line": &line[digits_end + 1..],
        });
        if *separator == b'-' {
            entry["is_context"] = Value::Bool(true);
        }
        return Some(entry);
    }
    None
}

struct FasterServer {
    backend: Arc<rust_backend::RustSshBackend>,
    sessions: rust_sessions::Sessions,
    forwards: rust_transport::Forwards,
    tool_router: ToolRouter<Self>,
}

impl FasterServer {
    fn new() -> Self {
        Self {
            backend: Arc::new(rust_backend::RustSshBackend::new()),
            sessions: rust_sessions::Sessions::default(),
            forwards: rust_transport::Forwards::default(),
            tool_router: Self::tool_router(),
        }
    }

    fn ssh_result(
        &self,
        result: Value,
        extra_content: Vec<ContentBlock>,
    ) -> Result<CallToolResult, ErrorData> {
        let pretty = serde_json::to_string_pretty(&result)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        let mut content = vec![ContentBlock::text(pretty)];
        content.extend(extra_content);
        let mut response = CallToolResult::success(content);
        response.structured_content = Some(result);
        Ok(response)
    }

    async fn exec_json(&self, arguments: Value) -> Result<Value, String> {
        self.backend.exec_complete(&arguments).await
    }

    fn file_result(&self, result: Result<Value, String>) -> Result<CallToolResult, ErrorData> {
        match result {
            Ok(value) => self.ssh_result(value, Vec::new()),
            Err(message) => Ok(tool_error(json!({"message": message}))),
        }
    }
}

#[tool_router]
impl FasterServer {
    #[tool(
        description = "Copy files or directories between the local machine and one remote SSH target using the local scp client."
    )]
    async fn ssh_scp(
        &self,
        Parameters(args): Parameters<ScpArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(rust_transport::scp(&arguments(args)?).await)
    }
    #[tool(
        description = "Incrementally sync local and remote files via the local rsync client over SSH. Supports exclusions and dry-run."
    )]
    async fn ssh_sync(
        &self,
        Parameters(args): Parameters<SyncArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(rust_transport::sync(&arguments(args)?).await)
    }
    #[tool(
        description = "Stream one regular file between remote SSH hosts through pooled SFTP connections. Returns SHA-256 and byte count. Existing destinations require overwrite=true."
    )]
    async fn ssh_copy(
        &self,
        Parameters(args): Parameters<CopyArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(rust_sftp::copy(&self.backend, &arguments(args)?).await)
    }
    #[tool(
        description = "Start a dedicated local or remote SSH port forward using the local ssh client. Returns a tracked forward_id."
    )]
    async fn ssh_forward(
        &self,
        Parameters(args): Parameters<ForwardArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(self.forwards.start(&arguments(args)?).await)
    }
    #[tool(
        description = "List tracked SSH port forwards, optionally including stopped entries or filtering by target."
    )]
    async fn ssh_list_forwards(
        &self,
        Parameters(args): Parameters<ListForwardsArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(self.forwards.list(&arguments(args)?).await)
    }
    #[tool(description = "Stop a tracked SSH port forward by forward_id.")]
    async fn ssh_stop_forward(
        &self,
        Parameters(args): Parameters<StopForwardArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(self.forwards.stop(&arguments(args)?).await)
    }

    #[tool(
        description = "Start a persistent remote PTY shell with a local transcript. Use a descriptive session_name; duplicate running names are rejected."
    )]
    async fn ssh_start_session(
        &self,
        Parameters(args): Parameters<StartSessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(
            self.sessions
                .start(&self.backend, &arguments(args)?, false)
                .await,
        )
    }
    #[tool(
        description = "Reuse a running remote PTY session or create one. Supply session_name for reliable reuse. cwd/env/shell apply only at creation."
    )]
    async fn ssh_ensure_session(
        &self,
        Parameters(args): Parameters<StartSessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(
            self.sessions
                .start(&self.backend, &arguments(args)?, true)
                .await,
        )
    }
    #[tool(
        description = "Read unread output and status from a persistent SSH session. wait_seconds defaults to 1; zero polls immediately."
    )]
    async fn ssh_read_session(
        &self,
        Parameters(args): Parameters<ReadSessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(self.sessions.access(&arguments(args)?, "read").await)
    }
    #[tool(
        description = "Write text or control characters to a persistent SSH PTY. Include a trailing newline to submit a command."
    )]
    async fn ssh_write_session(
        &self,
        Parameters(args): Parameters<WriteSessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(self.sessions.access(&arguments(args)?, "write").await)
    }
    #[tool(
        description = "Stop a persistent SSH session and return final unread output. Preserves the transcript. force sends SIGKILL."
    )]
    async fn ssh_stop_session(
        &self,
        Parameters(args): Parameters<StopSessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(self.sessions.access(&arguments(args)?, "stop").await)
    }
    #[tool(
        description = "List tracked persistent SSH sessions, optionally filtering by target, name, and running status."
    )]
    async fn ssh_list_sessions(
        &self,
        Parameters(args): Parameters<ListSessionArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        self.file_result(self.sessions.list(&arguments(args)?).await)
    }

    #[tool(
        description = "Read a remote text file or list a directory. Defaults to a 20 KiB preview; supports line ranges and full reads."
    )]
    async fn ssh_view(
        &self,
        Parameters(args): Parameters<ViewArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let value = serde_json::to_value(args)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        self.file_result(rust_files::view(&self.backend, &value).await)
    }

    #[tool(
        description = "Create a remote text file. Fails if the path already exists or the parent directory is missing."
    )]
    async fn ssh_create(
        &self,
        Parameters(args): Parameters<CreateArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let value = serde_json::to_value(args)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        self.file_result(rust_files::create(&self.backend, &value).await)
    }

    #[tool(
        description = "Apply a Codex apply_patch-format patch to remote text files. Validates all hunks before writing; a later write failure can leave earlier files changed. Supports add, update, and delete."
    )]
    async fn ssh_apply_patch(
        &self,
        Parameters(args): Parameters<PatchArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let value = serde_json::to_value(args)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        self.file_result(rust_files::apply_patch(&self.backend, &value).await)
    }

    #[tool(
        description = "Find remote files by glob pattern, including ** and brace alternatives. Skips version-control directories."
    )]
    async fn ssh_glob(
        &self,
        Parameters(args): Parameters<GlobArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let value = serde_json::to_value(args)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        self.file_result(rust_files::glob(&self.backend, &value).await)
    }

    #[tool(
        description = "Run a one-off remote SSH command and return stdout, stderr, exit metadata, and elapsed duration."
    )]
    async fn ssh_exec(
        &self,
        Parameters(args): Parameters<ExecArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let arguments = serde_json::to_value(args)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        match self.backend.exec(&arguments).await {
            Ok(result) => self.ssh_result(result, Vec::new()),
            Err(message) => {
                let result = json!({
                    "ok": false,
                    "error_type": "ssh_error",
                    "message": message,
                });
                let pretty = serde_json::to_string_pretty(&result)
                    .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
                let mut response = CallToolResult::error(vec![ContentBlock::text(pretty)]);
                response.structured_content = Some(result);
                Ok(response)
            }
        }
    }

    #[tool(
        description = "Search remote file contents using grep. Recursively skips .git, .hg, and .svn directories."
    )]
    async fn ssh_grep(
        &self,
        Parameters(args): Parameters<GrepArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        let mode = args.output_mode.as_deref().unwrap_or("files_with_matches");
        let remote_command = build_grep_command(&args)
            .map_err(|message| ErrorData::invalid_params(message, None))?;

        let mut arguments = serde_json::to_value(&args)
            .map_err(|error| ErrorData::internal_error(error.to_string(), None))?;
        if let Some(object) = arguments.as_object_mut() {
            object.insert("command".to_string(), Value::String(remote_command));
            object.remove("pattern");
            object.remove("path");
            object.remove("glob");
            object.remove("case_insensitive");
            object.remove("output_mode");
            object.remove("context");
            object.remove("context_before");
            object.remove("context_after");
            object.remove("head_limit");
        }
        let result = self
            .exec_json(arguments)
            .await
            .map_err(|message| ErrorData::internal_error(message, None))?;
        let exit_code = result
            .get("exit_code")
            .and_then(Value::as_i64)
            .unwrap_or(-1);
        let timed_out = result.get("timed_out").and_then(Value::as_bool) == Some(true);
        if timed_out || !(0..=1).contains(&exit_code) {
            if timed_out || exit_code == 21 {
                let message = if timed_out {
                    format!(
                        "Remote search under '{}' timed out.",
                        args.path.as_deref().unwrap_or(".")
                    )
                } else {
                    format!(
                        "Remote path does not exist: {}",
                        args.path.as_deref().unwrap_or(".")
                    )
                };
                return Ok(tool_error(json!({
                    "ok": false,
                    "message": message,
                    "details": result,
                })));
            }
            return Ok(tool_error(result));
        }
        let stdout = result
            .get("stdout")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let lines: Vec<&str> = stdout
            .lines()
            .filter(|line| mode != "content" || *line != "--")
            .collect();
        let limit = args.head_limit.unwrap_or(usize::MAX);
        let mut matches: Vec<Value> = lines
            .into_iter()
            .filter_map(|line| match mode {
                "files_with_matches" => Some(json!({"path": line})),
                "count" => {
                    let (path, count) = line.rsplit_once(':').unwrap_or((line, "0"));
                    count
                        .parse::<u64>()
                        .ok()
                        .filter(|count| *count > 0)
                        .map(|count| json!({"path": path, "count": count}))
                }
                _ => parse_grep_content_line(line),
            })
            .collect();
        let truncated = matches.len() > limit;
        matches.truncate(limit);
        let output = json!({
            "ok": true,
            "target": args.target,
            "pattern": args.pattern,
            "path": args.path.as_deref().unwrap_or("."),
            "output_mode": mode,
            "matches": matches,
            "truncated": truncated,
        });
        self.ssh_result(output, Vec::new())
    }

    #[tool(
        description = "Read remote PNG, JPEG, GIF, or WebP images and return native MCP image content. Up to four images, four MiB each."
    )]
    async fn ssh_read_image(
        &self,
        Parameters(args): Parameters<ReadImageArgs>,
    ) -> Result<CallToolResult, ErrorData> {
        if args.target.trim().is_empty() {
            return Err(ErrorData::invalid_params(
                "'target' must be non-empty.",
                None,
            ));
        }
        if args.paths.is_empty() || args.paths.len() > 4 {
            return Err(ErrorData::invalid_params(
                "'paths' must contain between one and four image paths.",
                None,
            ));
        }
        if args
            .paths
            .iter()
            .any(|path| path.trim().is_empty() || path.contains('\0'))
        {
            return Err(ErrorData::invalid_params(
                "Image paths must be non-empty strings without NUL bytes.",
                None,
            ));
        }
        if args
            .paths
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != args.paths.len()
        {
            return Err(ErrorData::invalid_params(
                "'paths' cannot contain duplicates.",
                None,
            ));
        }
        let max_bytes = args.max_bytes_per_image.unwrap_or(4 * 1024 * 1024);
        if max_bytes == 0 || max_bytes > 4 * 1024 * 1024 {
            return Err(ErrorData::invalid_params(
                "'max_bytes_per_image' must be between 1 and 4194304.",
                None,
            ));
        }
        if args
            .extra_ssh_args
            .as_ref()
            .is_some_and(|values| !values.is_empty())
        {
            return Err(ErrorData::invalid_params(
                "'ssh_read_image' does not support 'extra_ssh_args'.",
                None,
            ));
        }

        let mut image_blocks = Vec::new();
        let mut metadata = Vec::new();
        let mut total_bytes = 0usize;
        for path in &args.paths {
            let data =
                match rust_sftp::read_image(&self.backend, &arguments(&args)?, path, max_bytes)
                    .await
                {
                    Ok(data) => data,
                    Err(message) => return Ok(tool_error(json!({"message": message}))),
                };
            let mime = image_mime(&data).ok_or_else(|| {
                ErrorData::invalid_params(
                    "Remote file is not a supported PNG, JPEG, GIF, or WebP image.",
                    None,
                )
            })?;
            total_bytes += data.len();
            if total_bytes > 12 * 1024 * 1024 {
                return Err(ErrorData::invalid_params(
                    "Selected remote images exceed the 12 MiB total limit.",
                    None,
                ));
            }
            image_blocks.push(ContentBlock::image(STANDARD.encode(&data), mime));
            metadata.push(json!({"path": path, "mimeType": mime, "size_bytes": data.len()}));
        }
        let output = json!({
            "ok": true,
            "target": args.target,
            "images_read": image_blocks.len(),
            "total_bytes": total_bytes,
            "images": metadata,
        });
        self.ssh_result(output, image_blocks)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for FasterServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(rmcp::model::Implementation::new(
                env!("CARGO_PKG_NAME"),
                env!("CARGO_PKG_VERSION"),
            ))
            .with_instructions("Rust implementation of faster-ssh-mcp.")
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    #[derive(Parser)]
    #[command(version, about = "SSH MCP server over stdio")]
    struct Cli {}
    Cli::parse();
    let service = FasterServer::new().serve(rmcp::transport::stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_the_application_in_initialize() {
        let info = FasterServer::new().get_info();
        assert_eq!(info.server_info.name, "faster-ssh-mcp");
        assert_eq!(info.server_info.version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn shell_quote_preserves_spaces_and_single_quotes() {
        assert_eq!(shell_quote("two words"), "'two words'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shield_leading_dash("-file"), "./-file");
        assert_eq!(shield_leading_dash("/-file"), "/-file");
    }

    #[test]
    fn image_mime_checks_supported_signatures() {
        assert_eq!(image_mime(b"\x89PNG\r\n\x1a\n........"), Some("image/png"));
        assert_eq!(image_mime(b"\xff\xd8\xff..........."), Some("image/jpeg"));
        assert_eq!(image_mime(b"GIF89a......"), Some("image/gif"));
        assert_eq!(image_mime(b"RIFF....WEBP"), Some("image/webp"));
        assert_eq!(image_mime(b"not an image"), None);
        assert_eq!(image_mime(b"\x89PNG\r\n\x1a\n"), None);
    }

    #[test]
    fn grep_command_quotes_untrusted_values_and_applies_mode() {
        let args = GrepArgs {
            target: "host".to_string(),
            pattern: "two words; touch /tmp/no".to_string(),
            path: Some("/tmp/a file".to_string()),
            glob: Some("*.rs".to_string()),
            case_insensitive: Some(true),
            output_mode: Some("content".to_string()),
            context: Some(2),
            context_before: None,
            context_after: None,
            head_limit: None,
            timeout: None,
            port: None,
            identity_file: None,
            known_hosts_file: None,
            strict_host_key_checking: None,
            extra_ssh_args: None,
        };
        let command = build_grep_command(&args).unwrap();
        assert!(command.contains(" -n"));
        assert!(command.contains("--include '*.rs'"));
        assert!(command.contains("'two words; touch /tmp/no'"));
        assert!(command.contains("P='/tmp/a file'"));
        assert!(command.contains(" -C 2"));
    }

    #[test]
    fn grep_glob_braces_expand_one_level() {
        assert_eq!(expand_braces("src/*.{rs,py}"), vec!["src/*.rs", "src/*.py"]);
        assert_eq!(
            expand_braces("src/{a,{b,c}}.rs"),
            vec!["src/a.rs", "src/b.rs", "src/c.rs"]
        );
    }

    #[test]
    fn grep_content_parser_preserves_context_metadata() {
        assert_eq!(
            parse_grep_content_line("src/main.rs-12-before"),
            Some(json!({
                "path": "src/main.rs",
                "line_number": 12,
                "line": "before",
                "is_context": true,
            }))
        );
        assert_eq!(
            parse_grep_content_line("src/main.rs:13:match"),
            Some(json!({
                "path": "src/main.rs",
                "line_number": 13,
                "line": "match",
            }))
        );
        assert_eq!(parse_grep_content_line("--"), None);
    }

    #[test]
    fn grep_rejects_context_outside_content_mode() {
        let args = GrepArgs {
            target: "host".to_string(),
            pattern: "x".to_string(),
            path: None,
            glob: None,
            case_insensitive: None,
            output_mode: Some("count".to_string()),
            context: Some(1),
            context_before: None,
            context_after: None,
            head_limit: None,
            timeout: None,
            port: None,
            identity_file: None,
            known_hosts_file: None,
            strict_host_key_checking: None,
            extra_ssh_args: None,
        };
        assert!(
            build_grep_command(&args)
                .unwrap_err()
                .contains("Context options")
        );
    }
}
