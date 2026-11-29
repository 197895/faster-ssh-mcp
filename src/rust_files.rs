use regex::Regex;
use serde_json::{Map, Value, json};
use std::collections::HashSet;

const DEFAULT_VIEW_MAX_BYTES: u64 = 20_480;

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn value_string<'a>(
    args: &'a Value,
    name: &str,
    required: bool,
) -> Result<Option<&'a str>, String> {
    let value = args.get(name);
    if value.is_none() || value == Some(&Value::Null) {
        return if required {
            Err(format!("'{name}' is required."))
        } else {
            Ok(None)
        };
    }
    let value = value
        .and_then(Value::as_str)
        .ok_or_else(|| format!("'{name}' must be a string."))?;
    if value.contains('\0') {
        return Err(format!("'{name}' cannot contain NUL bytes."));
    }
    if value.trim().is_empty() {
        return Err(format!("'{name}' must be a non-empty string."));
    }
    Ok(Some(value.trim()))
}

fn value_string_untrimmed<'a>(
    args: &'a Value,
    name: &str,
    required: bool,
) -> Result<Option<&'a str>, String> {
    let value = args.get(name);
    if value.is_none() || value == Some(&Value::Null) {
        return if required {
            Err(format!("'{name}' is required."))
        } else {
            Ok(None)
        };
    }
    let value = value
        .and_then(Value::as_str)
        .ok_or_else(|| format!("'{name}' must be a string."))?;
    if value.contains('\0') {
        return Err(format!("'{name}' cannot contain NUL bytes."));
    }
    if value.trim().is_empty() {
        return Err(format!("'{name}' must be a non-empty string."));
    }
    Ok(Some(value))
}

fn integer(value: &Value, name: &str) -> Result<i64, String> {
    if value.is_boolean() {
        return Err(format!("'{name}' must be an integer."));
    }
    if let Some(number) = value.as_i64() {
        return Ok(number);
    }
    if let Some(number) = value.as_u64() {
        return i64::try_from(number).map_err(|_| format!("'{name}' must be an integer."));
    }
    if let Some(text) = value.as_str() {
        return text
            .trim()
            .parse::<i64>()
            .map_err(|_| format!("'{name}' must be an integer."));
    }
    if let Some(number) = value.as_f64()
        && number.is_finite()
        && number.fract() == 0.0
        && number >= i64::MIN as f64
        && number <= i64::MAX as f64
    {
        return Ok(number as i64);
    }
    Err(format!("'{name}' must be an integer."))
}

fn positive_timeout(args: &Value) -> Result<Option<f64>, String> {
    let Some(value) = args.get("timeout").filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let number = if value.is_boolean() {
        return Err("'timeout' must be a number.".to_string());
    } else if let Some(number) = value.as_f64() {
        number
    } else if let Some(text) = value.as_str() {
        text.parse::<f64>()
            .map_err(|_| "'timeout' must be a number.".to_string())?
    } else {
        return Err("'timeout' must be a number.".to_string());
    };
    if !number.is_finite() || number <= 0.0 {
        return Err("'timeout' must be > 0.0.".to_string());
    }
    Ok(Some(number))
}

fn common_exec_args(args: &Value, target: &str, command: String) -> Result<Value, String> {
    let mut object = Map::new();
    object.insert("target".to_string(), Value::String(target.to_string()));
    object.insert("command".to_string(), Value::String(command));
    if let Some(timeout) = positive_timeout(args)? {
        object.insert("timeout".to_string(), json!(timeout));
    }

    if let Some(port) = args.get("port").filter(|value| !value.is_null()) {
        let port = integer(port, "port")?;
        if !(1..=65535).contains(&port) {
            return Err(if port <= 0 {
                "'port' must be >= 1.".to_string()
            } else {
                "'port' must be <= 65535.".to_string()
            });
        }
        object.insert("port".to_string(), json!(port));
    }

    for name in ["identity_file", "known_hosts_file"] {
        if let Some(value) = value_string(args, name, false)? {
            object.insert(name.to_string(), Value::String(value.to_string()));
        }
    }

    if let Some(value) = args
        .get("strict_host_key_checking")
        .filter(|value| !value.is_null())
    {
        let normalized = match value {
            Value::Bool(value) => if *value { "yes" } else { "no" }.to_string(),
            Value::String(value) => value.trim().to_ascii_lowercase(),
            _ => {
                return Err(
                    "'strict_host_key_checking' must be a boolean or one of: accept-new, ask, no, off, yes."
                        .to_string(),
                );
            }
        };
        if !["yes", "no", "ask", "accept-new", "off"].contains(&normalized.as_str()) {
            return Err(
                "'strict_host_key_checking' must be a boolean or one of: accept-new, ask, no, off, yes."
                    .to_string(),
            );
        }
        object.insert(
            "strict_host_key_checking".to_string(),
            Value::String(normalized),
        );
    }

    if let Some(value) = args.get("extra_ssh_args").filter(|value| !value.is_null()) {
        let values = value
            .as_array()
            .ok_or_else(|| "'extra_ssh_args' must be an array of strings.".to_string())?;
        let mut values_out = Vec::with_capacity(values.len());
        let blocked_short = ["-L", "-R", "-D", "-W"];
        let blocked_long = [
            "proxycommand",
            "localcommand",
            "permitlocalcommand",
            "localforward",
            "remoteforward",
            "dynamicforward",
        ];
        for (index, item) in values.iter().enumerate() {
            let item = item
                .as_str()
                .ok_or_else(|| format!("'extra_ssh_args[{index}]' must be a string."))?;
            if item.trim().is_empty() {
                return Err(format!(
                    "'extra_ssh_args[{index}]' must be a non-empty string."
                ));
            }
            if blocked_short.contains(&item) {
                return Err(format!(
                    "'extra_ssh_args' contains blocked SSH flag '{item}'. Use the ssh_forward tool for port forwarding."
                ));
            }
            let raw_option = if item == "-o" {
                values.get(index + 1).and_then(Value::as_str)
            } else {
                item.strip_prefix("-o").filter(|_| item.len() > 2)
            };
            if let Some(raw_option) = raw_option {
                let option = raw_option
                    .split('=')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_lowercase();
                if blocked_long.contains(&option.as_str()) {
                    return Err(format!(
                        "'extra_ssh_args' contains blocked SSH option '{option}'. This option can execute local commands and is not permitted via extra_ssh_args."
                    ));
                }
            }
            values_out.push(Value::String(item.to_string()));
        }
        object.insert("extra_ssh_args".to_string(), Value::Array(values_out));
    }
    Ok(Value::Object(object))
}

fn remote_command(script: &str, arguments: &[&str]) -> String {
    let mut command = format!("exec sh -c {} sh", shell_quote(script));
    for argument in arguments {
        command.push(' ');
        command.push_str(&shell_quote(argument));
    }
    command
}

async fn run(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
    target: &str,
    script: &str,
    script_args: &[&str],
) -> Result<Value, String> {
    let command = remote_command(script, script_args);
    let arguments = common_exec_args(args, target, command)?;
    backend.exec_complete(&arguments).await
}

async fn run_input(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
    target: &str,
    script: &str,
    path: &str,
    content: &str,
) -> Result<Value, String> {
    let arguments = common_exec_args(args, target, remote_command(script, &[path]))?;
    backend.exec_input(&arguments, content.as_bytes()).await
}

fn remote_outcome(result: &Value, path: &str) -> Result<(), String> {
    let timed_out = result.get("timed_out").and_then(Value::as_bool) == Some(true);
    if timed_out {
        return Err(format!("Remote operation on '{path}' timed out."));
    }
    let exit_code = result
        .get("exit_code")
        .and_then(Value::as_i64)
        .ok_or_else(|| "Remote command returned no valid exit_code.".to_string())?;
    if exit_code == 0 {
        return Ok(());
    }
    let message = match exit_code {
        21 => format!("Remote path does not exist: {path}"),
        22 => format!("Remote path exists but is not a regular file: {path}"),
        23 => format!("Remote path is a directory, not a file: {path}"),
        24 => format!("Remote path already exists: {path}"),
        25 => format!("Parent directory does not exist remotely for: {path}"),
        26 => format!("Remote path exists but is not a directory: {path}"),
        _ => {
            let stderr = result
                .get("stderr")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .trim();
            if stderr.is_empty() {
                format!(
                    "Remote operation on '{path}' failed: remote command exited with code {exit_code}."
                )
            } else {
                format!("Remote operation on '{path}' failed: {stderr}")
            }
        }
    };
    Err(message)
}

fn stdout(result: &Value) -> Result<&str, String> {
    result
        .get("stdout")
        .and_then(Value::as_str)
        .ok_or_else(|| "Remote command returned no valid stdout.".to_string())
}

fn shield_leading_dash(path: &str) -> String {
    if path.starts_with('-') {
        format!("./{path}")
    } else {
        path.to_string()
    }
}

const VIEW_SCRIPT: &str = r#"
P=$1
MODE=$2
if [ ! -e "$P" ]; then exit 21; fi
if [ -d "$P" ]; then
  printf 'DIR\0'
  find "$P" -mindepth 1 -maxdepth 2 -name ".*" -prune -o -print 2>/dev/null | sort | while IFS= read -r entry; do
    if [ -d "$entry" ]; then printf 'd\t%s\n' "$entry"; else printf 'f\t%s\n' "$entry"; fi
  done
  exit 0
fi
if [ ! -f "$P" ]; then exit 22; fi
SIZE=$(wc -c < "$P" | tr -d '[:space:]')
LINES=$(wc -l < "$P" | tr -d '[:space:]')
printf 'FILE\t%s\t%s\0' "$SIZE" "$LINES"
case "$MODE" in
  range)
    if [ "$4" = "-1" ]; then sed -n "${3},\$p" "$P"; else sed -n "${3},${4}p" "$P"; fi
    ;;
  full) cat "$P" ;;
  *) if [ "$SIZE" -gt "$5" ]; then head -c "$5" "$P"; else cat "$P"; fi ;;
esac
"#;

/// Read a remote file or list a remote directory, matching the Python ssh_view result shape.
pub async fn view(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
) -> Result<Value, String> {
    if !args.is_object() {
        return Err("Tool arguments must be a JSON object.".to_string());
    }
    let target = value_string(args, "target", true)?.unwrap();
    let path = value_string(args, "path", true)?.unwrap();
    let force_full = match args.get("force_read_large_files") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => match value.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" => true,
            "false" | "no" | "off" => false,
            _ => return Err("'force_read_large_files' must be a boolean.".to_string()),
        },
        _ => return Err("'force_read_large_files' must be a boolean.".to_string()),
    };
    let max_bytes = match args.get("max_bytes").filter(|value| !value.is_null()) {
        Some(value) => {
            let number = integer(value, "max_bytes")?;
            if number <= 0 {
                return Err("'max_bytes' must be > 1.".to_string());
            }
            number as u64
        }
        None => DEFAULT_VIEW_MAX_BYTES,
    };
    let view_range = args.get("view_range").filter(|value| !value.is_null());
    let (mode, start, end) = if let Some(value) = view_range {
        let range = value
            .as_array()
            .filter(|items| items.len() == 2)
            .ok_or_else(|| {
                "'view_range' must be a two-element array, e.g. [start, end].".to_string()
            })?;
        if range[0].is_boolean() || range[1].is_boolean() {
            return Err("'view_range' elements must be integers.".to_string());
        }
        let start = integer(&range[0], "view_range")?;
        let end = integer(&range[1], "view_range")?;
        if start < 1 {
            return Err("'view_range[0]' (start line) must be >= 1.".to_string());
        }
        if end != -1 && end < start {
            return Err(
                "'view_range[1]' (end line) must be -1 (end of file) or >= start line.".to_string(),
            );
        }
        ("range", start.to_string(), end.to_string())
    } else if force_full {
        ("full", String::new(), String::new())
    } else {
        ("auto", String::new(), String::new())
    };
    let size = max_bytes.to_string();
    let path_arg = shield_leading_dash(path);
    let arguments = common_exec_args(
        args,
        target,
        remote_command(VIEW_SCRIPT, &[&path_arg, mode, &start, &end, &size]),
    )?;
    // A byte-limited preview can end halfway through a UTF-8 character.
    let result = backend.exec_complete_lossy(&arguments).await?;
    remote_outcome(&result, path)?;
    let output = stdout(&result)?;
    let (header, payload) = output.split_once('\0').unwrap_or((output, ""));
    if header == "DIR" {
        let entries: Vec<Value> = payload
            .split('\n')
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (kind, entry_path) = line.split_once('\t').unwrap_or(("f", line));
                json!({
                    "path": entry_path,
                    "type": if kind == "d" { "directory" } else { "file" }
                })
            })
            .collect();
        return Ok(json!({
            "ok": true,
            "target": target,
            "path": path,
            "is_directory": true,
            "entries": entries
        }));
    }
    let fields: Vec<&str> = header.split('\t').collect();
    if fields.len() != 3 || fields[0] != "FILE" {
        return Err(format!("Unexpected response reading remote file: {path}"));
    }
    let size_bytes = fields[1]
        .parse::<u64>()
        .map_err(|_| format!("Unexpected response reading remote file: {path}"))?;
    let total_lines = fields[2]
        .parse::<u64>()
        .map_err(|_| format!("Unexpected response reading remote file: {path}"))?;
    let mut response = json!({
        "ok": true,
        "target": target,
        "path": path,
        "is_directory": false,
        "content": payload,
        "size_bytes": size_bytes,
        "total_lines": total_lines,
        "truncated": mode == "auto" && size_bytes > max_bytes
    });
    if mode == "range" {
        response["start_line"] = json!(start.parse::<i64>().unwrap());
        response["end_line"] = json!(end.parse::<i64>().unwrap());
    }
    Ok(response)
}

const CREATE_SCRIPT: &str = r#"
P=$1
if [ -e "$P" ] || [ -L "$P" ]; then exit 24; fi
D=$(dirname "$P")
if [ ! -d "$D" ]; then exit 25; fi
if ! (set -C; cat > "$P"); then exit 2; fi
"#;

/// Create a new remote file without overwriting an existing path.
pub async fn create(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
) -> Result<Value, String> {
    if !args.is_object() {
        return Err("Tool arguments must be a JSON object.".to_string());
    }
    let target = value_string(args, "target", true)?.unwrap();
    let path = value_string(args, "path", true)?.unwrap();
    let content = args
        .get("content")
        .and_then(Value::as_str)
        .ok_or_else(|| "'content' is required and must be a string.".to_string())?;
    if content.contains('\0') {
        return Err("'content' cannot contain NUL bytes.".to_string());
    }
    let path_arg = shield_leading_dash(path);
    let result = run_input(backend, args, target, CREATE_SCRIPT, &path_arg, content).await?;
    remote_outcome(&result, path)?;
    Ok(json!({
        "ok": true,
        "target": target,
        "path": path,
        "bytes_written": content.len()
    }))
}

#[derive(Debug)]
struct Hunk {
    old: Vec<String>,
    new: Vec<String>,
    old_start: Option<usize>,
    end_of_file: bool,
}

#[derive(Debug)]
struct PatchEntry {
    path: String,
    operation: String,
    content: Option<String>,
    hunks: Vec<Hunk>,
}

fn parse_patch(patch: &str) -> Result<Vec<PatchEntry>, String> {
    if patch.contains('\0') {
        return Err("'patch' cannot contain NUL bytes.".to_string());
    }
    let lines: Vec<&str> = patch.lines().collect();
    if lines.len() < 2 || lines[0] != "*** Begin Patch" || lines[lines.len() - 1] != "*** End Patch"
    {
        return Err("'patch' must use the *** Begin Patch / *** End Patch format.".to_string());
    }
    let mut entries = Vec::new();
    let mut seen = HashSet::new();
    let mut index = 1;
    while index < lines.len() - 1 {
        let header = lines[index];
        index += 1;
        let (operation, path) = if let Some(path) = header.strip_prefix("*** Update File: ") {
            ("update", path)
        } else if let Some(path) = header.strip_prefix("*** Add File: ") {
            ("add", path)
        } else if let Some(path) = header.strip_prefix("*** Delete File: ") {
            ("delete", path)
        } else {
            return Err(format!("Unsupported patch directive: {header:?}."));
        };
        if path.is_empty()
            || path.trim() != path
            || path
                .chars()
                .any(|character| matches!(character, '\0' | '\t' | '\r' | '\n'))
        {
            return Err("Patch file paths must be non-empty, have no surrounding whitespace, and cannot contain NUL, tabs, or newlines.".to_string());
        }
        if !seen.insert(path.to_string()) {
            return Err(format!(
                "Patch contains more than one operation for '{path}'."
            ));
        }
        let mut entry = PatchEntry {
            path: path.to_string(),
            operation: operation.to_string(),
            content: None,
            hunks: Vec::new(),
        };
        if operation == "add" {
            let mut content_lines = Vec::new();
            while index < lines.len() - 1 && lines[index].starts_with('+') {
                content_lines.push(&lines[index][1..]);
                index += 1;
            }
            if index < lines.len() - 1 && lines[index].starts_with("*** Move to: ") {
                return Err(
                    "Patch file moves are not supported; use separate add and delete operations."
                        .to_string(),
                );
            }
            entry.content = Some(if content_lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", content_lines.join("\n"))
            });
        } else if operation == "delete" {
            if index < lines.len() - 1 && lines[index].starts_with("*** Move to: ") {
                return Err(
                    "Patch file moves are not supported; use separate add and delete operations."
                        .to_string(),
                );
            }
        } else {
            while index < lines.len() - 1 && !lines[index].starts_with("*** ") {
                if !lines[index].starts_with("@@") {
                    return Err(format!(
                        "Expected a hunk header in update for '{path}', got {:?}.",
                        lines[index]
                    ));
                }
                let hunk_header = lines[index];
                index += 1;
                let old_start = old_start_from_header(hunk_header);
                let mut hunk = Hunk {
                    old: Vec::new(),
                    new: Vec::new(),
                    old_start,
                    end_of_file: false,
                };
                while index < lines.len() - 1 {
                    let line = lines[index];
                    if line == "*** End of File" {
                        hunk.end_of_file = true;
                        index += 1;
                        break;
                    }
                    if line.starts_with("@@") || line.starts_with("*** ") {
                        break;
                    }
                    index += 1;
                    if line == r"\ No newline at end of file" {
                        continue;
                    }
                    if line.is_empty() {
                        return Err(format!(
                            "Malformed hunk line in update for '{path}': missing a context/change prefix."
                        ));
                    }
                    match line.as_bytes()[0] {
                        b' ' => {
                            hunk.old.push(line[1..].to_string());
                            hunk.new.push(line[1..].to_string());
                        }
                        b'-' => hunk.old.push(line[1..].to_string()),
                        b'+' => hunk.new.push(line[1..].to_string()),
                        _ => {
                            return Err(format!(
                                "Malformed hunk line in update for '{path}': {line:?}."
                            ));
                        }
                    }
                }
                entry.hunks.push(hunk);
            }
            if entry.hunks.is_empty() {
                return Err(format!(
                    "Update for '{path}' must contain at least one @@ hunk."
                ));
            }
            if index < lines.len() - 1 && lines[index].starts_with("*** Move to: ") {
                return Err(
                    "Patch file moves are not supported; use separate add and delete operations."
                        .to_string(),
                );
            }
        }
        entries.push(entry);
    }
    if entries.is_empty() {
        return Err("'patch' must contain at least one file operation.".to_string());
    }
    Ok(entries)
}

fn old_start_from_header(header: &str) -> Option<usize> {
    let remainder = header.strip_prefix("@@ -")?;
    let number = remainder.split([',', ' ']).next()?;
    number.parse().ok()
}

fn apply_hunks(path: &str, content: &str, hunks: &[Hunk]) -> Result<String, String> {
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");
    let final_newline = normalized.ends_with('\n') || normalized.is_empty();
    let mut lines: Vec<String> = if normalized.is_empty() {
        Vec::new()
    } else {
        normalized.split('\n').map(str::to_string).collect()
    };
    if normalized.ends_with('\n') {
        lines.pop();
    }
    let mut cursor = 0usize;
    for (index, hunk) in hunks.iter().enumerate() {
        let candidates: Vec<usize> = if hunk.old.is_empty() {
            vec![
                hunk.old_start
                    .map(|start| start.saturating_sub(1))
                    .unwrap_or(cursor)
                    .min(lines.len()),
            ]
        } else {
            let last = lines.len().checked_sub(hunk.old.len());
            last.into_iter()
                .flat_map(|last| cursor..=last)
                .filter(|start| {
                    lines[*start..*start + hunk.old.len()] == hunk.old
                        && (!hunk.end_of_file || *start + hunk.old.len() == lines.len())
                })
                .collect()
        };
        if candidates.is_empty() {
            return Err(format!(
                "Patch hunk {} for '{}' did not match the current file content.",
                index + 1,
                path
            ));
        }
        let start = if candidates.len() > 1 {
            let hinted = hunk.old_start.map(|line| line.saturating_sub(1));
            if let Some(hinted) = hinted.filter(|hint| candidates.contains(hint)) {
                hinted
            } else {
                return Err(format!(
                    "Patch hunk {} for '{}' matches multiple locations; include more context to make it unique.",
                    index + 1,
                    path
                ));
            }
        } else {
            candidates[0]
        };
        lines.splice(start..start + hunk.old.len(), hunk.new.iter().cloned());
        cursor = start + hunk.new.len();
    }
    let mut result = lines.join("\n");
    if final_newline && !lines.is_empty() {
        result.push('\n');
    }
    let crlf_count = content.matches("\r\n").count();
    let lf_count = content.matches('\n').count() - crlf_count;
    if crlf_count > lf_count {
        result = result.replace('\n', "\r\n");
    }
    Ok(result)
}

const PATCH_READ_SCRIPT: &str = r#"
P=$1
case "$P" in '~') P=$HOME ;; '~/'*) P=$HOME/${P#\~/} ;; esac
if [ -L "$P" ]; then exit 22; fi
if [ ! -e "$P" ]; then exit 21; fi
if [ -d "$P" ]; then exit 23; fi
if [ ! -f "$P" ]; then exit 22; fi
cat "$P"
"#;

const PATCH_MISSING_SCRIPT: &str = r#"
P=$1
case "$P" in '~') P=$HOME ;; '~/'*) P=$HOME/${P#\~/} ;; esac
if [ -e "$P" ] || [ -L "$P" ]; then exit 24; fi
printf 'MISSING'
"#;

const PATCH_WRITE_SCRIPT: &str = r#"
P=$1
case "$P" in '~') P=$HOME ;; '~/'*) P=$HOME/${P#\~/} ;; esac
if [ -L "$P" ] || [ ! -f "$P" ]; then exit 22; fi
cat > "$P"
"#;

const PATCH_ADD_SCRIPT: &str = r#"
P=$1
case "$P" in '~') P=$HOME ;; '~/'*) P=$HOME/${P#\~/} ;; esac
if [ -e "$P" ] || [ -L "$P" ]; then exit 24; fi
if ! (set -C; cat > "$P"); then exit 2; fi
"#;

const PATCH_DELETE_SCRIPT: &str = r#"
P=$1
case "$P" in '~') P=$HOME ;; '~/'*) P=$HOME/${P#\~/} ;; esac
if [ -L "$P" ] || [ ! -f "$P" ]; then exit 22; fi
rm "$P"
"#;

/// Apply Codex apply_patch-format edits. All inputs are read and matched before any file is written.
pub async fn apply_patch(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
) -> Result<Value, String> {
    if !args.is_object() {
        return Err("Tool arguments must be a JSON object.".to_string());
    }
    let target = value_string(args, "target", true)?.unwrap();
    let patch = value_string_untrimmed(args, "patch", true)?.unwrap();
    let entries = parse_patch(patch)?;
    struct Plan {
        path: String,
        operation: String,
        content: String,
    }
    let mut plans = Vec::with_capacity(entries.len());
    for entry in entries {
        let path_arg = shield_leading_dash(&entry.path);
        let (exists, existing_content) = if entry.operation == "add" {
            let result = run(backend, args, target, PATCH_MISSING_SCRIPT, &[&path_arg]).await?;
            let exit_code = result
                .get("exit_code")
                .and_then(Value::as_i64)
                .ok_or_else(|| "Remote command returned no valid exit_code.".to_string())?;
            if exit_code == 24 {
                (true, String::new())
            } else {
                remote_outcome(&result, &entry.path)?;
                (false, String::new())
            }
        } else {
            let result = run(backend, args, target, PATCH_READ_SCRIPT, &[&path_arg]).await?;
            remote_outcome(&result, &entry.path)?;
            (true, stdout(&result)?.to_string())
        };
        let content = if entry.operation == "add" {
            if exists {
                return Err(format!(
                    "Cannot add '{}': the remote file already exists.",
                    entry.path
                ));
            }
            entry.content.unwrap_or_default()
        } else {
            if !exists {
                return Err(format!(
                    "Cannot {} '{}': the remote file does not exist.",
                    entry.operation, entry.path
                ));
            }
            if existing_content.contains('\0') {
                return Err(format!(
                    "Cannot patch '{}': binary files are not supported.",
                    entry.path
                ));
            }
            match std::str::from_utf8(existing_content.as_bytes()) {
                Ok(_) => {}
                Err(_) => {
                    return Err(format!(
                        "Cannot patch '{}': the remote file is not valid UTF-8 text.",
                        entry.path
                    ));
                }
            }
            if entry.operation == "update" {
                apply_hunks(&entry.path, &existing_content, &entry.hunks)?
            } else {
                String::new()
            }
        };
        plans.push(Plan {
            path: entry.path,
            operation: entry.operation,
            content,
        });
    }

    let mut changed_files = Vec::with_capacity(plans.len());
    for plan in plans {
        let path_arg = shield_leading_dash(&plan.path);
        let result = match plan.operation.as_str() {
            "update" => {
                run_input(
                    backend,
                    args,
                    target,
                    PATCH_WRITE_SCRIPT,
                    &path_arg,
                    &plan.content,
                )
                .await?
            }
            "add" => {
                run_input(
                    backend,
                    args,
                    target,
                    PATCH_ADD_SCRIPT,
                    &path_arg,
                    &plan.content,
                )
                .await?
            }
            _ => run(backend, args, target, PATCH_DELETE_SCRIPT, &[&path_arg]).await?,
        };
        remote_outcome(&result, &plan.path)?;
        changed_files.push(json!({
            "path": plan.path,
            "operation": plan.operation,
            "bytes_written": plan.content.len()
        }));
    }
    Ok(json!({
        "ok": true,
        "target": target,
        "files_changed": changed_files.len(),
        "files": changed_files,
        "cleanup_warnings": []
    }))
}

pub(crate) fn expand_braces(pattern: &str) -> Vec<String> {
    let Some(start) = pattern.find('{') else {
        return vec![pattern.to_string()];
    };
    let mut depth = 0usize;
    let mut end = None;
    let mut separators = Vec::new();
    for (offset, character) in pattern[start..].char_indices() {
        match character {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    end = Some(start + offset);
                    break;
                }
            }
            ',' if depth == 1 => separators.push(start + offset),
            _ => {}
        }
    }
    let Some(end) = end else {
        return vec![pattern.to_string()];
    };
    let prefix = &pattern[..start];
    let suffix = &pattern[end + 1..];
    separators.push(end);
    let mut option_start = start + 1;
    let mut expanded = Vec::new();
    for separator in separators {
        let option = &pattern[option_start..separator];
        expanded.extend(expand_braces(&format!("{prefix}{option}{suffix}")));
        option_start = separator + 1;
    }
    expanded
}

fn glob_segment(segment: &str) -> String {
    let chars: Vec<char> = segment.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        match chars[i] {
            '*' => {
                out.push_str("[^/]*");
                i += 1;
            }
            '?' => {
                out.push_str("[^/]");
                i += 1;
            }
            '[' => {
                let mut j = i + 1;
                if j < chars.len() && matches!(chars[j], '!' | '^') {
                    j += 1;
                }
                if j < chars.len() && chars[j] == ']' {
                    j += 1;
                }
                while j < chars.len() && chars[j] != ']' {
                    j += 1;
                }
                if j == chars.len() {
                    out.push_str(r"\[");
                    i += 1;
                } else {
                    let inner: String = chars[i + 1..j].iter().collect();
                    let inner = if inner.starts_with('!') || inner.starts_with('^') {
                        format!("^{}", &inner[1..])
                    } else {
                        inner
                    };
                    out.push('[');
                    out.push_str(&inner.replace('\\', r"\\"));
                    out.push(']');
                    i = j + 1;
                }
            }
            character => {
                out.push_str(&regex::escape(&character.to_string()));
                i += 1;
            }
        }
    }
    out
}

fn segment_match(pattern: &str, candidate: &str) -> Result<bool, String> {
    if candidate.starts_with('.') && !pattern.starts_with('.') {
        return Ok(false);
    }
    let regex = Regex::new(&format!("^(?:{})$", glob_segment(pattern)))
        .map_err(|error| format!("Invalid filename pattern: {error}"))?;
    Ok(regex.is_match(candidate))
}

fn glob_segments_match(
    pattern: &[&str],
    candidate: &[&str],
    pattern_index: usize,
    candidate_index: usize,
) -> Result<bool, String> {
    if pattern_index == pattern.len() {
        return Ok(candidate_index == candidate.len());
    }
    if pattern[pattern_index] == "**" {
        if glob_segments_match(pattern, candidate, pattern_index + 1, candidate_index)? {
            return Ok(true);
        }
        let mut next = candidate_index;
        while next < candidate.len() && !candidate[next].starts_with('.') {
            next += 1;
            if glob_segments_match(pattern, candidate, pattern_index + 1, next)? {
                return Ok(true);
            }
        }
        return Ok(false);
    }
    if candidate_index == candidate.len()
        || !segment_match(pattern[pattern_index], candidate[candidate_index])?
    {
        return Ok(false);
    }
    glob_segments_match(pattern, candidate, pattern_index + 1, candidate_index + 1)
}

fn glob_matches(pattern: &str, candidate: &str) -> Result<bool, String> {
    let candidate_segments: Vec<&str> = candidate.split('/').collect();
    for variant in expand_braces(pattern) {
        let segments: Vec<&str> = variant.split('/').collect();
        if glob_segments_match(&segments, &candidate_segments, 0, 0)? {
            return Ok(true);
        }
    }
    Ok(false)
}

const GLOB_SCRIPT: &str = r#"
P=$1
if [ ! -e "$P" ]; then exit 21; fi
if [ ! -d "$P" ]; then exit 26; fi
cd "$P" || exit 26
find . -type d \( -name .git -o -name .hg -o -name .svn \) -prune -o -type f -print
"#;

/// Find files below a remote directory using Python ssh_glob pattern semantics.
pub async fn glob(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
) -> Result<Value, String> {
    if !args.is_object() {
        return Err("Tool arguments must be a JSON object.".to_string());
    }
    let target = value_string(args, "target", true)?.unwrap();
    let pattern = value_string_untrimmed(args, "pattern", true)?.unwrap();
    let path = value_string_untrimmed(args, "path", false)?.unwrap_or(".");
    let head_limit = match args.get("head_limit").filter(|value| !value.is_null()) {
        Some(value) => {
            let number = integer(value, "head_limit")?;
            if number <= 0 {
                return Err("'head_limit' must be > 1.".to_string());
            }
            Some(number as usize)
        }
        None => None,
    };
    let path_arg = shield_leading_dash(path);
    let result = run(backend, args, target, GLOB_SCRIPT, &[&path_arg]).await?;
    remote_outcome(&result, path)?;
    let mut matches = Vec::new();
    for candidate in stdout(&result)?
        .split('\n')
        .filter(|line| !line.is_empty())
        .map(|line| line.strip_prefix("./").unwrap_or(line))
    {
        if glob_matches(pattern, candidate)? {
            matches.push(candidate.to_string());
        }
    }
    matches.sort();
    let truncated = head_limit.is_some_and(|limit| matches.len() > limit);
    if let Some(limit) = head_limit {
        matches.truncate(limit);
    }
    Ok(json!({
        "ok": true,
        "target": target,
        "path": path,
        "pattern": pattern,
        "matches": matches,
        "truncated": truncated
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_old_hunk_fails_without_panicking() {
        let hunks = vec![Hunk {
            old: vec!["one".into(), "two".into()],
            new: vec!["new".into()],
            old_start: None,
            end_of_file: false,
        }];
        assert!(apply_hunks("file", "one\n", &hunks).is_err());
    }

    #[test]
    fn quoting_and_glob_patterns_are_safe_and_consistent() {
        assert_eq!(shell_quote("two words"), "'two words'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert!(glob_matches("src/**/*.{rs,py}", "src/main.rs").unwrap());
        assert!(glob_matches("src/**/*.{rs,py}", "src/nested/tool.py").unwrap());
        assert!(!glob_matches("src/**/*.{rs,py}", "src/.hidden/main.rs").unwrap());
        assert!(!glob_matches("src/**/*.{rs,py}", "src/main.txt").unwrap());
    }

    #[test]
    fn patch_parser_rejects_repeated_paths_and_accepts_adds() {
        let parsed =
            parse_patch("*** Begin Patch\n*** Add File: a.txt\n+one\n*** End Patch").unwrap();
        assert_eq!(parsed[0].content.as_deref(), Some("one\n"));
        assert!(
            parse_patch("*** Begin Patch\n*** Add File: a\n*** Delete File: a\n*** End Patch")
                .unwrap_err()
                .contains("more than one operation")
        );
    }

    #[test]
    fn update_hunks_apply_and_preserve_newline_style() {
        let hunks = vec![Hunk {
            old: vec!["old".to_string()],
            new: vec!["new".to_string()],
            old_start: Some(2),
            end_of_file: false,
        }];
        assert_eq!(
            apply_hunks("x", "first\r\nold\r\n", &hunks).unwrap(),
            "first\r\nnew\r\n"
        );
    }

    #[test]
    fn range_and_target_validation_fail_closed() {
        let args = json!({"view_range":[0, 1]});
        let range = args.get("view_range").unwrap().as_array().unwrap();
        assert!(integer(&range[0], "view_range").unwrap() < 1);
        assert!(value_string(&json!({"target":"  "}), "target", true).is_err());
    }
}
