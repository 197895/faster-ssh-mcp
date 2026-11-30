use russh_sftp::{client::SftpSession, protocol::OpenFlags};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub async fn open(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
) -> Result<SftpSession, String> {
    let mut channel = backend.open_channel(args).await?;
    channel
        .request_subsystem(true, "sftp")
        .await
        .map_err(|e| e.to_string())?;
    loop {
        match channel.wait().await {
            Some(russh::ChannelMsg::Success) => break,
            Some(russh::ChannelMsg::Failure | russh::ChannelMsg::Close) | None => {
                let _ = channel.close().await;
                return Err("Could not start SFTP: subsystem request rejected.".to_string());
            }
            _ => {}
        }
    }
    SftpSession::new(channel.into_stream())
        .await
        .map_err(|e| format!("Could not start SFTP: {e}"))
}

/// Read image bytes over an ordinary SSH exec channel, matching the Python
/// implementation. Some SSH endpoints provide exec but no working SFTP service.
pub async fn read_image(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
    path: &str,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    let deadline = tokio::time::Instant::now() + crate::rust_transport::timeout(args)?;
    let mut channel = tokio::time::timeout_at(deadline, backend.open_channel(args))
        .await
        .map_err(|_| "Reading remote image timed out.".to_string())??;
    let read = async {
        let limit = max_bytes
            .checked_add(1)
            .ok_or("Image byte limit is too large.")?;
        let quoted_path = format!("'{}'", path.replace('\'', "'\\''"));
        let command = format!(
            "if [ ! -f {quoted_path} ]; then printf '%s\\n' 'Image path is not a regular file.' >&2; exit 24; fi; head -c {limit} -- {quoted_path}"
        );
        channel
            .exec(false, command)
            .await
            .map_err(|e| e.to_string())?;
        channel.eof().await.map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_code = None;
        loop {
            match channel.wait().await {
                Some(russh::ChannelMsg::Data { data: chunk }) => {
                    if chunk.len() > max_bytes.saturating_sub(data.len()) {
                        return Err(
                            "Remote image exceeds the configured per-image limit.".to_string()
                        );
                    }
                    data.extend_from_slice(&chunk);
                }
                Some(russh::ChannelMsg::ExtendedData {
                    data: chunk,
                    ext: 1,
                }) => {
                    let remaining = 4096usize.saturating_sub(stderr.len());
                    stderr.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
                }
                Some(russh::ChannelMsg::ExitStatus { exit_status }) => {
                    exit_code = Some(exit_status)
                }
                Some(russh::ChannelMsg::ExitSignal { signal_name, .. }) => {
                    return Err(format!(
                        "Remote image read was terminated by {signal_name:?}."
                    ));
                }
                Some(russh::ChannelMsg::Failure) => {
                    return Err("Remote image read request failed.".to_string());
                }
                Some(russh::ChannelMsg::Close) | None => break,
                _ => {}
            }
        }
        if exit_code != Some(0) {
            let detail = String::from_utf8_lossy(&stderr);
            return Err(format!(
                "Could not read remote image: {}",
                if detail.trim().is_empty() {
                    format!("remote command exited with status {exit_code:?}")
                } else {
                    detail.trim().to_string()
                }
            ));
        }
        Ok(data)
    };
    let outcome = tokio::time::timeout_at(deadline, read).await;
    // Close on success, timeout, and early size rejection so the channel is not
    // retained after cancellation and a blocked remote command cannot linger.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), channel.close()).await;
    outcome.map_err(|_| "Reading remote image timed out.".to_string())?
}

async fn copy_sftp(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
) -> Result<Value, String> {
    let source = args.get("source").ok_or("'source' is required.")?;
    let destination = args
        .get("destination")
        .ok_or("'destination' is required.")?;
    let source_path = crate::rust_transport::string(source, "path")?;
    let destination_path = crate::rust_transport::string(destination, "path")?;
    let source_target = crate::rust_transport::string(source, "target")?;
    let destination_target = crate::rust_transport::string(destination, "target")?;
    let overwrite = args
        .get("overwrite")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let started = std::time::Instant::now();
    let deadline = tokio::time::Instant::now() + crate::rust_transport::timeout(args)?;
    let (src, dst) = tokio::time::timeout_at(deadline, async {
        Ok::<_, String>((
            open(backend, source).await?,
            open(backend, destination).await?,
        ))
    })
    .await
    .map_err(|_| "Opening SFTP connections timed out.".to_string())??;
    let partial = format!(
        "{destination_path}.faster-ssh-mcp.partial-{}",
        uuid::Uuid::new_v4().simple()
    );
    let transfer = async {
        let mut reader = src.open(source_path).await.map_err(|e| e.to_string())?;
        if !reader
            .metadata()
            .await
            .map_err(|e| e.to_string())?
            .file_type()
            .is_file()
        {
            return Err("Copy source must be a regular file.".to_string());
        }
        if !overwrite
            && dst
                .try_exists(destination_path)
                .await
                .map_err(|e| e.to_string())?
        {
            return Err(format!("Destination already exists: {destination_path}"));
        }
        let mut writer = dst
            .open_with_flags(
                &partial,
                OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE,
            )
            .await
            .map_err(|e| e.to_string())?;
        let mut hash = Sha256::new();
        let mut bytes = 0u64;
        let mut buffer = vec![0u8; 256 * 1024];
        loop {
            let count = reader.read(&mut buffer).await.map_err(|e| e.to_string())?;
            if count == 0 {
                break;
            }
            writer
                .write_all(&buffer[..count])
                .await
                .map_err(|e| e.to_string())?;
            hash.update(&buffer[..count]);
            bytes += count as u64;
        }
        writer.shutdown().await.map_err(|e| e.to_string())?;
        drop(writer);
        if let Err(error) = dst.rename(&partial, destination_path).await {
            if !overwrite {
                return Err(error.to_string());
            }
            // POSIX rename preserves the old file until the staged file is complete.
            let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
            let mut commit = destination.clone();
            commit["command"] = json!(format!(
                "mv -f -- {} {}",
                quote(&partial),
                quote(destination_path)
            ));
            let result = backend.exec(&commit).await?;
            if result["ok"] != true {
                return Err(format!(
                    "Could not commit copied file: {}",
                    result["stderr"]
                ));
            }
        }
        let digest: String = hash
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(
            json!({"ok":true, "method":"sftp", "bytes":bytes, "sha256":digest,
            "duration_ms":started.elapsed().as_millis(), "source":format!("{source_target}:{source_path}"),
            "destination":format!("{destination_target}:{destination_path}")}),
        )
    };
    let result = tokio::time::timeout_at(deadline, transfer)
        .await
        .map_err(|_| "Remote copy timed out.".to_string())
        .and_then(|r| r);
    if result.is_err() {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), dst.remove_file(&partial))
            .await;
    }
    result
}

pub async fn copy(
    backend: &crate::rust_backend::RustSshBackend,
    args: &Value,
) -> Result<Value, String> {
    match copy_sftp(backend, args).await {
        Ok(value) => Ok(value),
        Err(error)
            if error.contains("Could not start SFTP")
                || error.starts_with("ProxyCommand and ProxyJump") =>
        {
            let mut result = copy_legacy(args).await?;
            result["sftp_fallback_reason"] = json!(error);
            Ok(result)
        }
        Err(error) => Err(error),
    }
}

async fn copy_legacy(args: &Value) -> Result<Value, String> {
    use crate::rust_transport::{exec, scp, string};
    let source = &args["source"];
    let destination = &args["destination"];
    let source_path = string(source, "path")?;
    let destination_path = string(destination, "path")?;
    let quote = |s: &str| format!("'{}'", s.replace('\'', "'\\''"));
    let shield = |s: &str| {
        if s.starts_with('-') {
            format!("./{s}")
        } else {
            s.to_string()
        }
    };
    let directory = tempfile::tempdir().map_err(|e| e.to_string())?;
    let local_file = directory.path().join("transfer.bin");
    let started = std::time::Instant::now();
    let mut download = source.clone();
    download["direction"] = json!("download");
    download["legacy_scp"] = json!(true);
    download["sources"] = json!([source_path]);
    download["destination"] = json!(local_file);
    download["timeout"] = args["timeout"].clone();
    let downloaded = scp(&download).await?;
    if downloaded["ok"] != true {
        return Err(format!(
            "Legacy SCP download failed: {}",
            downloaded["stderr"]
        ));
    }
    let mut reader = tokio::fs::File::open(&local_file)
        .await
        .map_err(|e| e.to_string())?;
    let mut hash = Sha256::new();
    let mut bytes = 0u64;
    let mut buffer = vec![0u8; 256 * 1024];
    loop {
        let count = reader.read(&mut buffer).await.map_err(|e| e.to_string())?;
        if count == 0 {
            break;
        }
        hash.update(&buffer[..count]);
        bytes += count as u64;
    }
    drop(reader);
    let partial = format!(
        "{destination_path}.faster-ssh-mcp.partial-{}",
        uuid::Uuid::new_v4().simple()
    );
    let mut upload = destination.clone();
    upload["direction"] = json!("upload");
    upload["legacy_scp"] = json!(true);
    upload["sources"] = json!([local_file]);
    upload["destination"] = json!(partial);
    upload["timeout"] = args["timeout"].clone();
    let uploaded = scp(&upload).await;
    let mut commit = destination.clone();
    commit["timeout"] = args["timeout"].clone();
    let commit_command = if args.get("overwrite").and_then(Value::as_bool) == Some(true) {
        format!(
            "mv -f -- {} {}",
            quote(&shield(&partial)),
            quote(&shield(destination_path))
        )
    } else {
        format!(
            "ln -- {} {} && rm -- {}",
            quote(&shield(&partial)),
            quote(&shield(destination_path)),
            quote(&shield(&partial))
        )
    };
    let operation = async {
        let uploaded = uploaded?;
        if uploaded["ok"] != true {
            return Err(format!("Legacy SCP upload failed: {}", uploaded["stderr"]));
        }
        commit["command"] = json!(commit_command);
        let result = exec(&commit).await?;
        if result["ok"] != true {
            return Err(format!("Legacy SCP commit failed: {}", result["stderr"]));
        }
        Ok(())
    }
    .await;
    if operation.is_err() {
        commit["command"] = json!(format!("rm -f -- {}", quote(&shield(&partial))));
        let _ = exec(&commit).await;
    }
    operation?;
    let digest: String = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(
        json!({"ok":true, "method":"scp-staging", "bytes":bytes, "sha256":digest,
        "duration_ms":started.elapsed().as_millis(), "source":format!("{}:{source_path}", string(source,"target")?),
        "destination":format!("{}:{destination_path}",string(destination,"target")?)}),
    )
}
