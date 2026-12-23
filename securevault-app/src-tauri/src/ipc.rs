//! Local IPC bridge and Chrome Native Messaging framing for SecureVault.
//!
//! Security model:
//! - Desktop app binds strictly to `127.0.0.1:0` (OS-assigned ephemeral port).
//! - A 256-bit random session token (`OsRng`) is written to `<data_dir>/ipc.json`
//!   with owner-only (`0600`) permissions on Unix.
//! - Concurrency is bounded (`MAX_CONCURRENT_CONNECTIONS`) to prevent local thread-exhaustion DoS.
//! - Repeated failed token attempts are throttled.
//! - Bulk listing returns summaries WITHOUT plaintext passwords; individual secrets are
//!   fetched on-demand via `get_password_secret` only after a trusted user action.

use crate::commands;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Maximum allowed Native Messaging / IPC payload size (1 MiB, per Chrome spec).
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Maximum concurrent local IPC worker threads (prevents local thread-exhaustion DoS).
const MAX_CONCURRENT_CONNECTIONS: usize = 16;

static CONSECUTIVE_AUTH_FAILURES: Lazy<Mutex<u32>> = Lazy::new(|| Mutex::new(0));

/// RAII guard that decrements the active IPC connection counter on drop.
struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Connection info written by the desktop app for the native messaging host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpcConfig {
    pub port: u16,
    pub token: String,
    pub pid: u32,
}

/// Path to the local IPC discovery file (`<data_dir>/ipc.json`).
pub fn ipc_config_path() -> PathBuf {
    commands::get_data_dir().join("ipc.json")
}

/// Constant-time byte slice comparison for session token verification.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn write_ipc_config(path: &Path, config: &IpcConfig) -> io::Result<()> {
    let serialized = serde_json::to_vec(config)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&serialized)?;
        file.sync_all()?;
    }

    #[cfg(not(unix))]
    {
        fs::write(path, &serialized)?;
    }

    Ok(())
}

/// Read the active IPC configuration written by the desktop app.
pub fn read_ipc_config_from(path: &Path) -> io::Result<IpcConfig> {
    let content = fs::read_to_string(path)?;
    serde_json::from_str(&content)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Remove the IPC discovery file if it belongs to the current process.
pub fn cleanup_ipc_file() {
    let path = ipc_config_path();
    if let Ok(config) = read_ipc_config_from(&path) {
        if config.pid == std::process::id() {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Start the authenticated loopback IPC server for the desktop app.
pub fn start_ipc_server(on_vault_changed: Arc<dyn Fn() + Send + Sync>) -> io::Result<IpcConfig> {
    start_ipc_server_with_path(&ipc_config_path(), on_vault_changed)
}

/// Internal helper allowing tests to use an isolated discovery file path.
pub fn start_ipc_server_with_path(
    config_path: &Path,
    on_vault_changed: Arc<dyn Fn() + Send + Sync>,
) -> io::Result<IpcConfig> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let token = generate_session_token();
    let config = IpcConfig {
        port,
        token: token.clone(),
        pid: std::process::id(),
    };

    write_ipc_config(config_path, &config)?;

    let active_connections = Arc::new(AtomicUsize::new(0));

    thread::spawn(move || {
        for stream_res in listener.incoming() {
            if let Ok(stream) = stream_res {
                let prev = active_connections.fetch_add(1, Ordering::SeqCst);
                if prev >= MAX_CONCURRENT_CONNECTIONS {
                    active_connections.fetch_sub(1, Ordering::SeqCst);
                    drop(stream);
                    continue;
                }

                let guard = ConnectionGuard(Arc::clone(&active_connections));
                let expected_token = token.clone();
                let on_change = Arc::clone(&on_vault_changed);
                thread::spawn(move || {
                    let _guard = guard;
                    handle_client(stream, &expected_token, &on_change);
                });
            }
        }
    });

    Ok(config)
}

fn handle_client(
    mut stream: TcpStream,
    expected_token: &str,
    on_vault_changed: &Arc<dyn Fn() + Send + Sync>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let Ok(read_stream) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_stream.take(MAX_MESSAGE_BYTES as u64));
    let mut line = String::new();

    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => return,
        Ok(_) => {}
    }

    let response = match serde_json::from_str::<Value>(&line) {
        Ok(req) => process_ipc_request(&req, expected_token, on_vault_changed),
        Err(e) => json!({
            "success": false,
            "error": format!("Invalid JSON request: {}", e)
        }),
    };

    if let Ok(mut out) = serde_json::to_vec(&response) {
        out.push(b'\n');
        let _ = stream.write_all(&out);
        let _ = stream.flush();
    }
}

fn process_ipc_request(
    req: &Value,
    expected_token: &str,
    on_vault_changed: &Arc<dyn Fn() + Send + Sync>,
) -> Value {
    let req_id = req.get("id").cloned();

    let provided_token = req.get("token").and_then(|v| v.as_str()).unwrap_or("");

    if !constant_time_eq(provided_token.as_bytes(), expected_token.as_bytes()) {
        let failures = {
            let mut count = CONSECUTIVE_AUTH_FAILURES.lock();
            *count = count.saturating_add(1);
            *count
        };
        if failures >= 5 {
            thread::sleep(Duration::from_secs(2));
        }
        return with_id(
            req_id,
            json!({
                "success": false,
                "error": "Unauthorized IPC request"
            }),
        );
    }

    *CONSECUTIVE_AUTH_FAILURES.lock() = 0;

    let action = req.get("action").and_then(|v| v.as_str()).unwrap_or("");

    let body = match action {
        "ping" | "status" => {
            let status = commands::get_vault_status();
            serde_json::to_value(status)
                .unwrap_or_else(|_| json!({ "success": false, "error": "Serialization error" }))
        }
        "get_password_summaries" | "get_passwords" => {
            let res = commands::get_password_summaries_ipc();
            serde_json::to_value(res)
                .unwrap_or_else(|_| json!({ "success": false, "error": "Serialization error" }))
        }
        "get_password_summaries_for_url" | "get_passwords_for_url" => {
            let url = req.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let res = commands::get_password_summaries_for_url(url);
            serde_json::to_value(res)
                .unwrap_or_else(|_| json!({ "success": false, "error": "Serialization error" }))
        }
        "get_password_secret" => {
            match req.get("id_entry").or_else(|| req.get("entry_id")).and_then(|v| v.as_i64()) {
                Some(entry_id) => {
                    let res = commands::get_password_secret(entry_id);
                    serde_json::to_value(res).unwrap_or_else(|_| {
                        json!({ "success": false, "error": "Serialization error" })
                    })
                }
                None => json!({
                    "success": false,
                    "error": "entry_id is required"
                }),
            }
        }
        "add_password" => {
            let site_name = req.get("site_name").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let site_url = req.get("site_url").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let username = req.get("username").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let password = req.get("password").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let notes = req.get("notes").and_then(|v| v.as_str()).unwrap_or("").to_string();

            if site_name.is_empty() || password.is_empty() {
                json!({
                    "success": false,
                    "error": "site_name and password are required"
                })
            } else {
                let res = commands::add_password(site_name, site_url, username, password, notes, None);
                if res.success {
                    on_vault_changed();
                }
                serde_json::to_value(res).unwrap_or_else(|_| {
                    json!({ "success": false, "error": "Serialization error" })
                })
            }
        }
        "generate_password" => {
            let length = req.get("length").and_then(|v| v.as_u64()).map(|n| n as usize);
            let lowercase = req.get("lowercase").and_then(|v| v.as_bool());
            let uppercase = req.get("uppercase").and_then(|v| v.as_bool());
            let digits = req.get("digits").and_then(|v| v.as_bool());
            let special = req.get("special").and_then(|v| v.as_bool());
            let exclude_ambiguous = req.get("exclude_ambiguous").and_then(|v| v.as_bool());

            let res = commands::generate_password(
                length,
                lowercase,
                uppercase,
                digits,
                special,
                exclude_ambiguous,
            );
            serde_json::to_value(res)
                .unwrap_or_else(|_| json!({ "success": false, "error": "Serialization error" }))
        }
        _ => json!({
            "success": false,
            "error": format!("Unknown action: {}", action)
        }),
    };

    with_id(req_id, body)
}

fn with_id(id: Option<Value>, mut obj: Value) -> Value {
    if let (Some(id_val), Some(map)) = (id, obj.as_object_mut()) {
        map.insert("id".to_string(), id_val);
    }
    obj
}

/// Forward a Chrome Native Messaging request to the running desktop app.
pub fn forward_to_desktop(request: &Value) -> Value {
    forward_to_desktop_with_path(request, &ipc_config_path())
}

/// Internal forwarder accepting an explicit discovery file path (for testing).
pub fn forward_to_desktop_with_path(request: &Value, config_path: &Path) -> Value {
    let req_id = request.get("id").cloned();

    let config = match read_ipc_config_from(config_path) {
        Ok(cfg) => cfg,
        Err(_) => {
            return with_id(
                req_id,
                json!({
                    "success": false,
                    "error": "SecureVault desktop app is not running"
                }),
            );
        }
    };

    let addr = format!("127.0.0.1:{}", config.port);
    let mut stream = match TcpStream::connect(&addr) {
        Ok(s) => s,
        Err(_) => {
            return with_id(
                req_id,
                json!({
                    "success": false,
                    "error": "SecureVault desktop app is not running"
                }),
            );
        }
    };

    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut payload = request.clone();
    if let Some(map) = payload.as_object_mut() {
        map.insert("token".to_string(), Value::String(config.token));
    }

    let mut bytes = match serde_json::to_vec(&payload) {
        Ok(b) => b,
        Err(e) => {
            return with_id(
                req_id,
                json!({
                    "success": false,
                    "error": format!("Failed to encode request: {}", e)
                }),
            );
        }
    };
    bytes.push(b'\n');

    if stream.write_all(&bytes).is_err() || stream.flush().is_err() {
        return with_id(
            req_id,
            json!({
                "success": false,
                "error": "Failed to send request to SecureVault desktop app"
            }),
        );
    }

    let mut reader = BufReader::new(stream.take(MAX_MESSAGE_BYTES as u64));
    let mut line = String::new();
    match reader.read_line(&mut line) {
        Ok(0) | Err(_) => with_id(
            req_id,
            json!({
                "success": false,
                "error": "No response from SecureVault desktop app"
            }),
        ),
        Ok(_) => match serde_json::from_str::<Value>(&line) {
            Ok(resp) => with_id(req_id, resp),
            Err(e) => with_id(
                req_id,
                json!({
                    "success": false,
                    "error": format!("Invalid response from desktop app: {}", e)
                }),
            ),
        },
    }
}

/// Read one Chrome Native Messaging frame (4-byte little-endian length + UTF-8 JSON).
/// Returns `Ok(None)` on clean EOF.
pub fn read_native_message<R: Read>(reader: &mut R) -> io::Result<Option<Value>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Invalid native message length: {}", len),
        ));
    }

    let mut msg_buf = vec![0u8; len];
    reader.read_exact(&mut msg_buf)?;

    let value: Value = serde_json::from_slice(&msg_buf)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    Ok(Some(value))
}

/// Write one Chrome Native Messaging frame (4-byte little-endian length + UTF-8 JSON).
pub fn write_native_message<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Response exceeds Chrome Native Messaging 1 MiB limit",
        ));
    }

    let len = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&bytes)?;
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_constant_time_eq() {
        assert!(constant_time_eq(b"secret_token", b"secret_token"));
        assert!(!constant_time_eq(b"secret_token", b"secret_tokeN"));
        assert!(!constant_time_eq(b"short", b"longer"));
    }

    #[test]
    fn test_native_message_roundtrip() {
        let msg = json!({ "id": 42, "action": "status" });
        let mut buf = Vec::new();
        write_native_message(&mut buf, &msg).unwrap();

        let declared_len = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        assert_eq!(declared_len, buf.len() - 4);

        let mut cursor = Cursor::new(buf);
        let decoded = read_native_message(&mut cursor).unwrap().unwrap();
        assert_eq!(decoded, msg);

        assert!(read_native_message(&mut cursor).unwrap().is_none());
    }

    #[test]
    fn test_ipc_server_generate_and_auth() {
        let cfg_path = std::env::temp_dir().join(format!("sv_ipc_test_{}.json", std::process::id()));
        let _ = fs::remove_file(&cfg_path);

        let cfg = start_ipc_server_with_path(&cfg_path, Arc::new(|| {})).unwrap();

        let resp = forward_to_desktop_with_path(
            &json!({ "id": 7, "action": "generate_password", "length": 20 }),
            &cfg_path,
        );
        assert_eq!(resp["id"], 7);
        assert_eq!(resp["success"], true);
        assert_eq!(resp["data"]["password"].as_str().unwrap().len(), 20);

        let mut stream = TcpStream::connect(format!("127.0.0.1:{}", cfg.port)).unwrap();
        stream
            .write_all(b"{\"id\":9,\"token\":\"wrong\",\"action\":\"status\"}\n")
            .unwrap();
        stream.flush().unwrap();
        let mut line = String::new();
        BufReader::new(stream).read_line(&mut line).unwrap();
        let unauth: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(unauth["id"], 9);
        assert_eq!(unauth["success"], false);

        let _ = fs::remove_file(&cfg_path);
    }
}
