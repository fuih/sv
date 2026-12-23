//! Tauri commands for SecureVault
//! Hardened IPC commands exposed to the desktop frontend and local extension bridge:
//! - On-demand single-secret decryption (never bulk-dumps plaintext passwords on unlock)
//! - Non-blocking async Argon2id key derivation (spawn_blocking)
//! - Failed-unlock exponential backoff throttling
//! - Zeroized secret parameters and backend master-password strength enforcement
//! - Encrypted portable backup export & import

use crate::database::{DatabaseError, NewPasswordEntry, PasswordEntrySummary, Vault};
use crate::password::{self, PasswordOptions, PasswordStrength};
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde::Serialize;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Global vault instance
static VAULT: Lazy<Arc<Mutex<Option<Vault>>>> = Lazy::new(|| Arc::new(Mutex::new(None)));

/// Last interactive desktop activity timestamp for auto-lock
static LAST_ACTIVITY: Lazy<Mutex<Instant>> = Lazy::new(|| Mutex::new(Instant::now()));

/// Unlock brute-force throttling state
#[derive(Default)]
struct UnlockThrottle {
    failed_attempts: u32,
    locked_until: Option<Instant>,
}

static UNLOCK_THROTTLE: Lazy<Mutex<UnlockThrottle>> =
    Lazy::new(|| Mutex::new(UnlockThrottle::default()));

/// Auto-lock timeout (5 minutes)
const AUTO_LOCK_TIMEOUT: Duration = Duration::from_secs(300);

/// Update activity timestamp only when the vault is currently unlocked
fn update_activity_if_unlocked(vault: &Vault) {
    if vault.is_unlocked() {
        *LAST_ACTIVITY.lock() = Instant::now();
    }
}

/// Check if auto-lock should trigger
fn check_auto_lock() {
    let last_activity = *LAST_ACTIVITY.lock();
    if last_activity.elapsed() > AUTO_LOCK_TIMEOUT {
        if let Some(vault) = VAULT.lock().as_mut() {
            vault.lock();
        }
    }
}

/// Validate master / backup password strength on the backend
fn validate_strong_password(pw: &str, label: &str) -> Result<(), String> {
    if pw.chars().count() < 8 {
        return Err(format!("{} must be at least 8 characters", label));
    }
    if password::evaluate_strength(pw) == PasswordStrength::Weak {
        return Err(format!(
            "{} is too weak — mix upper/lowercase letters, digits, or symbols",
            label
        ));
    }
    Ok(())
}

/// Response type for commands
#[derive(Serialize)]
pub struct CommandResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T> CommandResponse<T> {
    pub fn ok(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }

    pub fn err(error: String) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(error),
        }
    }
}

/// Vault status info
#[derive(Serialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
}

/// Summary list response (no raw passwords; includes count of any unreadable rows)
#[derive(Serialize)]
pub struct VaultSummariesResponse {
    pub entries: Vec<PasswordEntrySummary>,
    pub corrupted_count: usize,
}

/// Generated password response
#[derive(Serialize)]
pub struct GeneratedPassword {
    pub password: String,
    pub strength: PasswordStrength,
    pub entropy: f64,
}

/// Get the SecureVault local data directory
pub fn get_data_dir() -> std::path::PathBuf {
    let data_dir = dirs::data_local_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("SecureVault");

    std::fs::create_dir_all(&data_dir).ok();
    data_dir
}

/// Get the database path
fn get_db_path() -> std::path::PathBuf {
    get_data_dir().join("vault.db")
}

/// Initialize vault on app startup (idempotent if already opened)
#[tauri::command]
pub fn init_vault() -> CommandResponse<VaultStatus> {
    {
        let vault_guard = VAULT.lock();
        if let Some(vault) = vault_guard.as_ref() {
            let initialized = vault.is_initialized().unwrap_or(false);
            let unlocked = vault.is_unlocked();
            return CommandResponse::ok(VaultStatus {
                initialized,
                unlocked,
            });
        }
    }

    let db_path = get_db_path();

    match Vault::open(&db_path) {
        Ok(vault) => {
            let initialized = vault.is_initialized().unwrap_or(false);
            let unlocked = vault.is_unlocked();
            *VAULT.lock() = Some(vault);

            CommandResponse::ok(VaultStatus {
                initialized,
                unlocked,
            })
        }
        Err(e) => CommandResponse::err(e.to_string()),
    }
}

/// Get vault status (does NOT extend auto-lock timer)
#[tauri::command]
pub fn get_vault_status() -> CommandResponse<VaultStatus> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => {
            let initialized = vault.is_initialized().unwrap_or(false);
            let unlocked = vault.is_unlocked();
            CommandResponse::ok(VaultStatus {
                initialized,
                unlocked,
            })
        }
        None => CommandResponse::err("Vault not initialized".to_string()),
    }
}

/// Set up vault with a strong master password (async so Argon2id doesn't freeze the UI)
#[tauri::command]
pub async fn setup_vault(master_password: String) -> CommandResponse<bool> {
    let master_password = Zeroizing::new(master_password);
    if let Err(msg) = validate_strong_password(&master_password, "Master password") {
        return CommandResponse::err(msg);
    }

    let res = tauri::async_runtime::spawn_blocking(move || {
        let mut vault_guard = VAULT.lock();
        match vault_guard.as_mut() {
            Some(vault) => match vault.initialize(&master_password) {
                Ok(_) => {
                    update_activity_if_unlocked(vault);
                    CommandResponse::ok(true)
                }
                Err(e) => CommandResponse::err(e.to_string()),
            },
            None => CommandResponse::err("Vault not opened".to_string()),
        }
    })
    .await;

    res.unwrap_or_else(|e| CommandResponse::err(format!("Task failed: {}", e)))
}

/// Unlock vault with brute-force backoff throttling and non-blocking Argon2id derivation
#[tauri::command]
pub async fn unlock_vault(master_password: String) -> CommandResponse<bool> {
    let master_password = Zeroizing::new(master_password);

    // Check active backoff cooldown
    {
        let throttle = UNLOCK_THROTTLE.lock();
        if let Some(until) = throttle.locked_until {
            let now = Instant::now();
            if until > now {
                let wait_secs = (until - now).as_secs().max(1);
                return CommandResponse::err(format!(
                    "Too many failed attempts. Please wait {}s before trying again.",
                    wait_secs
                ));
            }
        }
    }

    let res = tauri::async_runtime::spawn_blocking(move || {
        let mut vault_guard = VAULT.lock();
        match vault_guard.as_mut() {
            Some(vault) => match vault.unlock(&master_password) {
                Ok(_) => {
                    let mut throttle = UNLOCK_THROTTLE.lock();
                    throttle.failed_attempts = 0;
                    throttle.locked_until = None;
                    update_activity_if_unlocked(vault);
                    CommandResponse::ok(true)
                }
                Err(DatabaseError::InvalidPassword) => {
                    let mut throttle = UNLOCK_THROTTLE.lock();
                    throttle.failed_attempts = throttle.failed_attempts.saturating_add(1);
                    if throttle.failed_attempts >= 3 {
                        let exp = (throttle.failed_attempts - 2).min(5);
                        let delay_secs = (1u64 << exp).min(30);
                        throttle.locked_until =
                            Some(Instant::now() + Duration::from_secs(delay_secs));
                        CommandResponse::err(format!(
                            "Invalid master password (retry in {}s)",
                            delay_secs
                        ))
                    } else {
                        CommandResponse::err("Invalid master password".to_string())
                    }
                }
                Err(e) => CommandResponse::err(e.to_string()),
            },
            None => CommandResponse::err("Vault not opened".to_string()),
        }
    })
    .await;

    res.unwrap_or_else(|e| CommandResponse::err(format!("Task failed: {}", e)))
}

/// Lock the vault
#[tauri::command]
pub fn lock_vault() -> CommandResponse<bool> {
    let mut vault_guard = VAULT.lock();

    match vault_guard.as_mut() {
        Some(vault) => {
            vault.lock();
            CommandResponse::ok(true)
        }
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Change the master password and atomically re-encrypt all entries (non-blocking)
#[tauri::command]
pub async fn change_master_password(
    current_password: String,
    new_password: String,
) -> CommandResponse<bool> {
    let current_password = Zeroizing::new(current_password);
    let new_password = Zeroizing::new(new_password);
    check_auto_lock();

    if let Err(msg) = validate_strong_password(&new_password, "New master password") {
        return CommandResponse::err(msg);
    }

    let res = tauri::async_runtime::spawn_blocking(move || {
        let mut vault_guard = VAULT.lock();
        match vault_guard.as_mut() {
            Some(vault) => {
                if !vault.is_unlocked() {
                    return CommandResponse::err("Vault is locked".to_string());
                }
                match vault.change_master_password(&current_password, &new_password) {
                    Ok(_) => {
                        update_activity_if_unlocked(vault);
                        CommandResponse::ok(true)
                    }
                    Err(DatabaseError::InvalidPassword) => {
                        CommandResponse::err("Current master password is incorrect".to_string())
                    }
                    Err(e) => CommandResponse::err(e.to_string()),
                }
            }
            None => CommandResponse::err("Vault not opened".to_string()),
        }
    })
    .await;

    res.unwrap_or_else(|e| CommandResponse::err(format!("Task failed: {}", e)))
}

/// Get all password summaries WITHOUT raw passwords (desktop UI)
#[tauri::command]
pub fn get_password_summaries() -> CommandResponse<VaultSummariesResponse> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.get_all_entries_resilient() {
            Ok((entries, corrupted_count)) => {
                update_activity_if_unlocked(vault);
                let summaries: Vec<PasswordEntrySummary> =
                    entries.iter().map(PasswordEntrySummary::from).collect();
                CommandResponse::ok(VaultSummariesResponse {
                    entries: summaries,
                    corrupted_count,
                })
            }
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Get password summaries for IPC/extension (WITHOUT resetting desktop auto-lock)
pub fn get_password_summaries_ipc() -> CommandResponse<Vec<PasswordEntrySummary>> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.get_all_summaries() {
            Ok(summaries) => CommandResponse::ok(summaries),
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Get password summaries matching a URL (exact host match, WITHOUT plaintext passwords)
#[tauri::command]
pub fn get_password_summaries_for_url(url: String) -> CommandResponse<Vec<PasswordEntrySummary>> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.get_summaries_by_url(&url) {
            Ok(summaries) => CommandResponse::ok(summaries),
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Decrypt and return a single entry's plaintext password on-demand
#[tauri::command]
pub fn get_password_secret(id: i64) -> CommandResponse<String> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.get_entry_password(id) {
            Ok(secret) => {
                update_activity_if_unlocked(vault);
                CommandResponse::ok(secret.to_string())
            }
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Search password summaries (without raw passwords)
#[tauri::command]
pub fn search_passwords(query: String) -> CommandResponse<Vec<PasswordEntrySummary>> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.search(&query) {
            Ok(entries) => {
                update_activity_if_unlocked(vault);
                let summaries: Vec<PasswordEntrySummary> =
                    entries.iter().map(PasswordEntrySummary::from).collect();
                CommandResponse::ok(summaries)
            }
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Add a new password entry
#[tauri::command]
pub fn add_password(
    site_name: String,
    site_url: String,
    username: String,
    password: String,
    notes: String,
) -> CommandResponse<i64> {
    check_auto_lock();

    let mut vault_guard = VAULT.lock();
    match vault_guard.as_mut() {
        Some(vault) => {
            let entry = NewPasswordEntry {
                site_name,
                site_url,
                username,
                password,
                notes,
            };

            match vault.add_entry(entry) {
                Ok(id) => {
                    update_activity_if_unlocked(vault);
                    CommandResponse::ok(id)
                }
                Err(e) => CommandResponse::err(e.to_string()),
            }
        }
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Update a password entry
#[tauri::command]
pub fn update_password(
    id: i64,
    site_name: String,
    site_url: String,
    username: String,
    password: String,
    notes: String,
) -> CommandResponse<bool> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => {
            let entry = NewPasswordEntry {
                site_name,
                site_url,
                username,
                password,
                notes,
            };

            match vault.update_entry(id, entry) {
                Ok(_) => {
                    update_activity_if_unlocked(vault);
                    CommandResponse::ok(true)
                }
                Err(e) => CommandResponse::err(e.to_string()),
            }
        }
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Delete a password entry
#[tauri::command]
pub fn delete_password(id: i64) -> CommandResponse<bool> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.delete_entry(id) {
            Ok(_) => {
                update_activity_if_unlocked(vault);
                CommandResponse::ok(true)
            }
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Export all entries as an Argon2id + AES-256-GCM encrypted backup string
#[tauri::command]
pub async fn export_vault_backup(backup_password: String) -> CommandResponse<String> {
    let backup_password = Zeroizing::new(backup_password);
    check_auto_lock();

    if let Err(msg) = validate_strong_password(&backup_password, "Backup password") {
        return CommandResponse::err(msg);
    }

    let res = tauri::async_runtime::spawn_blocking(move || {
        let vault_guard = VAULT.lock();
        match vault_guard.as_ref() {
            Some(vault) => match vault.export_encrypted_backup(&backup_password) {
                Ok(backup_json) => {
                    update_activity_if_unlocked(vault);
                    CommandResponse::ok(backup_json)
                }
                Err(e) => CommandResponse::err(e.to_string()),
            },
            None => CommandResponse::err("Vault not opened".to_string()),
        }
    })
    .await;

    res.unwrap_or_else(|e| CommandResponse::err(format!("Task failed: {}", e)))
}

/// Import entries from an encrypted backup string (skips duplicates)
#[tauri::command]
pub async fn import_vault_backup(
    backup_json: String,
    backup_password: String,
) -> CommandResponse<usize> {
    let backup_password = Zeroizing::new(backup_password);
    check_auto_lock();

    let res = tauri::async_runtime::spawn_blocking(move || {
        let mut vault_guard = VAULT.lock();
        match vault_guard.as_mut() {
            Some(vault) => match vault.import_encrypted_backup(&backup_json, &backup_password) {
                Ok(count) => {
                    update_activity_if_unlocked(vault);
                    CommandResponse::ok(count)
                }
                Err(e) => CommandResponse::err(e.to_string()),
            },
            None => CommandResponse::err("Vault not opened".to_string()),
        }
    })
    .await;

    res.unwrap_or_else(|e| CommandResponse::err(format!("Task failed: {}", e)))
}

/// Generate a secure password
#[tauri::command]
pub fn generate_password(
    length: Option<usize>,
    lowercase: Option<bool>,
    uppercase: Option<bool>,
    digits: Option<bool>,
    special: Option<bool>,
    exclude_ambiguous: Option<bool>,
) -> CommandResponse<GeneratedPassword> {
    let options = PasswordOptions {
        length: length.unwrap_or(24),
        lowercase: lowercase.unwrap_or(true),
        uppercase: uppercase.unwrap_or(true),
        digits: digits.unwrap_or(true),
        special: special.unwrap_or(true),
        exclude_ambiguous: exclude_ambiguous.unwrap_or(true),
    };

    let password = password::generate_password(&options);
    let strength = password::evaluate_strength(&password);
    let entropy = password::calculate_entropy(&password);

    CommandResponse::ok(GeneratedPassword {
        password,
        strength,
        entropy,
    })
}

/// Evaluate password strength
#[tauri::command]
pub fn check_password_strength(password: String) -> CommandResponse<GeneratedPassword> {
    let strength = password::evaluate_strength(&password);
    let entropy = password::calculate_entropy(&password);

    CommandResponse::ok(GeneratedPassword {
        password: String::new(),
        strength,
        entropy,
    })
}
