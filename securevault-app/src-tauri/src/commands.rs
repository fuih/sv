//! Tauri commands for SecureVault
//! Hardened IPC commands aligned with Bitwarden & KeePassXC best practices:
//! - Envelope encryption (Master Password [+ Key File] -> Argon2id KEK -> Vault DEK)
//! - On-demand single-secret decryption & live RFC 6238 TOTP generation
//! - Non-blocking async Argon2id key derivation with failed-unlock backoff
//! - Diceware passphrase generation, Vault Health auditing, encrypted password history
//! - Configurable auto-lock timeout and encrypted portable backups

use crate::crypto;
use crate::database::{
    DatabaseError, NewPasswordEntry, PasswordEntrySummary, PasswordHistoryItem, Vault,
    VaultHealthReport, DEFAULT_AUTO_LOCK_SECS,
};
use crate::password::{self, PassphraseOptions, PasswordOptions, PasswordStrength};
use crate::totp::TotpCode;
use once_cell::sync::Lazy;
use parking_lot::Mutex;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// Global vault instance
static VAULT: Lazy<Arc<Mutex<Option<Vault>>>> = Lazy::new(|| Arc::new(Mutex::new(None)));

/// Last interactive desktop activity timestamp for auto-lock
static LAST_ACTIVITY: Lazy<Mutex<Instant>> = Lazy::new(|| Mutex::new(Instant::now()));

/// Configurable auto-lock timeout in seconds (persisted in vault_config)
static AUTO_LOCK_SECS: AtomicU64 = AtomicU64::new(DEFAULT_AUTO_LOCK_SECS);

/// Unlock brute-force throttling state
#[derive(Default)]
struct UnlockThrottle {
    failed_attempts: u32,
    locked_until: Option<Instant>,
}

static UNLOCK_THROTTLE: Lazy<Mutex<UnlockThrottle>> =
    Lazy::new(|| Mutex::new(UnlockThrottle::default()));

fn update_activity_if_unlocked(vault: &Vault) {
    if vault.is_unlocked() {
        *LAST_ACTIVITY.lock() = Instant::now();
    }
}

fn check_auto_lock() {
    let timeout = Duration::from_secs(AUTO_LOCK_SECS.load(Ordering::Relaxed));
    let last_activity = *LAST_ACTIVITY.lock();
    if last_activity.elapsed() > timeout {
        if let Some(vault) = VAULT.lock().as_mut() {
            vault.lock();
        }
    }
}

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

#[derive(Serialize)]
pub struct VaultStatus {
    pub initialized: bool,
    pub unlocked: bool,
    pub requires_keyfile: bool,
    pub auto_lock_secs: u64,
}

#[derive(Serialize)]
pub struct VaultSummariesResponse {
    pub entries: Vec<PasswordEntrySummary>,
    pub corrupted_count: usize,
}

#[derive(Serialize)]
pub struct GeneratedPassword {
    pub password: String,
    pub strength: PasswordStrength,
    pub entropy: f64,
}

pub fn get_data_dir() -> std::path::PathBuf {
    let data_dir = dirs::data_local_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("SecureVault");

    std::fs::create_dir_all(&data_dir).ok();
    data_dir
}

fn get_db_path() -> std::path::PathBuf {
    get_data_dir().join("vault.db")
}

fn build_vault_status(vault: &Vault) -> VaultStatus {
    let auto_lock_secs = vault.get_auto_lock_secs();
    AUTO_LOCK_SECS.store(auto_lock_secs, Ordering::Relaxed);
    VaultStatus {
        initialized: vault.is_initialized().unwrap_or(false),
        unlocked: vault.is_unlocked(),
        requires_keyfile: vault.requires_keyfile(),
        auto_lock_secs,
    }
}

/// Initialize vault on app startup (idempotent if already opened)
#[tauri::command]
pub fn init_vault() -> CommandResponse<VaultStatus> {
    {
        let vault_guard = VAULT.lock();
        if let Some(vault) = vault_guard.as_ref() {
            return CommandResponse::ok(build_vault_status(vault));
        }
    }

    let db_path = get_db_path();

    match Vault::open(&db_path) {
        Ok(vault) => {
            let status = build_vault_status(&vault);
            *VAULT.lock() = Some(vault);
            CommandResponse::ok(status)
        }
        Err(e) => CommandResponse::err(e.to_string()),
    }
}

/// Get vault status (does NOT reset desktop auto-lock timer)
#[tauri::command]
pub fn get_vault_status() -> CommandResponse<VaultStatus> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => CommandResponse::ok(build_vault_status(vault)),
        None => CommandResponse::err("Vault not initialized".to_string()),
    }
}

/// Generate a fresh 512-bit CSPRNG Key File (KeePassXC-style second factor for vault unlock)
#[tauri::command]
pub fn generate_keyfile() -> CommandResponse<String> {
    CommandResponse::ok(crypto::generate_keyfile())
}

/// Set up vault with strong master password and optional Key File (async Argon2id)
#[tauri::command]
pub async fn setup_vault(
    master_password: String,
    keyfile_content: Option<String>,
) -> CommandResponse<bool> {
    let master_password = Zeroizing::new(master_password);
    let keyfile_content = keyfile_content.map(Zeroizing::new);

    if let Err(msg) = validate_strong_password(&master_password, "Master password") {
        return CommandResponse::err(msg);
    }

    let res = tauri::async_runtime::spawn_blocking(move || {
        let mut vault_guard = VAULT.lock();
        match vault_guard.as_mut() {
            Some(vault) => {
                let kf_slice = keyfile_content
                    .as_ref()
                    .map(|z| z.as_bytes())
                    .filter(|b| !b.is_empty());
                match vault.initialize_with_keyfile(&master_password, kf_slice) {
                    Ok(_) => {
                        update_activity_if_unlocked(vault);
                        CommandResponse::ok(true)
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

/// Unlock vault with brute-force backoff throttling, optional Key File, and non-blocking Argon2id
#[tauri::command]
pub async fn unlock_vault(
    master_password: String,
    keyfile_content: Option<String>,
) -> CommandResponse<bool> {
    let master_password = Zeroizing::new(master_password);
    let keyfile_content = keyfile_content.map(Zeroizing::new);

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
            Some(vault) => {
                let kf_slice = keyfile_content
                    .as_ref()
                    .map(|z| z.as_bytes())
                    .filter(|b| !b.is_empty());
                match vault.unlock_with_keyfile(&master_password, kf_slice) {
                    Ok(_) => {
                        let mut throttle = UNLOCK_THROTTLE.lock();
                        throttle.failed_attempts = 0;
                        throttle.locked_until = None;
                        AUTO_LOCK_SECS.store(vault.get_auto_lock_secs(), Ordering::Relaxed);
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
                                "Invalid master password or key file (retry in {}s)",
                                delay_secs
                            ))
                        } else {
                            CommandResponse::err("Invalid master password or key file".to_string())
                        }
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

/// Update configurable auto-lock timeout (60..=3600 seconds)
#[tauri::command]
pub fn set_auto_lock_timeout(secs: u64) -> CommandResponse<u64> {
    check_auto_lock();
    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.set_auto_lock_secs(secs) {
            Ok(clamped) => {
                AUTO_LOCK_SECS.store(clamped, Ordering::Relaxed);
                update_activity_if_unlocked(vault);
                CommandResponse::ok(clamped)
            }
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Change master password (and optionally Key File) via instant O(1) Envelope DEK re-wrapping
#[tauri::command]
pub async fn change_master_password(
    current_password: String,
    current_keyfile: Option<String>,
    new_password: String,
    new_keyfile: Option<String>,
) -> CommandResponse<bool> {
    let current_password = Zeroizing::new(current_password);
    let current_keyfile = current_keyfile.map(Zeroizing::new);
    let new_password = Zeroizing::new(new_password);
    let new_keyfile = new_keyfile.map(Zeroizing::new);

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
                let cur_kf = current_keyfile
                    .as_ref()
                    .map(|z| z.as_bytes())
                    .filter(|b| !b.is_empty());
                let nxt_kf = new_keyfile
                    .as_ref()
                    .map(|z| z.as_bytes())
                    .filter(|b| !b.is_empty());
                match vault.change_master_password_with_keyfile(
                    &current_password,
                    cur_kf,
                    &new_password,
                    nxt_kf,
                ) {
                    Ok(_) => {
                        update_activity_if_unlocked(vault);
                        CommandResponse::ok(true)
                    }
                    Err(DatabaseError::InvalidPassword) => {
                        CommandResponse::err("Current master password or key file is incorrect".to_string())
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

/// Get all password summaries WITHOUT raw secrets (desktop UI)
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

/// Decrypt a single entry's TOTP secret on-demand (for editing)
#[tauri::command]
pub fn get_entry_totp_secret(id: i64) -> CommandResponse<Option<String>> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.get_entry_totp_secret(id) {
            Ok(secret) => {
                update_activity_if_unlocked(vault);
                CommandResponse::ok(secret.map(|z| z.to_string()))
            }
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Generate the live 6-digit RFC 6238 TOTP code for an entry
#[tauri::command]
pub fn get_entry_totp_code(id: i64) -> CommandResponse<Option<TotpCode>> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.get_entry_totp_code(id) {
            Ok(code) => CommandResponse::ok(code),
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Retrieve encrypted password history (last 5 previous passwords) for an entry
#[tauri::command]
pub fn get_password_history(entry_id: i64) -> CommandResponse<Vec<PasswordHistoryItem>> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.get_password_history(entry_id) {
            Ok(items) => {
                update_activity_if_unlocked(vault);
                CommandResponse::ok(items)
            }
            Err(e) => CommandResponse::err(e.to_string()),
        },
        None => CommandResponse::err("Vault not opened".to_string()),
    }
}

/// Run local Vault Health audit (weak, reused, and aging passwords; no plaintext secrets returned)
#[tauri::command]
pub fn audit_vault_health() -> CommandResponse<VaultHealthReport> {
    check_auto_lock();

    let vault_guard = VAULT.lock();
    match vault_guard.as_ref() {
        Some(vault) => match vault.audit_vault_health() {
            Ok(report) => {
                update_activity_if_unlocked(vault);
                CommandResponse::ok(report)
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

/// Add a new password entry (with optional TOTP 2FA secret / otpauth URI)
#[tauri::command]
pub fn add_password(
    site_name: String,
    site_url: String,
    username: String,
    password: String,
    notes: String,
    totp_secret: Option<String>,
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
                totp_secret,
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

/// Update a password entry (archives previous password into encrypted password_history)
#[tauri::command]
pub fn update_password(
    id: i64,
    site_name: String,
    site_url: String,
    username: String,
    password: String,
    notes: String,
    totp_secret: Option<String>,
) -> CommandResponse<bool> {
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
                totp_secret,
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

/// Generate a secure random character password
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

/// Generate a memorable Diceware-style passphrase
#[tauri::command]
pub fn generate_passphrase(
    word_count: Option<usize>,
    separator: Option<String>,
    capitalize: Option<bool>,
    include_number: Option<bool>,
) -> CommandResponse<GeneratedPassword> {
    let options = PassphraseOptions {
        word_count: word_count.unwrap_or(6),
        separator: separator.unwrap_or_else(|| "-".to_string()),
        capitalize: capitalize.unwrap_or(true),
        include_number: include_number.unwrap_or(true),
    };

    let (phrase, entropy) = password::generate_passphrase(&options);
    let strength = if entropy < 40.0 {
        PasswordStrength::Weak
    } else if entropy < 52.0 {
        PasswordStrength::Fair
    } else if entropy < 64.0 {
        PasswordStrength::Strong
    } else {
        PasswordStrength::VeryStrong
    };

    CommandResponse::ok(GeneratedPassword {
        password: phrase,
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
