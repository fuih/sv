//! Database module for SecureVault
//! Industry-grade local-first encrypted SQLite storage inspired by Bitwarden & KeePassXC:
//! - Envelope encryption (Master Password [+ optional Key File] -> Argon2id KEK -> wraps random 256-bit DEK)
//! - Owner-only file permissions (0600 on Unix), WAL mode, synchronous=FULL, secure_delete=ON
//! - Full field encryption (site_name, site_url, username, password, notes, TOTP secret) with per-(row_id, field) AES-GCM AAD
//! - Encrypted password history (last 5 previous passwords per entry)
//! - Vault health audit (weak, reused, and aging passwords) without leaking plaintext secrets
//! - Strict exact-host domain matching, resilient decryption, and portable encrypted backups

use crate::crypto::{self, CryptoError, KdfParams, KEY_SIZE, SALT_SIZE};
use crate::password::{self, PasswordStrength};
use crate::totp::{self, TotpCode};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;
use zeroize::Zeroizing;

const MAX_HISTORY_PER_ENTRY: usize = 5;
const OLD_PASSWORD_DAYS: i64 = 180;
pub const DEFAULT_AUTO_LOCK_SECS: u64 = 300;

#[derive(Error, Debug)]
pub enum DatabaseError {
    #[error("Database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Vault is locked")]
    VaultLocked,
    #[error("Invalid master password or key file")]
    InvalidPassword,
    #[error("Entry not found")]
    NotFound,
    #[error("Invalid TOTP secret: {0}")]
    InvalidTotp(String),
}

/// Full decrypted password entry (internal use only)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEntry {
    pub id: i64,
    pub site_name: String,
    pub site_url: String,
    pub username: String,
    #[serde(skip_serializing)]
    pub password: String,
    pub notes: String,
    #[serde(skip_serializing)]
    pub totp_secret: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

/// Decrypted metadata summary WITHOUT raw password or TOTP secret (safe for UI list & popup)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEntrySummary {
    pub id: i64,
    pub site_name: String,
    pub site_url: String,
    pub username: String,
    pub notes: String,
    pub has_totp: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl From<&PasswordEntry> for PasswordEntrySummary {
    fn from(entry: &PasswordEntry) -> Self {
        Self {
            id: entry.id,
            site_name: entry.site_name.clone(),
            site_url: entry.site_url.clone(),
            username: entry.username.clone(),
            notes: entry.notes.clone(),
            has_totp: entry
                .totp_secret
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false),
            created_at: entry.created_at.clone(),
            updated_at: entry.updated_at.clone(),
        }
    }
}

/// A new password entry to be created or exported/imported in backups
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewPasswordEntry {
    pub site_name: String,
    pub site_url: String,
    pub username: String,
    pub password: String,
    pub notes: String,
    #[serde(default)]
    pub totp_secret: Option<String>,
}

/// Historical password version returned on-demand inside the Edit modal
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordHistoryItem {
    pub id: i64,
    pub password: String,
    pub changed_at: String,
}

/// Non-secret summary item for Vault Health reports
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthIssueEntry {
    pub id: i64,
    pub site_name: String,
    pub username: String,
    pub detail: String,
}

/// Vault Health / Password Hygiene audit report (contains zero plaintext secrets)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultHealthReport {
    pub total_entries: usize,
    pub totp_enabled_count: usize,
    pub score: u32,
    pub weak_entries: Vec<HealthIssueEntry>,
    pub reused_groups: Vec<Vec<HealthIssueEntry>>,
    pub old_entries: Vec<HealthIssueEntry>,
}

/// Raw encrypted row stored in SQLite
#[derive(Debug)]
struct EncryptedEntry {
    id: i64,
    site_name: String,
    site_url: String,
    site_name_encrypted: Option<String>,
    site_url_encrypted: Option<String>,
    username_encrypted: String,
    password_encrypted: String,
    notes_encrypted: String,
    totp_secret_encrypted: Option<String>,
    aad_version: i64,
    created_at: String,
    updated_at: String,
}

fn field_aad(id: i64, field: &str) -> Vec<u8> {
    format!("sv:v2:entry:{}:{}", id, field).into_bytes()
}

fn history_aad(entry_id: i64, history_id: i64) -> Vec<u8> {
    format!("sv:v3:history:{}:{}", entry_id, history_id).into_bytes()
}

fn verification_aad() -> &'static [u8] {
    b"sv:v2:verification"
}

/// The secure vault database (holds only the unwrapped DEK in memory while unlocked)
pub struct Vault {
    conn: Connection,
    encryption_key: Option<Zeroizing<[u8; KEY_SIZE]>>,
}

impl Vault {
    /// Create or open a vault at the specified path with strict permissions and SQLite pragmas
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, DatabaseError> {
        let path_ref = path.as_ref();
        let conn = Connection::open(path_ref)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(path_ref, std::fs::Permissions::from_mode(0o600));
        }

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA secure_delete = ON;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS vault_config (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_name TEXT NOT NULL DEFAULT '',
                site_url TEXT NOT NULL DEFAULT '',
                site_name_encrypted TEXT,
                site_url_encrypted TEXT,
                username_encrypted TEXT NOT NULL,
                password_encrypted TEXT NOT NULL,
                notes_encrypted TEXT NOT NULL,
                totp_secret_encrypted TEXT,
                aad_version INTEGER NOT NULL DEFAULT 2,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS password_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                entry_id INTEGER NOT NULL,
                password_encrypted TEXT NOT NULL,
                changed_at TEXT NOT NULL DEFAULT (datetime('now')),
                FOREIGN KEY(entry_id) REFERENCES passwords(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_history_entry_id ON password_history(entry_id);
            ",
        )?;

        Self::ensure_schema_columns(&conn)?;

        Ok(Self {
            conn,
            encryption_key: None,
        })
    }

    fn ensure_schema_columns(conn: &Connection) -> Result<(), DatabaseError> {
        let mut stmt = conn.prepare("PRAGMA table_info(passwords)")?;
        let existing: Vec<String> = stmt
            .query_map([], |row| row.get::<_, String>(1))?
            .filter_map(Result::ok)
            .collect();

        if !existing.iter().any(|c| c == "site_name_encrypted") {
            conn.execute("ALTER TABLE passwords ADD COLUMN site_name_encrypted TEXT", [])?;
        }
        if !existing.iter().any(|c| c == "site_url_encrypted") {
            conn.execute("ALTER TABLE passwords ADD COLUMN site_url_encrypted TEXT", [])?;
        }
        if !existing.iter().any(|c| c == "totp_secret_encrypted") {
            conn.execute("ALTER TABLE passwords ADD COLUMN totp_secret_encrypted TEXT", [])?;
        }
        if !existing.iter().any(|c| c == "aad_version") {
            conn.execute(
                "ALTER TABLE passwords ADD COLUMN aad_version INTEGER NOT NULL DEFAULT 0",
                [],
            )?;
        }

        Ok(())
    }

    fn read_kdf_params(&self) -> KdfParams {
        let raw: Result<Vec<u8>, _> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'kdf_params'",
            [],
            |row| row.get(0),
        );
        raw.ok()
            .and_then(|bytes| serde_json::from_slice::<KdfParams>(&bytes).ok())
            .unwrap_or_default()
    }

    /// Whether the vault was initialized with a KeePassXC-style Key File
    pub fn requires_keyfile(&self) -> bool {
        let raw: Result<Vec<u8>, _> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'has_keyfile'",
            [],
            |row| row.get(0),
        );
        raw.ok().map(|b| b == b"1").unwrap_or(false)
    }

    /// Read persisted auto-lock timeout in seconds (defaults to 300s)
    pub fn get_auto_lock_secs(&self) -> u64 {
        let raw: Result<Vec<u8>, _> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'auto_lock_secs'",
            [],
            |row| row.get(0),
        );
        raw.ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.parse::<u64>().ok())
            .map(|secs| secs.clamp(60, 3600))
            .unwrap_or(DEFAULT_AUTO_LOCK_SECS)
    }

    /// Persist configurable auto-lock timeout (requires unlocked vault)
    pub fn set_auto_lock_secs(&self, secs: u64) -> Result<u64, DatabaseError> {
        let _ = self.get_key()?;
        let clamped = secs.clamp(60, 3600);
        self.conn.execute(
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('auto_lock_secs', ?)",
            params![clamped.to_string().as_bytes()],
        )?;
        Ok(clamped)
    }

    /// Check if the vault has been initialized
    pub fn is_initialized(&self) -> Result<bool, DatabaseError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM vault_config WHERE key = 'salt'",
            [],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Initialize vault using v3 Envelope Encryption (Master Password [+ Key File] -> KEK -> wraps random DEK)
    pub fn initialize_with_keyfile(
        &mut self,
        master_password: &str,
        keyfile: Option<&[u8]>,
    ) -> Result<(), DatabaseError> {
        if self.is_initialized()? {
            return Err(DatabaseError::Crypto(CryptoError::InvalidFormat));
        }

        let salt = crypto::generate_salt();
        let kdf = KdfParams::default();
        let kdf_bytes =
            serde_json::to_vec(&kdf).map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;
        let kek = crypto::derive_key_with_keyfile(master_password, keyfile, &salt, &kdf)?;
        let dek = crypto::generate_dek();
        let wrapped_dek = crypto::wrap_dek(&kek, &dek)?;
        let verification_token =
            crypto::encrypt_string_with_aad(&dek, "SECUREVAULT_VERIFIED", verification_aad())?;
        let has_kf: &[u8] = if keyfile.map(|k| !k.is_empty()).unwrap_or(false) {
            b"1"
        } else {
            b"0"
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO vault_config (key, value) VALUES ('salt', ?)",
            params![salt.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO vault_config (key, value) VALUES ('kdf_params', ?)",
            params![kdf_bytes.as_slice()],
        )?;
        tx.execute(
            "INSERT INTO vault_config (key, value) VALUES ('encrypted_dek', ?)",
            params![wrapped_dek.as_bytes()],
        )?;
        tx.execute(
            "INSERT INTO vault_config (key, value) VALUES ('has_keyfile', ?)",
            params![has_kf],
        )?;
        tx.execute(
            "INSERT INTO vault_config (key, value) VALUES ('verification', ?)",
            params![verification_token.as_bytes()],
        )?;
        tx.commit()?;

        self.encryption_key = Some(dek);
        Ok(())
    }

    /// Convenience initializer without a Key File
    pub fn initialize(&mut self, master_password: &str) -> Result<(), DatabaseError> {
        self.initialize_with_keyfile(master_password, None)
    }

    fn verify_and_unwrap_dek(
        &self,
        master_password: &str,
        keyfile: Option<&[u8]>,
    ) -> Result<(Zeroizing<[u8; KEY_SIZE]>, bool), DatabaseError> {
        let salt: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'salt'",
            [],
            |row| row.get(0),
        )?;

        if salt.len() != SALT_SIZE {
            return Err(DatabaseError::Crypto(CryptoError::InvalidFormat));
        }

        let kdf = self.read_kdf_params();
        let kek = crypto::derive_key_with_keyfile(master_password, keyfile, &salt, &kdf)?;

        let wrapped_dek_opt: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT value FROM vault_config WHERE key = 'encrypted_dek'",
                [],
                |row| row.get(0),
            )
            .ok();

        let (dek, needs_envelope_upgrade) = if let Some(wrapped_bytes) = wrapped_dek_opt {
            let wrapped_str = String::from_utf8(wrapped_bytes)
                .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;
            let unwrapped =
                crypto::unwrap_dek(&kek, &wrapped_str).map_err(|_| DatabaseError::InvalidPassword)?;
            (unwrapped, false)
        } else {
            // Legacy v1/v2 vault where Argon2id key was used directly as the DEK
            (kek, true)
        };

        let verification: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'verification'",
            [],
            |row| row.get(0),
        )?;
        let verification_str = String::from_utf8(verification)
            .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;

        let verified_v2 = crypto::decrypt_string_with_aad(&dek, &verification_str, verification_aad())
            .map(|s| s.as_str() == "SECUREVAULT_VERIFIED")
            .unwrap_or(false);

        let verified_v1 = if !verified_v2 {
            crypto::decrypt_string(&dek, &verification_str)
                .map(|s| s == "SECUREVAULT_VERIFIED")
                .unwrap_or(false)
        } else {
            false
        };

        if verified_v2 || verified_v1 {
            Ok((dek, needs_envelope_upgrade))
        } else {
            Err(DatabaseError::InvalidPassword)
        }
    }

    /// Unlock the vault with master password and optional Key File
    pub fn unlock_with_keyfile(
        &mut self,
        master_password: &str,
        keyfile: Option<&[u8]>,
    ) -> Result<(), DatabaseError> {
        let (dek, needs_envelope_upgrade) = self.verify_and_unwrap_dek(master_password, keyfile)?;

        if needs_envelope_upgrade {
            // Upgrade legacy v1/v2 vault to v3 Envelope Encryption without re-encrypting entries
            let salt: Vec<u8> = self.conn.query_row(
                "SELECT value FROM vault_config WHERE key = 'salt'",
                [],
                |row| row.get(0),
            )?;
            let kdf = self.read_kdf_params();
            let kek = crypto::derive_key_with_keyfile(master_password, keyfile, &salt, &kdf)?;
            let wrapped_dek = crypto::wrap_dek(&kek, &dek)?;
            let verification_token =
                crypto::encrypt_string_with_aad(&dek, "SECUREVAULT_VERIFIED", verification_aad())?;
            let tx = self.conn.transaction()?;
            tx.execute(
                "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('encrypted_dek', ?)",
                params![wrapped_dek.as_bytes()],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('has_keyfile', ?)",
                params![b"0".as_slice()],
            )?;
            tx.execute(
                "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('verification', ?)",
                params![verification_token.as_bytes()],
            )?;
            tx.commit()?;
        }

        self.encryption_key = Some(dek);
        let _ = self.migrate_legacy_rows_to_v2();
        Ok(())
    }

    /// Convenience unlock without a Key File
    pub fn unlock(&mut self, master_password: &str) -> Result<(), DatabaseError> {
        self.unlock_with_keyfile(master_password, None)
    }

    fn migrate_legacy_rows_to_v2(&mut self) -> Result<(), DatabaseError> {
        let key = *self.get_key()?;
        let rows = self.fetch_encrypted_rows()?;
        let legacy: Vec<EncryptedEntry> = rows.into_iter().filter(|r| r.aad_version < 2).collect();

        if legacy.is_empty() {
            return Ok(());
        }

        let mut decrypted_batch = Vec::new();
        for row in legacy {
            if let Ok(entry) = Self::decrypt_row(&key, row) {
                decrypted_batch.push(entry);
            }
        }

        let tx = self.conn.transaction()?;
        for entry in decrypted_batch {
            let site_name_enc = crypto::encrypt_string_with_aad(
                &key,
                &entry.site_name,
                &field_aad(entry.id, "site_name"),
            )?;
            let site_url_enc = crypto::encrypt_string_with_aad(
                &key,
                &entry.site_url,
                &field_aad(entry.id, "site_url"),
            )?;
            let username_enc = crypto::encrypt_string_with_aad(
                &key,
                &entry.username,
                &field_aad(entry.id, "username"),
            )?;
            let password_enc = crypto::encrypt_string_with_aad(
                &key,
                &entry.password,
                &field_aad(entry.id, "password"),
            )?;
            let notes_enc =
                crypto::encrypt_string_with_aad(&key, &entry.notes, &field_aad(entry.id, "notes"))?;

            tx.execute(
                "UPDATE passwords
                 SET site_name = '', site_url = '',
                     site_name_encrypted = ?, site_url_encrypted = ?,
                     username_encrypted = ?, password_encrypted = ?, notes_encrypted = ?,
                     aad_version = 2
                 WHERE id = ?",
                params![
                    site_name_enc,
                    site_url_enc,
                    username_enc,
                    password_enc,
                    notes_enc,
                    entry.id,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Change master password (and optionally add/rotate/remove Key File) by atomically re-wrapping the Vault DEK!
    /// O(1) instant operation regardless of how many entries exist in the vault.
    pub fn change_master_password_with_keyfile(
        &mut self,
        current_password: &str,
        current_keyfile: Option<&[u8]>,
        new_password: &str,
        new_keyfile: Option<&[u8]>,
    ) -> Result<(), DatabaseError> {
        let (dek, _) = self.verify_and_unwrap_dek(current_password, current_keyfile)?;

        let new_salt = crypto::generate_salt();
        let new_kdf = KdfParams::default();
        let new_kdf_bytes = serde_json::to_vec(&new_kdf)
            .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;
        let new_kek =
            crypto::derive_key_with_keyfile(new_password, new_keyfile, &new_salt, &new_kdf)?;
        let new_wrapped_dek = crypto::wrap_dek(&new_kek, &dek)?;
        let new_verification =
            crypto::encrypt_string_with_aad(&dek, "SECUREVAULT_VERIFIED", verification_aad())?;
        let has_kf: &[u8] = if new_keyfile.map(|k| !k.is_empty()).unwrap_or(false) {
            b"1"
        } else {
            b"0"
        };

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('salt', ?)",
            params![new_salt.as_slice()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('kdf_params', ?)",
            params![new_kdf_bytes.as_slice()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('encrypted_dek', ?)",
            params![new_wrapped_dek.as_bytes()],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('has_keyfile', ?)",
            params![has_kf],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('verification', ?)",
            params![new_verification.as_bytes()],
        )?;
        tx.commit()?;

        self.encryption_key = Some(dek);
        Ok(())
    }

    /// Convenience master password rotation (without keyfiles)
    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), DatabaseError> {
        self.change_master_password_with_keyfile(current_password, None, new_password, None)
    }

    /// Lock the vault (wipes DEK from memory via Zeroizing drop)
    pub fn lock(&mut self) {
        self.encryption_key = None;
    }

    pub fn is_unlocked(&self) -> bool {
        self.encryption_key.is_some()
    }

    fn get_key(&self) -> Result<&[u8; KEY_SIZE], DatabaseError> {
        self.encryption_key
            .as_ref()
            .map(|k| &**k)
            .ok_or(DatabaseError::VaultLocked)
    }

    fn fetch_encrypted_rows(&self) -> Result<Vec<EncryptedEntry>, DatabaseError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, site_name, site_url, site_name_encrypted, site_url_encrypted,
                    username_encrypted, password_encrypted, notes_encrypted,
                    totp_secret_encrypted, aad_version, created_at, updated_at
             FROM passwords",
        )?;

        let rows = stmt.query_map([], |row| {
            Ok(EncryptedEntry {
                id: row.get(0)?,
                site_name: row.get(1)?,
                site_url: row.get(2)?,
                site_name_encrypted: row.get(3)?,
                site_url_encrypted: row.get(4)?,
                username_encrypted: row.get(5)?,
                password_encrypted: row.get(6)?,
                notes_encrypted: row.get(7)?,
                totp_secret_encrypted: row.get(8)?,
                aad_version: row.get(9)?,
                created_at: row.get(10)?,
                updated_at: row.get(11)?,
            })
        })?;

        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn decrypt_row(key: &[u8; KEY_SIZE], e: EncryptedEntry) -> Result<PasswordEntry, DatabaseError> {
        if e.aad_version >= 2 {
            let site_name_ct = e
                .site_name_encrypted
                .as_deref()
                .ok_or(DatabaseError::Crypto(CryptoError::InvalidFormat))?;
            let site_url_ct = e
                .site_url_encrypted
                .as_deref()
                .ok_or(DatabaseError::Crypto(CryptoError::InvalidFormat))?;

            let site_name =
                crypto::decrypt_string_with_aad(key, site_name_ct, &field_aad(e.id, "site_name"))?
                    .to_string();
            let site_url =
                crypto::decrypt_string_with_aad(key, site_url_ct, &field_aad(e.id, "site_url"))?
                    .to_string();
            let username = crypto::decrypt_string_with_aad(
                key,
                &e.username_encrypted,
                &field_aad(e.id, "username"),
            )?
            .to_string();
            let password = crypto::decrypt_string_with_aad(
                key,
                &e.password_encrypted,
                &field_aad(e.id, "password"),
            )?
            .to_string();
            let notes =
                crypto::decrypt_string_with_aad(key, &e.notes_encrypted, &field_aad(e.id, "notes"))?
                    .to_string();

            let totp_secret = match e.totp_secret_encrypted.as_deref() {
                Some(ct) if !ct.is_empty() => Some(
                    crypto::decrypt_string_with_aad(key, ct, &field_aad(e.id, "totp_secret"))?
                        .to_string(),
                ),
                _ => None,
            };

            Ok(PasswordEntry {
                id: e.id,
                site_name,
                site_url,
                username,
                password,
                notes,
                totp_secret,
                created_at: e.created_at,
                updated_at: e.updated_at,
            })
        } else {
            Ok(PasswordEntry {
                id: e.id,
                site_name: e.site_name,
                site_url: e.site_url,
                username: crypto::decrypt_string(key, &e.username_encrypted)?,
                password: crypto::decrypt_string(key, &e.password_encrypted)?,
                notes: crypto::decrypt_string(key, &e.notes_encrypted)?,
                totp_secret: None,
                created_at: e.created_at,
                updated_at: e.updated_at,
            })
        }
    }

    fn normalize_optional_totp(raw: Option<&str>) -> Result<Option<String>, DatabaseError> {
        match raw.map(str::trim) {
            None | Some("") => Ok(None),
            Some(s) => totp::normalize_totp_secret(s)
                .map(Some)
                .map_err(|e| DatabaseError::InvalidTotp(e.to_string())),
        }
    }

    /// Add a new password entry (all fields encrypted and AAD-bound to row ID)
    pub fn add_entry(&mut self, entry: NewPasswordEntry) -> Result<i64, DatabaseError> {
        let key = *self.get_key()?;
        let normalized_totp = Self::normalize_optional_totp(entry.totp_secret.as_deref())?;

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO passwords (site_name, site_url, username_encrypted, password_encrypted, notes_encrypted, aad_version)
             VALUES ('', '', '', '', '', 2)",
            [],
        )?;
        let id = tx.last_insert_rowid();

        let site_name_enc =
            crypto::encrypt_string_with_aad(&key, &entry.site_name, &field_aad(id, "site_name"))?;
        let site_url_enc =
            crypto::encrypt_string_with_aad(&key, &entry.site_url, &field_aad(id, "site_url"))?;
        let username_enc =
            crypto::encrypt_string_with_aad(&key, &entry.username, &field_aad(id, "username"))?;
        let password_enc =
            crypto::encrypt_string_with_aad(&key, &entry.password, &field_aad(id, "password"))?;
        let notes_enc =
            crypto::encrypt_string_with_aad(&key, &entry.notes, &field_aad(id, "notes"))?;
        let totp_enc = match normalized_totp.as_deref() {
            Some(secret) => Some(crypto::encrypt_string_with_aad(
                &key,
                secret,
                &field_aad(id, "totp_secret"),
            )?),
            None => None,
        };

        tx.execute(
            "UPDATE passwords
             SET site_name_encrypted = ?, site_url_encrypted = ?,
                 username_encrypted = ?, password_encrypted = ?, notes_encrypted = ?,
                 totp_secret_encrypted = ?
             WHERE id = ?",
            params![
                site_name_enc,
                site_url_enc,
                username_enc,
                password_enc,
                notes_enc,
                totp_enc,
                id,
            ],
        )?;

        tx.commit()?;
        Ok(id)
    }

    /// Decrypt all readable entries without letting one corrupted row break the vault
    pub fn get_all_entries_resilient(&self) -> Result<(Vec<PasswordEntry>, usize), DatabaseError> {
        let key = self.get_key()?;
        let rows = self.fetch_encrypted_rows()?;

        let mut result = Vec::with_capacity(rows.len());
        let mut corrupted = 0usize;

        for row in rows {
            match Self::decrypt_row(key, row) {
                Ok(entry) => result.push(entry),
                Err(_) => corrupted += 1,
            }
        }

        result.sort_by(|a, b| a.site_name.to_lowercase().cmp(&b.site_name.to_lowercase()));
        Ok((result, corrupted))
    }

    pub fn get_all_entries(&self) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries)
    }

    pub fn get_all_summaries(&self) -> Result<Vec<PasswordEntrySummary>, DatabaseError> {
        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries.iter().map(PasswordEntrySummary::from).collect())
    }

    /// Decrypt a single entry's plaintext password on-demand
    pub fn get_entry_password(&self, id: i64) -> Result<Zeroizing<String>, DatabaseError> {
        let key = self.get_key()?;

        let row: Result<(String, i64), _> = self.conn.query_row(
            "SELECT password_encrypted, aad_version FROM passwords WHERE id = ?",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        );

        let (password_encrypted, aad_version) = match row {
            Ok(v) => v,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Err(DatabaseError::NotFound),
            Err(e) => return Err(DatabaseError::Sqlite(e)),
        };

        if aad_version >= 2 {
            Ok(crypto::decrypt_string_with_aad(
                key,
                &password_encrypted,
                &field_aad(id, "password"),
            )?)
        } else {
            Ok(Zeroizing::new(crypto::decrypt_string(
                key,
                &password_encrypted,
            )?))
        }
    }

    /// Decrypt a single entry's TOTP secret on-demand (for editing)
    pub fn get_entry_totp_secret(&self, id: i64) -> Result<Option<Zeroizing<String>>, DatabaseError> {
        let key = self.get_key()?;
        let row: Result<Option<String>, _> = self.conn.query_row(
            "SELECT totp_secret_encrypted FROM passwords WHERE id = ?",
            params![id],
            |r| r.get(0),
        );

        let ct_opt = match row {
            Ok(v) => v,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Err(DatabaseError::NotFound),
            Err(e) => return Err(DatabaseError::Sqlite(e)),
        };

        match ct_opt.as_deref() {
            Some(ct) if !ct.is_empty() => Ok(Some(crypto::decrypt_string_with_aad(
                key,
                ct,
                &field_aad(id, "totp_secret"),
            )?)),
            _ => Ok(None),
        }
    }

    /// Generate the live 6-digit RFC 6238 TOTP code for an entry
    pub fn get_entry_totp_code(&self, id: i64) -> Result<Option<TotpCode>, DatabaseError> {
        let secret_opt = self.get_entry_totp_secret(id)?;
        match secret_opt {
            Some(secret) => totp::generate_totp_now(&secret)
                .map(Some)
                .map_err(|e| DatabaseError::InvalidTotp(e.to_string())),
            None => Ok(None),
        }
    }

    /// Get password summaries matching a URL (strict exact-host matching)
    pub fn get_summaries_by_url(&self, url: &str) -> Result<Vec<PasswordEntrySummary>, DatabaseError> {
        let page_domain = extract_domain(url);
        if page_domain.is_empty() {
            return Ok(Vec::new());
        }

        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries
            .iter()
            .filter(|entry| domains_match(&page_domain, &extract_domain(&entry.site_url)))
            .map(PasswordEntrySummary::from)
            .collect())
    }

    pub fn get_entries_by_url(&self, url: &str) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let page_domain = extract_domain(url);
        if page_domain.is_empty() {
            return Ok(Vec::new());
        }

        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries
            .into_iter()
            .filter(|entry| domains_match(&page_domain, &extract_domain(&entry.site_url)))
            .collect())
    }

    /// Update a password entry; archives the previous password into encrypted `password_history` when changed
    pub fn update_entry(&mut self, id: i64, entry: NewPasswordEntry) -> Result<(), DatabaseError> {
        let key = *self.get_key()?;
        let normalized_totp = Self::normalize_optional_totp(entry.totp_secret.as_deref())?;

        // Read existing password before overwriting to preserve password history
        let previous_password = self.get_entry_password(id)?;

        let site_name_enc =
            crypto::encrypt_string_with_aad(&key, &entry.site_name, &field_aad(id, "site_name"))?;
        let site_url_enc =
            crypto::encrypt_string_with_aad(&key, &entry.site_url, &field_aad(id, "site_url"))?;
        let username_enc =
            crypto::encrypt_string_with_aad(&key, &entry.username, &field_aad(id, "username"))?;
        let password_enc =
            crypto::encrypt_string_with_aad(&key, &entry.password, &field_aad(id, "password"))?;
        let notes_enc =
            crypto::encrypt_string_with_aad(&key, &entry.notes, &field_aad(id, "notes"))?;
        let totp_enc = match normalized_totp.as_deref() {
            Some(secret) => Some(crypto::encrypt_string_with_aad(
                &key,
                secret,
                &field_aad(id, "totp_secret"),
            )?),
            None => None,
        };

        let tx = self.conn.transaction()?;

        if previous_password.as_str() != entry.password {
            tx.execute(
                "INSERT INTO password_history (entry_id, password_encrypted) VALUES (?, '')",
                params![id],
            )?;
            let hist_id = tx.last_insert_rowid();
            let hist_enc = crypto::encrypt_string_with_aad(
                &key,
                &previous_password,
                &history_aad(id, hist_id),
            )?;
            tx.execute(
                "UPDATE password_history SET password_encrypted = ? WHERE id = ?",
                params![hist_enc, hist_id],
            )?;

            // Prune history to retain only the most recent MAX_HISTORY_PER_ENTRY versions
            tx.execute(
                "DELETE FROM password_history
                 WHERE entry_id = ?
                   AND id NOT IN (
                     SELECT id FROM password_history
                     WHERE entry_id = ?
                     ORDER BY id DESC
                     LIMIT ?
                   )",
                params![id, id, MAX_HISTORY_PER_ENTRY as i64],
            )?;
        }

        let rows_affected = tx.execute(
            "UPDATE passwords
             SET site_name = '', site_url = '',
                 site_name_encrypted = ?, site_url_encrypted = ?,
                 username_encrypted = ?, password_encrypted = ?, notes_encrypted = ?,
                 totp_secret_encrypted = ?, aad_version = 2, updated_at = datetime('now')
             WHERE id = ?",
            params![
                site_name_enc,
                site_url_enc,
                username_enc,
                password_enc,
                notes_enc,
                totp_enc,
                id,
            ],
        )?;

        if rows_affected == 0 {
            return Err(DatabaseError::NotFound);
        }

        tx.commit()?;
        Ok(())
    }

    /// Retrieve encrypted password history (latest 5 previous versions) for an entry
    pub fn get_password_history(
        &self,
        entry_id: i64,
    ) -> Result<Vec<PasswordHistoryItem>, DatabaseError> {
        let key = self.get_key()?;
        let mut stmt = self.conn.prepare(
            "SELECT id, password_encrypted, changed_at
             FROM password_history
             WHERE entry_id = ?
             ORDER BY id DESC",
        )?;

        let rows = stmt.query_map(params![entry_id], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?;

        let mut out = Vec::new();
        for row in rows {
            let (hist_id, ct, changed_at) = row?;
            if let Ok(pw) =
                crypto::decrypt_string_with_aad(key, &ct, &history_aad(entry_id, hist_id))
            {
                out.push(PasswordHistoryItem {
                    id: hist_id,
                    password: pw.to_string(),
                    changed_at,
                });
            }
        }
        Ok(out)
    }

    /// Delete a password entry (cascades password_history; requires unlocked vault)
    pub fn delete_entry(&self, id: i64) -> Result<(), DatabaseError> {
        let _ = self.get_key()?;
        let rows_affected = self
            .conn
            .execute("DELETE FROM passwords WHERE id = ?", params![id])?;

        if rows_affected == 0 {
            return Err(DatabaseError::NotFound);
        }

        Ok(())
    }

    /// Search decrypted entries across site_name, site_url, and username
    pub fn search(&self, query: &str) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let needle = query.trim().to_lowercase();
        let (entries, _) = self.get_all_entries_resilient()?;
        if needle.is_empty() {
            return Ok(entries);
        }

        Ok(entries
            .into_iter()
            .filter(|e| {
                e.site_name.to_lowercase().contains(&needle)
                    || e.site_url.to_lowercase().contains(&needle)
                    || e.username.to_lowercase().contains(&needle)
            })
            .collect())
    }

    /// Run a local Vault Health / Password Hygiene audit (returns zero plaintext secrets)
    pub fn audit_vault_health(&self) -> Result<VaultHealthReport, DatabaseError> {
        let (entries, _) = self.get_all_entries_resilient()?;
        let total_entries = entries.len();
        let mut totp_enabled_count = 0usize;
        let mut weak_entries = Vec::new();
        let mut old_entries = Vec::new();
        let mut by_password: HashMap<&str, Vec<&PasswordEntry>> = HashMap::new();

        let now_days = current_unix_days();

        for entry in &entries {
            if entry
                .totp_secret
                .as_deref()
                .map(|s| !s.is_empty())
                .unwrap_or(false)
            {
                totp_enabled_count += 1;
            }

            let strength = password::evaluate_strength(&entry.password);
            let entropy = password::calculate_entropy(&entry.password);
            if strength == PasswordStrength::Weak || strength == PasswordStrength::Fair {
                weak_entries.push(HealthIssueEntry {
                    id: entry.id,
                    site_name: entry.site_name.clone(),
                    username: entry.username.clone(),
                    detail: format!("{:?} ({:.0} bits)", strength, entropy),
                });
            }

            by_password.entry(entry.password.as_str()).or_default().push(entry);

            if let Some(updated_days) = parse_sqlite_date_to_days(&entry.updated_at) {
                let age = now_days - updated_days;
                if age >= OLD_PASSWORD_DAYS {
                    old_entries.push(HealthIssueEntry {
                        id: entry.id,
                        site_name: entry.site_name.clone(),
                        username: entry.username.clone(),
                        detail: format!("Last updated {} days ago", age),
                    });
                }
            }
        }

        let mut reused_groups: Vec<Vec<HealthIssueEntry>> = Vec::new();
        let mut reused_entry_count = 0usize;
        for group in by_password.values() {
            if group.len() > 1 {
                reused_entry_count += group.len();
                reused_groups.push(
                    group
                        .iter()
                        .map(|e| HealthIssueEntry {
                            id: e.id,
                            site_name: e.site_name.clone(),
                            username: e.username.clone(),
                            detail: format!("Shared across {} accounts", group.len()),
                        })
                        .collect(),
                );
            }
        }

        let score = if total_entries == 0 {
            100
        } else {
            let weak_penalty = ((weak_entries.len() * 40) / total_entries) as u32;
            let reuse_penalty = ((reused_entry_count * 40) / total_entries) as u32;
            let old_penalty = ((old_entries.len() * 20) / total_entries) as u32;
            100u32.saturating_sub(weak_penalty + reuse_penalty + old_penalty)
        };

        Ok(VaultHealthReport {
            total_entries,
            totp_enabled_count,
            score,
            weak_entries,
            reused_groups,
            old_entries,
        })
    }

    /// Export all vault entries (including TOTP secrets) into an encrypted backup string
    pub fn export_encrypted_backup(&self, backup_password: &str) -> Result<String, DatabaseError> {
        let _ = self.get_key()?;
        let (entries, _) = self.get_all_entries_resilient()?;
        let export_items: Vec<NewPasswordEntry> = entries
            .into_iter()
            .map(|e| NewPasswordEntry {
                site_name: e.site_name,
                site_url: e.site_url,
                username: e.username,
                password: e.password,
                notes: e.notes,
                totp_secret: e.totp_secret,
            })
            .collect();

        let payload = Zeroizing::new(
            serde_json::to_vec(&export_items)
                .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?,
        );
        Ok(crypto::encrypt_backup(&payload, backup_password)?)
    }

    /// Import entries from an encrypted backup string, skipping exact duplicates
    pub fn import_encrypted_backup(
        &mut self,
        backup_json: &str,
        backup_password: &str,
    ) -> Result<usize, DatabaseError> {
        let _ = self.get_key()?;
        let decrypted = crypto::decrypt_backup(backup_json, backup_password)?;
        let items: Vec<NewPasswordEntry> = serde_json::from_slice(&decrypted)
            .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;

        let (existing, _) = self.get_all_entries_resilient()?;
        let mut imported = 0usize;

        for item in items {
            let duplicate = existing.iter().any(|e| {
                e.site_name == item.site_name
                    && e.site_url == item.site_url
                    && e.username == item.username
            });
            if !duplicate {
                self.add_entry(item)?;
                imported += 1;
            }
        }

        Ok(imported)
    }
}

fn current_unix_days() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as i64)
        .unwrap_or(0)
}

/// Convert SQLite UTC timestamp `"YYYY-MM-DD..."` into civil days since Unix epoch (Howard Hinnant's algorithm)
fn parse_sqlite_date_to_days(ts: &str) -> Option<i64> {
    let date_part = ts.split_whitespace().next()?;
    let mut parts = date_part.split('-');
    let mut y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    if m <= 2 {
        y -= 1;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146097 + doe - 719468)
}

/// Extract normalized host from a URL (rejects non-HTTP schemes and bare single-label TLDs)
pub fn extract_domain(url: &str) -> String {
    let trimmed = url.trim().to_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }

    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);

    if !trimmed.starts_with("http://")
        && !trimmed.starts_with("https://")
        && without_scheme.contains(':')
        && !without_scheme
            .split(':')
            .nth(1)
            .map(|p| p.chars().take_while(|c| c.is_ascii_digit()).count() > 0)
            .unwrap_or(false)
    {
        return String::new();
    }

    let authority = without_scheme.split(['/', '?', '#']).next().unwrap_or("");
    let host_only = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("");

    let normalized = host_only.strip_prefix("www.").unwrap_or(host_only);

    if normalized != "localhost" && !normalized.contains('.') {
        return String::new();
    }

    normalized.to_string()
}

/// Strict normalized host matching (prevents cross-subdomain credential leakage on shared hosts)
fn domains_match(a: &str, b: &str) -> bool {
    !a.is_empty() && !b.is_empty() && a == b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_db_path(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "securevault_v3_{}_{}.db",
            std::process::id(),
            name
        ));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn test_vault_lifecycle_with_keyfile_and_envelope_rotation() {
        let path = temp_db_path("keyfile_envelope");
        let kf1 = crypto::generate_keyfile();
        let kf2 = crypto::generate_keyfile();

        let mut vault = Vault::open(&path).unwrap();
        assert!(!vault.is_initialized().unwrap());

        vault
            .initialize_with_keyfile("MyMasterPassword123!", Some(kf1.as_bytes()))
            .unwrap();
        assert!(vault.requires_keyfile());

        vault
            .add_entry(NewPasswordEntry {
                site_name: "Bank".to_string(),
                site_url: "https://bank.example.com".to_string(),
                username: "alice".to_string(),
                password: "VaultSecretValue!99".to_string(),
                notes: "".to_string(),
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            })
            .unwrap();

        vault.lock();
        // Missing or wrong keyfile must fail unlock even with right master password
        assert!(vault.unlock("MyMasterPassword123!").is_err());
        assert!(vault
            .unlock_with_keyfile("MyMasterPassword123!", Some(kf2.as_bytes()))
            .is_err());
        // Correct master password + keyfile unlocks
        vault
            .unlock_with_keyfile("MyMasterPassword123!", Some(kf1.as_bytes()))
            .unwrap();

        // Instant O(1) DEK re-wrap rotation to new password + new keyfile
        vault
            .change_master_password_with_keyfile(
                "MyMasterPassword123!",
                Some(kf1.as_bytes()),
                "NewMasterPass456!",
                Some(kf2.as_bytes()),
            )
            .unwrap();
        vault.lock();

        assert!(vault
            .unlock_with_keyfile("MyMasterPassword123!", Some(kf1.as_bytes()))
            .is_err());
        vault
            .unlock_with_keyfile("NewMasterPass456!", Some(kf2.as_bytes()))
            .unwrap();

        let entries = vault.get_all_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].password, "VaultSecretValue!99");
        assert!(vault.get_entry_totp_code(entries[0].id).unwrap().is_some());

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_strict_host_matching_and_metadata_encryption() {
        let path = temp_db_path("strict_domain");

        let mut vault = Vault::open(&path).unwrap();
        vault.initialize("StrongMaster123!").unwrap();

        let id = vault
            .add_entry(NewPasswordEntry {
                site_name: "GitHub".to_string(),
                site_url: "https://www.github.com/login".to_string(),
                username: "user@example.com".to_string(),
                password: "secret123".to_string(),
                notes: "My GitHub account".to_string(),
                totp_secret: None,
            })
            .unwrap();

        let (raw_name, raw_url): (String, String) = vault
            .conn
            .query_row(
                "SELECT site_name, site_url FROM passwords WHERE id = ?",
                params![id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert_eq!(raw_name, "");
        assert_eq!(raw_url, "");

        assert_eq!(
            vault
                .get_entries_by_url("https://github.com/settings")
                .unwrap()
                .len(),
            1
        );
        assert!(vault
            .get_entries_by_url("https://evil.github.com")
            .unwrap()
            .is_empty());
        assert!(vault
            .get_entries_by_url("https://evil-github.com")
            .unwrap()
            .is_empty());
        assert!(vault.get_entries_by_url("com").unwrap().is_empty());
        assert!(vault.get_entries_by_url("about:blank").unwrap().is_empty());

        assert_eq!(vault.get_entry_password(id).unwrap().as_str(), "secret123");

        vault.lock();
        assert!(matches!(
            vault.delete_entry(id),
            Err(DatabaseError::VaultLocked)
        ));

        vault.unlock("StrongMaster123!").unwrap();
        vault.delete_entry(id).unwrap();
        assert!(vault.get_all_entries().unwrap().is_empty());

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_password_history_and_vault_health_audit() {
        let path = temp_db_path("history_health");

        let mut vault = Vault::open(&path).unwrap();
        vault.initialize("StrongMaster123!").unwrap();

        let id1 = vault
            .add_entry(NewPasswordEntry {
                site_name: "SiteA".to_string(),
                site_url: "https://a.example.com".to_string(),
                username: "alice".to_string(),
                password: "reused-weak".to_string(),
                notes: "".to_string(),
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            })
            .unwrap();

        vault
            .add_entry(NewPasswordEntry {
                site_name: "SiteB".to_string(),
                site_url: "https://b.example.com".to_string(),
                username: "alice".to_string(),
                password: "reused-weak".to_string(),
                notes: "".to_string(),
                totp_secret: None,
            })
            .unwrap();

        // Audit must flag reused and weak entries
        let report = vault.audit_vault_health().unwrap();
        assert_eq!(report.total_entries, 2);
        assert_eq!(report.totp_enabled_count, 1);
        assert_eq!(report.reused_groups.len(), 1);
        assert_eq!(report.reused_groups[0].len(), 2);
        assert!(report.score < 100);

        // Updating SiteA password must preserve previous password in history
        vault
            .update_entry(
                id1,
                NewPasswordEntry {
                    site_name: "SiteA".to_string(),
                    site_url: "https://a.example.com".to_string(),
                    username: "alice".to_string(),
                    password: "BrandNewStrong!Password99".to_string(),
                    notes: "".to_string(),
                    totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
                },
            )
            .unwrap();

        let history = vault.get_password_history(id1).unwrap();
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].password, "reused-weak");

        // Configurable auto-lock persists
        assert_eq!(vault.set_auto_lock_secs(900).unwrap(), 900);
        assert_eq!(vault.get_auto_lock_secs(), 900);

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_tampered_row_fails_aad_and_does_not_break_other_entries() {
        let path = temp_db_path("aad_resilience");

        let mut vault = Vault::open(&path).unwrap();
        vault.initialize("StrongMaster123!").unwrap();

        let id1 = vault
            .add_entry(NewPasswordEntry {
                site_name: "Good Site".to_string(),
                site_url: "https://good.example.com".to_string(),
                username: "alice".to_string(),
                password: "good-password".to_string(),
                notes: "".to_string(),
                totp_secret: None,
            })
            .unwrap();
        let id2 = vault
            .add_entry(NewPasswordEntry {
                site_name: "Tampered Site".to_string(),
                site_url: "https://tampered.example.com".to_string(),
                username: "bob".to_string(),
                password: "bob-password".to_string(),
                notes: "".to_string(),
                totp_secret: None,
            })
            .unwrap();

        vault
            .conn
            .execute(
                "UPDATE passwords SET username_encrypted = password_encrypted WHERE id = ?",
                params![id2],
            )
            .unwrap();

        let (entries, corrupted) = vault.get_all_entries_resilient().unwrap();
        assert_eq!(corrupted, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, id1);
        assert_eq!(entries[0].password, "good-password");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_encrypted_backup_preserves_totp() {
        let path1 = temp_db_path("backup_src");
        let path2 = temp_db_path("backup_dst");

        let mut vault = Vault::open(&path1).unwrap();
        vault.initialize("OldMaster123!").unwrap();
        vault
            .add_entry(NewPasswordEntry {
                site_name: "Example".to_string(),
                site_url: "https://example.com".to_string(),
                username: "alice".to_string(),
                password: "super-secret-value".to_string(),
                notes: "note".to_string(),
                totp_secret: Some("JBSWY3DPEHPK3PXP".to_string()),
            })
            .unwrap();

        let backup = vault.export_encrypted_backup("ExportSecret789!").unwrap();

        let mut vault2 = Vault::open(&path2).unwrap();
        vault2.initialize("SecondVaultPass!").unwrap();
        let imported = vault2
            .import_encrypted_backup(&backup, "ExportSecret789!")
            .unwrap();
        assert_eq!(imported, 1);
        assert_eq!(
            vault2
                .import_encrypted_backup(&backup, "ExportSecret789!")
                .unwrap(),
            0
        );

        let entries = vault2.get_all_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].totp_secret.as_deref(), Some("JBSWY3DPEHPK3PXP"));

        fs::remove_file(&path1).ok();
        fs::remove_file(&path2).ok();
    }
}
