//! Database module for SecureVault
//! Handles encrypted SQLite storage of password entries with:
//! - Owner-only file permissions (0600 on Unix)
//! - WAL mode, synchronous=FULL, and secure_delete=ON
//! - Stored Argon2id KDF parameters for forward-compatible upgrades
//! - Full field encryption (including site_name & site_url) with per-(row_id, field) AES-GCM AAD
//! - Strict exact-host domain matching (no cross-subdomain leakage)
//! - Resilient decryption (one corrupted row never locks out the rest of the vault)
//! - Portable encrypted backup export and import

use crate::crypto::{self, CryptoError, KdfParams, KEY_SIZE, SALT_SIZE};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Error, Debug)]
pub enum DatabaseError {
    #[error("Database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("Crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("Vault is locked")]
    VaultLocked,
    #[error("Invalid master password")]
    InvalidPassword,
    #[error("Entry not found")]
    NotFound,
}

/// Full decrypted password entry (internal / explicit secret retrieval only)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEntry {
    pub id: i64,
    pub site_name: String,
    pub site_url: String,
    pub username: String,
    #[serde(skip_serializing)]
    pub password: String,
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Decrypted metadata summary WITHOUT the raw password (safe for list views & popup)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEntrySummary {
    pub id: i64,
    pub site_name: String,
    pub site_url: String,
    pub username: String,
    pub notes: String,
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
    aad_version: i64,
    created_at: String,
    updated_at: String,
}

fn field_aad(id: i64, field: &str) -> Vec<u8> {
    format!("sv:v2:entry:{}:{}", id, field).into_bytes()
}

fn verification_aad() -> &'static [u8] {
    b"sv:v2:verification"
}

/// The secure vault database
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
                aad_version INTEGER NOT NULL DEFAULT 2,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            ",
        )?;

        // Forward-migrate older v1 tables that lacked encrypted metadata / aad_version columns
        Self::ensure_v2_columns(&conn)?;

        Ok(Self {
            conn,
            encryption_key: None,
        })
    }

    fn ensure_v2_columns(conn: &Connection) -> Result<(), DatabaseError> {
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

    /// Check if the vault has been initialized (has a master password set)
    pub fn is_initialized(&self) -> Result<bool, DatabaseError> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM vault_config WHERE key = 'salt'",
            [],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Initialize the vault with a new master password
    pub fn initialize(&mut self, master_password: &str) -> Result<(), DatabaseError> {
        if self.is_initialized()? {
            return Err(DatabaseError::Crypto(CryptoError::InvalidFormat));
        }

        let salt = crypto::generate_salt();
        let kdf = KdfParams::default();
        let kdf_bytes = serde_json::to_vec(&kdf).map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;
        let key = crypto::derive_key_with_params(master_password, &salt, &kdf)?;
        let verification_token =
            crypto::encrypt_string_with_aad(&key, "SECUREVAULT_VERIFIED", verification_aad())?;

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
            "INSERT INTO vault_config (key, value) VALUES ('verification', ?)",
            params![verification_token.as_bytes()],
        )?;
        tx.commit()?;

        self.encryption_key = Some(key);
        Ok(())
    }

    fn verify_and_derive_key(
        &self,
        master_password: &str,
    ) -> Result<Zeroizing<[u8; KEY_SIZE]>, DatabaseError> {
        let salt: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'salt'",
            [],
            |row| row.get(0),
        )?;

        if salt.len() != SALT_SIZE {
            return Err(DatabaseError::Crypto(CryptoError::InvalidFormat));
        }

        let kdf = self.read_kdf_params();
        let key = crypto::derive_key_with_params(master_password, &salt, &kdf)?;

        let verification: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'verification'",
            [],
            |row| row.get(0),
        )?;

        let verification_str = String::from_utf8(verification)
            .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;

        // Try v2 AAD verification first, fall back to legacy v1 (empty AAD) verification
        let verified_v2 = crypto::decrypt_string_with_aad(&key, &verification_str, verification_aad())
            .map(|s| s.as_str() == "SECUREVAULT_VERIFIED")
            .unwrap_or(false);

        let verified_v1 = if !verified_v2 {
            crypto::decrypt_string(&key, &verification_str)
                .map(|s| s == "SECUREVAULT_VERIFIED")
                .unwrap_or(false)
        } else {
            false
        };

        if verified_v2 || verified_v1 {
            Ok(key)
        } else {
            Err(DatabaseError::InvalidPassword)
        }
    }

    /// Unlock the vault with the master password and automatically upgrade legacy v1 rows to v2 AAD encryption
    pub fn unlock(&mut self, master_password: &str) -> Result<(), DatabaseError> {
        let key = self.verify_and_derive_key(master_password)?;
        self.encryption_key = Some(key);

        // Transparently upgrade any legacy plaintext-metadata / no-AAD rows to v2
        let _ = self.migrate_legacy_rows_to_v2();
        Ok(())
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
            let site_name_enc =
                crypto::encrypt_string_with_aad(&key, &entry.site_name, &field_aad(entry.id, "site_name"))?;
            let site_url_enc =
                crypto::encrypt_string_with_aad(&key, &entry.site_url, &field_aad(entry.id, "site_url"))?;
            let username_enc =
                crypto::encrypt_string_with_aad(&key, &entry.username, &field_aad(entry.id, "username"))?;
            let password_enc =
                crypto::encrypt_string_with_aad(&key, &entry.password, &field_aad(entry.id, "password"))?;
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

    /// Change the master password by verifying the current password and
    /// atomically re-encrypting every entry under a fresh Argon2id salt/key.
    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), DatabaseError> {
        let current_key = self.verify_and_derive_key(current_password)?;
        self.encryption_key = Some(current_key);

        let (entries, _) = self.get_all_entries_resilient()?;

        let new_salt = crypto::generate_salt();
        let new_kdf = KdfParams::default();
        let new_kdf_bytes = serde_json::to_vec(&new_kdf)
            .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;
        let new_key = crypto::derive_key_with_params(new_password, &new_salt, &new_kdf)?;
        let new_verification =
            crypto::encrypt_string_with_aad(&new_key, "SECUREVAULT_VERIFIED", verification_aad())?;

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
            "INSERT OR REPLACE INTO vault_config (key, value) VALUES ('verification', ?)",
            params![new_verification.as_bytes()],
        )?;

        for entry in &entries {
            let site_name_enc = crypto::encrypt_string_with_aad(
                &new_key,
                &entry.site_name,
                &field_aad(entry.id, "site_name"),
            )?;
            let site_url_enc = crypto::encrypt_string_with_aad(
                &new_key,
                &entry.site_url,
                &field_aad(entry.id, "site_url"),
            )?;
            let username_enc = crypto::encrypt_string_with_aad(
                &new_key,
                &entry.username,
                &field_aad(entry.id, "username"),
            )?;
            let password_enc = crypto::encrypt_string_with_aad(
                &new_key,
                &entry.password,
                &field_aad(entry.id, "password"),
            )?;
            let notes_enc = crypto::encrypt_string_with_aad(
                &new_key,
                &entry.notes,
                &field_aad(entry.id, "notes"),
            )?;

            tx.execute(
                "UPDATE passwords
                 SET site_name = '', site_url = '',
                     site_name_encrypted = ?, site_url_encrypted = ?,
                     username_encrypted = ?, password_encrypted = ?, notes_encrypted = ?,
                     aad_version = 2, updated_at = datetime('now')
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
        self.encryption_key = Some(new_key);
        Ok(())
    }

    /// Lock the vault (clear encryption key from memory via Zeroizing drop)
    pub fn lock(&mut self) {
        self.encryption_key = None;
    }

    /// Check if vault is unlocked
    pub fn is_unlocked(&self) -> bool {
        self.encryption_key.is_some()
    }

    /// Get the encryption key or return an error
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
                    aad_version, created_at, updated_at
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
                aad_version: row.get(8)?,
                created_at: row.get(9)?,
                updated_at: row.get(10)?,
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

            Ok(PasswordEntry {
                id: e.id,
                site_name,
                site_url,
                username,
                password,
                notes,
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
                created_at: e.created_at,
                updated_at: e.updated_at,
            })
        }
    }

    /// Add a new password entry (all sensitive & metadata fields encrypted and AAD-bound to row ID)
    pub fn add_entry(&mut self, entry: NewPasswordEntry) -> Result<i64, DatabaseError> {
        let key = *self.get_key()?;
        let tx = self.conn.transaction()?;

        // Insert placeholder row to allocate row ID for AAD binding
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

        tx.execute(
            "UPDATE passwords
             SET site_name_encrypted = ?, site_url_encrypted = ?,
                 username_encrypted = ?, password_encrypted = ?, notes_encrypted = ?
             WHERE id = ?",
            params![
                site_name_enc,
                site_url_enc,
                username_enc,
                password_enc,
                notes_enc,
                id,
            ],
        )?;

        tx.commit()?;
        Ok(id)
    }

    /// Decrypt all readable entries without letting one corrupted row break the entire vault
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

    /// Get all decrypted password entries
    pub fn get_all_entries(&self) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries)
    }

    /// Get password summaries WITHOUT plaintext passwords (safe for UI list & extension popup)
    pub fn get_all_summaries(&self) -> Result<Vec<PasswordEntrySummary>, DatabaseError> {
        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries.iter().map(PasswordEntrySummary::from).collect())
    }

    /// Decrypt a single entry's password on-demand by ID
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

    /// Get password summaries matching a URL using strict exact-host matching (no cross-subdomain leakage)
    pub fn get_summaries_by_url(&self, url: &str) -> Result<Vec<PasswordEntrySummary>, DatabaseError> {
        let page_domain = extract_domain(url);
        if page_domain.is_empty() {
            return Ok(Vec::new());
        }

        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries
            .iter()
            .filter(|entry| {
                let entry_domain = extract_domain(&entry.site_url);
                domains_match(&page_domain, &entry_domain)
            })
            .map(PasswordEntrySummary::from)
            .collect())
    }

    /// Get full password entries matching a URL using strict exact-host matching
    pub fn get_entries_by_url(&self, url: &str) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let page_domain = extract_domain(url);
        if page_domain.is_empty() {
            return Ok(Vec::new());
        }

        let (entries, _) = self.get_all_entries_resilient()?;
        Ok(entries
            .into_iter()
            .filter(|entry| {
                let entry_domain = extract_domain(&entry.site_url);
                domains_match(&page_domain, &entry_domain)
            })
            .collect())
    }

    /// Update a password entry (re-encrypts all fields with row-bound AAD)
    pub fn update_entry(&self, id: i64, entry: NewPasswordEntry) -> Result<(), DatabaseError> {
        let key = self.get_key()?;

        let site_name_enc =
            crypto::encrypt_string_with_aad(key, &entry.site_name, &field_aad(id, "site_name"))?;
        let site_url_enc =
            crypto::encrypt_string_with_aad(key, &entry.site_url, &field_aad(id, "site_url"))?;
        let username_enc =
            crypto::encrypt_string_with_aad(key, &entry.username, &field_aad(id, "username"))?;
        let password_enc =
            crypto::encrypt_string_with_aad(key, &entry.password, &field_aad(id, "password"))?;
        let notes_enc =
            crypto::encrypt_string_with_aad(key, &entry.notes, &field_aad(id, "notes"))?;

        let rows_affected = self.conn.execute(
            "UPDATE passwords
             SET site_name = '', site_url = '',
                 site_name_encrypted = ?, site_url_encrypted = ?,
                 username_encrypted = ?, password_encrypted = ?, notes_encrypted = ?,
                 aad_version = 2, updated_at = datetime('now')
             WHERE id = ?",
            params![
                site_name_enc,
                site_url_enc,
                username_enc,
                password_enc,
                notes_enc,
                id,
            ],
        )?;

        if rows_affected == 0 {
            return Err(DatabaseError::NotFound);
        }

        Ok(())
    }

    /// Delete a password entry (requires unlocked vault)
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

    /// Search decrypted entries across site_name, site_url, and username (safe from SQL LIKE wildcards)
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

    /// Export all vault entries into a portable Argon2id + AES-256-GCM encrypted backup string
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

    // Reject non-http schemes like about:, chrome:, javascript:, data:, file:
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

    // Reject bare single-label tokens like "com" (except localhost)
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
            "securevault_v2_{}_{}.db",
            std::process::id(),
            name
        ));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn test_vault_lifecycle() {
        let path = temp_db_path("lifecycle");

        let mut vault = Vault::open(&path).unwrap();
        assert!(!vault.is_initialized().unwrap());

        vault.initialize("MyMasterPassword123!").unwrap();
        assert!(vault.is_initialized().unwrap());
        assert!(vault.is_unlocked());

        vault.lock();
        assert!(!vault.is_unlocked());

        assert!(vault.unlock("wrong_password").is_err());

        vault.unlock("MyMasterPassword123!").unwrap();
        assert!(vault.is_unlocked());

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
            })
            .unwrap();

        // Plaintext site_name / site_url columns in SQLite must be empty (metadata encrypted at rest)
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

        // Exact host match (ignoring www.) succeeds
        assert_eq!(vault.get_entries_by_url("https://github.com/settings").unwrap().len(), 1);
        // Cross-subdomain & spoofed hosts must NOT match
        assert!(vault.get_entries_by_url("https://evil.github.com").unwrap().is_empty());
        assert!(vault.get_entries_by_url("https://evil-github.com").unwrap().is_empty());
        assert!(vault.get_entries_by_url("com").unwrap().is_empty());
        assert!(vault.get_entries_by_url("about:blank").unwrap().is_empty());

        // On-demand single-secret retrieval works
        assert_eq!(vault.get_entry_password(id).unwrap().as_str(), "secret123");

        // Locked vault rejects delete_entry
        vault.lock();
        assert!(matches!(vault.delete_entry(id), Err(DatabaseError::VaultLocked)));

        vault.unlock("StrongMaster123!").unwrap();
        vault.delete_entry(id).unwrap();
        assert!(vault.get_all_entries().unwrap().is_empty());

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
            })
            .unwrap();
        let id2 = vault
            .add_entry(NewPasswordEntry {
                site_name: "Tampered Site".to_string(),
                site_url: "https://tampered.example.com".to_string(),
                username: "bob".to_string(),
                password: "bob-password".to_string(),
                notes: "".to_string(),
            })
            .unwrap();

        // Simulate DB tampering: swap password_encrypted into username_encrypted on row 2
        vault
            .conn
            .execute(
                "UPDATE passwords SET username_encrypted = password_encrypted WHERE id = ?",
                params![id2],
            )
            .unwrap();

        // Row 2 fails AAD authentication, but Row 1 remains readable!
        let (entries, corrupted) = vault.get_all_entries_resilient().unwrap();
        assert_eq!(corrupted, 1);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, id1);
        assert_eq!(entries[0].password, "good-password");

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_change_master_password_and_encrypted_backup() {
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
            })
            .unwrap();

        assert!(matches!(
            vault.change_master_password("WrongOld", "NewMaster456!"),
            Err(DatabaseError::InvalidPassword)
        ));

        vault.change_master_password("OldMaster123!", "NewMaster456!").unwrap();
        vault.lock();
        assert!(vault.unlock("OldMaster123!").is_err());
        vault.unlock("NewMaster456!").unwrap();

        // Export encrypted backup and import into a brand-new vault
        let backup = vault.export_encrypted_backup("ExportSecret789!").unwrap();

        let mut vault2 = Vault::open(&path2).unwrap();
        vault2.initialize("SecondVaultPass!").unwrap();
        let imported = vault2
            .import_encrypted_backup(&backup, "ExportSecret789!")
            .unwrap();
        assert_eq!(imported, 1);

        // Re-importing same backup skips duplicates
        let imported_again = vault2
            .import_encrypted_backup(&backup, "ExportSecret789!")
            .unwrap();
        assert_eq!(imported_again, 0);

        let entries = vault2.get_all_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].password, "super-secret-value");

        fs::remove_file(&path1).ok();
        fs::remove_file(&path2).ok();
    }
}
