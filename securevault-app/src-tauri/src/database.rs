//! Database module for SecureVault
//! Handles encrypted SQLite storage of password entries

use crate::crypto::{self, CryptoError, KEY_SIZE, SALT_SIZE};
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

/// A password entry stored in the vault
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PasswordEntry {
    pub id: i64,
    pub site_name: String,
    pub site_url: String,
    pub username: String,
    #[serde(skip_serializing)]
    pub password: String, // Decrypted password (never serialized)
    pub notes: String,
    pub created_at: String,
    pub updated_at: String,
}

/// A new password entry to be created
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NewPasswordEntry {
    pub site_name: String,
    pub site_url: String,
    pub username: String,
    pub password: String,
    pub notes: String,
}

/// Encrypted password entry for storage
#[derive(Debug)]
struct EncryptedEntry {
    id: i64,
    site_name: String,
    site_url: String,
    username_encrypted: String,
    password_encrypted: String,
    notes_encrypted: String,
    created_at: String,
    updated_at: String,
}

/// The secure vault database
pub struct Vault {
    conn: Connection,
    encryption_key: Option<Zeroizing<[u8; KEY_SIZE]>>,
}

impl Vault {
    /// Create or open a vault at the specified path
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self, DatabaseError> {
        let conn = Connection::open(path)?;
        
        // Create tables if they don't exist
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS vault_config (
                key TEXT PRIMARY KEY,
                value BLOB NOT NULL
            );
            
            CREATE TABLE IF NOT EXISTS passwords (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                site_name TEXT NOT NULL,
                site_url TEXT NOT NULL,
                username_encrypted TEXT NOT NULL,
                password_encrypted TEXT NOT NULL,
                notes_encrypted TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                updated_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            
            CREATE INDEX IF NOT EXISTS idx_site_name ON passwords(site_name);
            CREATE INDEX IF NOT EXISTS idx_site_url ON passwords(site_url);
            ",
        )?;

        Ok(Self {
            conn,
            encryption_key: None,
        })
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

        // Generate and store salt
        let salt = crypto::generate_salt();
        self.conn.execute(
            "INSERT INTO vault_config (key, value) VALUES ('salt', ?)",
            params![salt.as_slice()],
        )?;

        // Derive encryption key
        let key = crypto::derive_key(master_password, &salt)?;

        // Store a verification token (encrypted known value)
        let verification_token = crypto::encrypt_string(&key, "SECUREVAULT_VERIFIED")?;
        self.conn.execute(
            "INSERT INTO vault_config (key, value) VALUES ('verification', ?)",
            params![verification_token.as_bytes()],
        )?;

        self.encryption_key = Some(key);
        Ok(())
    }

    /// Unlock the vault with the master password
    pub fn unlock(&mut self, master_password: &str) -> Result<(), DatabaseError> {
        // Get salt
        let salt: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'salt'",
            [],
            |row| row.get(0),
        )?;

        if salt.len() != SALT_SIZE {
            return Err(DatabaseError::Crypto(CryptoError::InvalidFormat));
        }

        // Derive key
        let key = crypto::derive_key(master_password, &salt)?;

        // Verify password by decrypting verification token
        let verification: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'verification'",
            [],
            |row| row.get(0),
        )?;

        let verification_str = String::from_utf8(verification)
            .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;

        match crypto::decrypt_string(&key, &verification_str) {
            Ok(decrypted) if decrypted == "SECUREVAULT_VERIFIED" => {
                self.encryption_key = Some(key);
                Ok(())
            }
            _ => Err(DatabaseError::InvalidPassword),
        }
    }

    /// Change the master password by verifying the current password and
    /// atomically re-encrypting every entry under a fresh Argon2id salt/key.
    pub fn change_master_password(
        &mut self,
        current_password: &str,
        new_password: &str,
    ) -> Result<(), DatabaseError> {
        // Verify current master password explicitly
        let current_salt: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'salt'",
            [],
            |row| row.get(0),
        )?;
        if current_salt.len() != SALT_SIZE {
            return Err(DatabaseError::Crypto(CryptoError::InvalidFormat));
        }

        let current_key = crypto::derive_key(current_password, &current_salt)?;
        let verification: Vec<u8> = self.conn.query_row(
            "SELECT value FROM vault_config WHERE key = 'verification'",
            [],
            |row| row.get(0),
        )?;
        let verification_str = String::from_utf8(verification)
            .map_err(|_| DatabaseError::Crypto(CryptoError::InvalidFormat))?;

        match crypto::decrypt_string(&current_key, &verification_str) {
            Ok(decrypted) if decrypted == "SECUREVAULT_VERIFIED" => {}
            _ => return Err(DatabaseError::InvalidPassword),
        }

        // Temporarily ensure unlocked with verified key to read all entries
        self.encryption_key = Some(current_key);
        let entries = self.get_all_entries()?;

        // Derive fresh salt, key, and verification token
        let new_salt = crypto::generate_salt();
        let new_key = crypto::derive_key(new_password, &new_salt)?;
        let new_verification = crypto::encrypt_string(&new_key, "SECUREVAULT_VERIFIED")?;

        // Re-encrypt all entries atomically inside a transaction
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE vault_config SET value = ? WHERE key = 'salt'",
            params![new_salt.as_slice()],
        )?;
        tx.execute(
            "UPDATE vault_config SET value = ? WHERE key = 'verification'",
            params![new_verification.as_bytes()],
        )?;

        for entry in &entries {
            let username_enc = crypto::encrypt_string(&new_key, &entry.username)?;
            let password_enc = crypto::encrypt_string(&new_key, &entry.password)?;
            let notes_enc = crypto::encrypt_string(&new_key, &entry.notes)?;
            tx.execute(
                "UPDATE passwords
                 SET username_encrypted = ?, password_encrypted = ?, notes_encrypted = ?, updated_at = datetime('now')
                 WHERE id = ?",
                params![username_enc, password_enc, notes_enc, entry.id],
            )?;
        }

        tx.commit()?;
        self.encryption_key = Some(new_key);
        Ok(())
    }

    /// Lock the vault (clear encryption key from memory)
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

    /// Add a new password entry
    pub fn add_entry(&self, entry: NewPasswordEntry) -> Result<i64, DatabaseError> {
        let key = self.get_key()?;

        let username_encrypted = crypto::encrypt_string(key, &entry.username)?;
        let password_encrypted = crypto::encrypt_string(key, &entry.password)?;
        let notes_encrypted = crypto::encrypt_string(key, &entry.notes)?;

        self.conn.execute(
            "INSERT INTO passwords (site_name, site_url, username_encrypted, password_encrypted, notes_encrypted)
             VALUES (?, ?, ?, ?, ?)",
            params![
                entry.site_name,
                entry.site_url,
                username_encrypted,
                password_encrypted,
                notes_encrypted,
            ],
        )?;

        Ok(self.conn.last_insert_rowid())
    }

    /// Get all password entries (decrypted)
    pub fn get_all_entries(&self) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let key = self.get_key()?;

        let mut stmt = self.conn.prepare(
            "SELECT id, site_name, site_url, username_encrypted, password_encrypted, 
                    notes_encrypted, created_at, updated_at 
             FROM passwords ORDER BY site_name",
        )?;

        let entries = stmt.query_map([], |row| {
            Ok(EncryptedEntry {
                id: row.get(0)?,
                site_name: row.get(1)?,
                site_url: row.get(2)?,
                username_encrypted: row.get(3)?,
                password_encrypted: row.get(4)?,
                notes_encrypted: row.get(5)?,
                created_at: row.get(6)?,
                updated_at: row.get(7)?,
            })
        })?;

        let mut result = Vec::new();
        for entry in entries {
            let e = entry?;
            result.push(PasswordEntry {
                id: e.id,
                site_name: e.site_name,
                site_url: e.site_url,
                username: crypto::decrypt_string(key, &e.username_encrypted)?,
                password: crypto::decrypt_string(key, &e.password_encrypted)?,
                notes: crypto::decrypt_string(key, &e.notes_encrypted)?,
                created_at: e.created_at,
                updated_at: e.updated_at,
            });
        }

        Ok(result)
    }

    /// Get password entries matching a URL
    pub fn get_entries_by_url(&self, url: &str) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let key = self.get_key()?;

        // Extract normalized domain from URL for matching
        let domain = extract_domain(url);
        if domain.is_empty() {
            return Ok(Vec::new());
        }

        let mut stmt = self.conn.prepare(
            "SELECT id, site_name, site_url, username_encrypted, password_encrypted, 
                    notes_encrypted, created_at, updated_at 
             FROM passwords 
             WHERE LOWER(site_url) LIKE ?",
        )?;

        let pattern = format!("%{}%", domain);
        let entries = stmt.query_map([pattern], |row| {
            Ok(EncryptedEntry {
                id: row.get(0)?,
                site_name: row.get(1)?,
                site_url: row.get(2)?,
                username_encrypted: row.get(3)?,
                password_encrypted: row.get(4)?,
                notes_encrypted: row.get(5)?,
                created_at: row.get(6)?,
                updated_at: row.get(7)?,
            })
        })?;

        let mut result = Vec::new();
        for entry in entries {
            let e = entry?;
            let entry_domain = extract_domain(&e.site_url);
            if !domains_match(&domain, &entry_domain) {
                continue;
            }
            result.push(PasswordEntry {
                id: e.id,
                site_name: e.site_name,
                site_url: e.site_url,
                username: crypto::decrypt_string(key, &e.username_encrypted)?,
                password: crypto::decrypt_string(key, &e.password_encrypted)?,
                notes: crypto::decrypt_string(key, &e.notes_encrypted)?,
                created_at: e.created_at,
                updated_at: e.updated_at,
            });
        }

        Ok(result)
    }

    /// Update a password entry
    pub fn update_entry(&self, id: i64, entry: NewPasswordEntry) -> Result<(), DatabaseError> {
        let key = self.get_key()?;

        let username_encrypted = crypto::encrypt_string(key, &entry.username)?;
        let password_encrypted = crypto::encrypt_string(key, &entry.password)?;
        let notes_encrypted = crypto::encrypt_string(key, &entry.notes)?;

        let rows_affected = self.conn.execute(
            "UPDATE passwords 
             SET site_name = ?, site_url = ?, username_encrypted = ?, 
                 password_encrypted = ?, notes_encrypted = ?, updated_at = datetime('now')
             WHERE id = ?",
            params![
                entry.site_name,
                entry.site_url,
                username_encrypted,
                password_encrypted,
                notes_encrypted,
                id,
            ],
        )?;

        if rows_affected == 0 {
            return Err(DatabaseError::NotFound);
        }

        Ok(())
    }

    /// Delete a password entry
    pub fn delete_entry(&self, id: i64) -> Result<(), DatabaseError> {
        let _ = self.get_key()?;
        let rows_affected = self.conn.execute("DELETE FROM passwords WHERE id = ?", params![id])?;

        if rows_affected == 0 {
            return Err(DatabaseError::NotFound);
        }

        Ok(())
    }

    /// Search entries by site name
    pub fn search(&self, query: &str) -> Result<Vec<PasswordEntry>, DatabaseError> {
        let key = self.get_key()?;

        let mut stmt = self.conn.prepare(
            "SELECT id, site_name, site_url, username_encrypted, password_encrypted, 
                    notes_encrypted, created_at, updated_at 
             FROM passwords 
             WHERE site_name LIKE ? OR site_url LIKE ?
             ORDER BY site_name",
        )?;

        let pattern = format!("%{}%", query);
        let entries = stmt.query_map([&pattern, &pattern], |row| {
            Ok(EncryptedEntry {
                id: row.get(0)?,
                site_name: row.get(1)?,
                site_url: row.get(2)?,
                username_encrypted: row.get(3)?,
                password_encrypted: row.get(4)?,
                notes_encrypted: row.get(5)?,
                created_at: row.get(6)?,
                updated_at: row.get(7)?,
            })
        })?;

        let mut result = Vec::new();
        for entry in entries {
            let e = entry?;
            result.push(PasswordEntry {
                id: e.id,
                site_name: e.site_name,
                site_url: e.site_url,
                username: crypto::decrypt_string(key, &e.username_encrypted)?,
                password: crypto::decrypt_string(key, &e.password_encrypted)?,
                notes: crypto::decrypt_string(key, &e.notes_encrypted)?,
                created_at: e.created_at,
                updated_at: e.updated_at,
            });
        }

        Ok(result)
    }
}

/// Extract normalized host/domain from a URL
fn extract_domain(url: &str) -> String {
    let trimmed = url.trim().to_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(&trimmed);

    // Reject non-http schemes like about:, chrome:, javascript:, data:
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

    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_only = authority
        .rsplit('@')
        .next()
        .unwrap_or(authority)
        .split(':')
        .next()
        .unwrap_or("");

    host_only.strip_prefix("www.").unwrap_or(host_only).to_string()
}

/// Match domains strictly on exact host or subdomain boundary
fn domains_match(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    a == b
        || a.ends_with(&format!(".{}", b))
        || b.ends_with(&format!(".{}", a))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_db_path(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!("securevault_{}_{}.db", std::process::id(), name));
        let _ = fs::remove_file(&path);
        path
    }

    #[test]
    fn test_vault_lifecycle() {
        let path = temp_db_path("lifecycle");

        let mut vault = Vault::open(&path).unwrap();
        assert!(!vault.is_initialized().unwrap());

        // Initialize with master password
        vault.initialize("MyMasterPassword123!").unwrap();
        assert!(vault.is_initialized().unwrap());
        assert!(vault.is_unlocked());

        // Lock and unlock
        vault.lock();
        assert!(!vault.is_unlocked());

        // Wrong password should fail
        assert!(vault.unlock("wrong_password").is_err());

        // Correct password should work
        vault.unlock("MyMasterPassword123!").unwrap();
        assert!(vault.is_unlocked());

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_password_entries_and_domain_matching() {
        let path = temp_db_path("entries");

        let mut vault = Vault::open(&path).unwrap();
        vault.initialize("master").unwrap();

        // Add entries
        let id = vault
            .add_entry(NewPasswordEntry {
                site_name: "GitHub".to_string(),
                site_url: "https://github.com/login".to_string(),
                username: "user@example.com".to_string(),
                password: "secret123".to_string(),
                notes: "My GitHub account".to_string(),
            })
            .unwrap();

        vault
            .add_entry(NewPasswordEntry {
                site_name: "Spoof".to_string(),
                site_url: "https://evil-github.com".to_string(),
                username: "attacker".to_string(),
                password: "nope".to_string(),
                notes: "".to_string(),
            })
            .unwrap();

        // Retrieve entries
        let entries = vault.get_all_entries().unwrap();
        assert_eq!(entries.len(), 2);

        // Domain matching must match exact & subdomain, reject spoofed suffix & empty URL
        let results = vault.get_entries_by_url("https://gist.github.com/").unwrap();
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].site_name, "GitHub");

        assert!(vault.get_entries_by_url("").unwrap().is_empty());
        assert!(vault.get_entries_by_url("about:blank").unwrap().is_empty());

        // Locked vault must reject delete_entry
        vault.lock();
        assert!(matches!(vault.delete_entry(id), Err(DatabaseError::VaultLocked)));

        vault.unlock("master").unwrap();
        vault.delete_entry(id).unwrap();
        assert_eq!(vault.get_all_entries().unwrap().len(), 1);

        fs::remove_file(&path).ok();
    }

    #[test]
    fn test_change_master_password() {
        let path = temp_db_path("change_pw");

        let mut vault = Vault::open(&path).unwrap();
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

        // Wrong current password fails
        assert!(matches!(
            vault.change_master_password("WrongOld", "NewMaster456!"),
            Err(DatabaseError::InvalidPassword)
        ));

        // Correct current password re-encrypts everything
        vault.change_master_password("OldMaster123!", "NewMaster456!").unwrap();
        vault.lock();

        assert!(vault.unlock("OldMaster123!").is_err());
        vault.unlock("NewMaster456!").unwrap();
        let entries = vault.get_all_entries().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].password, "super-secret-value");

        fs::remove_file(&path).ok();
    }
}
