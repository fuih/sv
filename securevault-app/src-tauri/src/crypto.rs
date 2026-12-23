//! Cryptographic utilities for SecureVault
//! Implements Argon2id key derivation and AES-256-GCM authenticated encryption (with AAD)

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng, Payload},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Size constants
pub const SALT_SIZE: usize = 32;
pub const NONCE_SIZE: usize = 12;
pub const KEY_SIZE: usize = 32;
pub const KEYFILE_SIZE: usize = 64;

/// Default Argon2id parameters (memory-hard for brute-force resistance)
pub const DEFAULT_ARGON2_MEMORY_KB: u32 = 65536; // 64 MiB
pub const DEFAULT_ARGON2_ITERATIONS: u32 = 4;
pub const DEFAULT_ARGON2_PARALLELISM: u32 = 4;

/// AAD domain separators
const BACKUP_AAD: &[u8] = b"SECUREVAULT_BACKUP_V1";
const DEK_WRAP_AAD: &[u8] = b"sv:v3:dek";

/// Serializable Argon2id parameters stored in vault metadata for forward-compatible upgrades
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kb: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kb: DEFAULT_ARGON2_MEMORY_KB,
            iterations: DEFAULT_ARGON2_ITERATIONS,
            parallelism: DEFAULT_ARGON2_PARALLELISM,
        }
    }
}

/// Encrypted portable backup envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackup {
    pub version: u32,
    pub kdf: KdfParams,
    pub salt_b64: String,
    pub ciphertext_b64: String,
}

#[derive(Error, Debug)]
pub enum CryptoError {
    #[error("Key derivation failed: {0}")]
    KeyDerivation(String),
    #[error("Encryption failed: {0}")]
    Encryption(String),
    #[error("Decryption failed: {0}")]
    Decryption(String),
    #[error("Invalid data format")]
    InvalidFormat,
}

/// Generate a cryptographically secure random salt
pub fn generate_salt() -> [u8; SALT_SIZE] {
    let mut salt = [0u8; SALT_SIZE];
    OsRng.fill_bytes(&mut salt);
    salt
}

/// Generate a cryptographically secure random nonce
pub fn generate_nonce() -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Generate a cryptographically secure random 256-bit Vault Data Encryption Key (DEK)
pub fn generate_dek() -> Zeroizing<[u8; KEY_SIZE]> {
    let mut dek = Zeroizing::new([0u8; KEY_SIZE]);
    OsRng.fill_bytes(dek.as_mut());
    dek
}

/// Generate a cryptographically secure Key File (base64-encoded 512-bit random secret)
pub fn generate_keyfile() -> String {
    let mut bytes = Zeroizing::new([0u8; KEYFILE_SIZE]);
    OsRng.fill_bytes(bytes.as_mut());
    base64::Engine::encode(&base64::engine::general_purpose::STANDARD, bytes.as_slice())
}

/// Derive a 256-bit Key Encryption Key (KEK) from master password and optional Key File bytes
/// using length-prefixed domain separation before Argon2id.
pub fn derive_key_with_keyfile(
    master_password: &str,
    keyfile: Option<&[u8]>,
    salt: &[u8],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    let params = Params::new(
        kdf.memory_kb,
        kdf.iterations,
        kdf.parallelism,
        Some(KEY_SIZE),
    )
    .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);

    match keyfile {
        None | Some([]) => {
            argon2
                .hash_password_into(master_password.as_bytes(), salt, key.as_mut())
                .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
        }
        Some(kf_bytes) => {
            let pw_bytes = master_password.as_bytes();
            let mut combined = Zeroizing::new(Vec::with_capacity(
                9 + 4 + pw_bytes.len() + kf_bytes.len(),
            ));
            combined.extend_from_slice(b"sv:kf:v1:");
            combined.extend_from_slice(&(pw_bytes.len() as u32).to_le_bytes());
            combined.extend_from_slice(pw_bytes);
            combined.extend_from_slice(kf_bytes);

            argon2
                .hash_password_into(&combined, salt, key.as_mut())
                .map_err(|e| CryptoError::KeyDerivation(e.to_string()))?;
        }
    }

    Ok(key)
}

/// Derive a 256-bit encryption key from master password using explicit Argon2id parameters
pub fn derive_key_with_params(
    master_password: &str,
    salt: &[u8],
    kdf: &KdfParams,
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    derive_key_with_keyfile(master_password, None, salt, kdf)
}

/// Wrap (encrypt) a 256-bit Vault DEK with the Argon2id KEK using domain-separated AAD
pub fn wrap_dek(
    kek: &[u8; KEY_SIZE],
    dek: &[u8; KEY_SIZE],
) -> Result<String, CryptoError> {
    let wrapped = encrypt_with_aad(kek, dek, DEK_WRAP_AAD)?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        wrapped,
    ))
}

/// Unwrap (decrypt) a 256-bit Vault DEK using the Argon2id KEK
pub fn unwrap_dek(
    kek: &[u8; KEY_SIZE],
    wrapped_b64: &str,
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    let raw = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, wrapped_b64)
        .map_err(|_| CryptoError::InvalidFormat)?;
    let plain = decrypt_with_aad(kek, &raw, DEK_WRAP_AAD)?;
    if plain.len() != KEY_SIZE {
        return Err(CryptoError::InvalidFormat);
    }
    let mut dek = Zeroizing::new([0u8; KEY_SIZE]);
    dek.copy_from_slice(&plain);
    Ok(dek)
}

/// Derive a 256-bit encryption key using default Argon2id parameters
pub fn derive_key(
    master_password: &str,
    salt: &[u8],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CryptoError> {
    derive_key_with_params(master_password, salt, &KdfParams::default())
}

/// Encrypt plaintext using AES-256-GCM with Associated Authenticated Data (AAD)
///
/// # Returns
/// Concatenated: nonce (12 bytes) || ciphertext || auth_tag (16 bytes)
pub fn encrypt_with_aad(
    key: &[u8; KEY_SIZE],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let nonce_bytes = generate_nonce();
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|e| CryptoError::Encryption(e.to_string()))?;

    let mut result = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
    result.extend_from_slice(&nonce_bytes);
    result.extend(ciphertext);

    Ok(result)
}

/// Decrypt ciphertext using AES-256-GCM with Associated Authenticated Data (AAD)
pub fn decrypt_with_aad(
    key: &[u8; KEY_SIZE],
    encrypted_data: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if encrypted_data.len() < NONCE_SIZE + 16 {
        return Err(CryptoError::InvalidFormat);
    }

    let (nonce_bytes, ciphertext) = encrypted_data.split_at(NONCE_SIZE);
    let nonce = Nonce::from_slice(nonce_bytes);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));

    let plaintext = cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|e| CryptoError::Decryption(e.to_string()))?;

    Ok(Zeroizing::new(plaintext))
}

/// Encrypt plaintext using AES-256-GCM (empty AAD, kept for legacy compatibility)
pub fn encrypt(key: &[u8; KEY_SIZE], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    encrypt_with_aad(key, plaintext, b"")
}

/// Decrypt ciphertext using AES-256-GCM (empty AAD, kept for legacy compatibility)
pub fn decrypt(key: &[u8; KEY_SIZE], encrypted_data: &[u8]) -> Result<Vec<u8>, CryptoError> {
    decrypt_with_aad(key, encrypted_data, b"").map(|z| z.to_vec())
}

/// Encrypt a string with AAD and return base64-encoded ciphertext
pub fn encrypt_string_with_aad(
    key: &[u8; KEY_SIZE],
    plaintext: &str,
    aad: &[u8],
) -> Result<String, CryptoError> {
    let encrypted = encrypt_with_aad(key, plaintext.as_bytes(), aad)?;
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        encrypted,
    ))
}

/// Decrypt a base64-encoded string with AAD
pub fn decrypt_string_with_aad(
    key: &[u8; KEY_SIZE],
    encrypted_b64: &str,
    aad: &[u8],
) -> Result<Zeroizing<String>, CryptoError> {
    let encrypted = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, encrypted_b64)
        .map_err(|_| CryptoError::InvalidFormat)?;
    let decrypted = decrypt_with_aad(key, &encrypted, aad)?;
    let s = String::from_utf8(decrypted.to_vec()).map_err(|_| CryptoError::InvalidFormat)?;
    Ok(Zeroizing::new(s))
}

/// Encrypt a string (empty AAD) and return base64-encoded result
pub fn encrypt_string(key: &[u8; KEY_SIZE], plaintext: &str) -> Result<String, CryptoError> {
    encrypt_string_with_aad(key, plaintext, b"")
}

/// Decrypt a base64-encoded string (empty AAD)
pub fn decrypt_string(key: &[u8; KEY_SIZE], encrypted_b64: &str) -> Result<String, CryptoError> {
    decrypt_string_with_aad(key, encrypted_b64, b"").map(|z| z.to_string())
}

/// Encrypt a portable vault backup JSON payload using a dedicated salt & Argon2id key
pub fn encrypt_backup(plaintext_json: &[u8], backup_password: &str) -> Result<String, CryptoError> {
    let salt = generate_salt();
    let kdf = KdfParams::default();
    let key = derive_key_with_params(backup_password, &salt, &kdf)?;
    let encrypted = encrypt_with_aad(&key, plaintext_json, BACKUP_AAD)?;

    let envelope = EncryptedBackup {
        version: 1,
        kdf,
        salt_b64: base64::Engine::encode(&base64::engine::general_purpose::STANDARD, salt),
        ciphertext_b64: base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            encrypted,
        ),
    };

    serde_json::to_string_pretty(&envelope).map_err(|_| CryptoError::InvalidFormat)
}

/// Decrypt a portable vault backup envelope
pub fn decrypt_backup(
    backup_json: &str,
    backup_password: &str,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let envelope: EncryptedBackup =
        serde_json::from_str(backup_json).map_err(|_| CryptoError::InvalidFormat)?;

    if envelope.version != 1 {
        return Err(CryptoError::InvalidFormat);
    }

    let salt = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, &envelope.salt_b64)
        .map_err(|_| CryptoError::InvalidFormat)?;
    if salt.len() != SALT_SIZE {
        return Err(CryptoError::InvalidFormat);
    }

    let ciphertext = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &envelope.ciphertext_b64,
    )
    .map_err(|_| CryptoError::InvalidFormat)?;

    let key = derive_key_with_params(backup_password, &salt, &envelope.kdf)?;
    decrypt_with_aad(&key, &ciphertext, BACKUP_AAD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_key_derivation() {
        let salt = generate_salt();
        let key = derive_key("test_password_123", &salt).unwrap();
        assert_eq!(key.len(), KEY_SIZE);

        let key2 = derive_key("test_password_123", &salt).unwrap();
        assert_eq!(key.as_ref(), key2.as_ref());

        let key3 = derive_key("different_password", &salt).unwrap();
        assert_ne!(key.as_ref(), key3.as_ref());
    }

    #[test]
    fn test_encrypt_decrypt() {
        let salt = generate_salt();
        let key = derive_key("master_password", &salt).unwrap();

        let plaintext = b"My secret password!";
        let encrypted = encrypt(&key, plaintext).unwrap();
        let decrypted = decrypt(&key, &encrypted).unwrap();

        assert_eq!(plaintext.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_aad_prevents_field_swapping() {
        let salt = generate_salt();
        let key = derive_key("master_password", &salt).unwrap();

        let ct = encrypt_string_with_aad(&key, "s3cr3t", b"sv:v2:entry:1:password").unwrap();
        // Decrypting with matching AAD succeeds
        assert_eq!(
            decrypt_string_with_aad(&key, &ct, b"sv:v2:entry:1:password")
                .unwrap()
                .as_str(),
            "s3cr3t"
        );
        // Swapping ciphertext into username field or another row ID must fail authentication
        assert!(decrypt_string_with_aad(&key, &ct, b"sv:v2:entry:1:username").is_err());
        assert!(decrypt_string_with_aad(&key, &ct, b"sv:v2:entry:2:password").is_err());
    }

    #[test]
    fn test_string_encrypt_decrypt() {
        let salt = generate_salt();
        let key = derive_key("master_password", &salt).unwrap();

        let secret = "MySecretPassword123!";
        let encrypted = encrypt_string(&key, secret).unwrap();
        let decrypted = decrypt_string(&key, &encrypted).unwrap();

        assert_eq!(secret, decrypted);
    }

    #[test]
    fn test_wrong_key_fails() {
        let salt = generate_salt();
        let key1 = derive_key("password1", &salt).unwrap();
        let key2 = derive_key("password2", &salt).unwrap();

        let encrypted = encrypt(&key1, b"secret").unwrap();
        let result = decrypt(&key2, &encrypted);

        assert!(result.is_err());
    }

    #[test]
    fn test_encrypted_backup_roundtrip() {
        let payload = br#"[{"site_name":"GitHub","username":"alice"}]"#;
        let backup = encrypt_backup(payload, "BackupPass123!").unwrap();
        let restored = decrypt_backup(&backup, "BackupPass123!").unwrap();
        assert_eq!(restored.as_slice(), payload);
        assert!(decrypt_backup(&backup, "WrongBackupPass").is_err());
    }

    #[test]
    fn test_envelope_dek_wrap_and_keyfile_separation() {
        let salt = generate_salt();
        let kdf = KdfParams::default();
        let keyfile = generate_keyfile();
        let kek_with_kf =
            derive_key_with_keyfile("MasterPass123!", Some(keyfile.as_bytes()), &salt, &kdf)
                .unwrap();
        let kek_without_kf =
            derive_key_with_keyfile("MasterPass123!", None, &salt, &kdf).unwrap();
        assert_ne!(kek_with_kf.as_ref(), kek_without_kf.as_ref());

        let dek = generate_dek();
        let wrapped = wrap_dek(&kek_with_kf, &dek).unwrap();
        let unwrapped = unwrap_dek(&kek_with_kf, &wrapped).unwrap();
        assert_eq!(dek.as_ref(), unwrapped.as_ref());
        assert!(unwrap_dek(&kek_without_kf, &wrapped).is_err());
    }
}
