//! SecureVault - A local-first password manager aligned with Bitwarden & KeePassXC practices
//!
//! Provides Argon2id + Envelope Encryption (KEK -> DEK), optional Key Files,
//! AES-256-GCM with per-field AAD, RFC 6238 TOTP 2FA, Diceware passphrases,
//! Vault Health auditing, encrypted password history, encrypted backups, and local IPC.

pub mod commands;
pub mod crypto;
pub mod database;
pub mod ipc;
pub mod password;
pub mod totp;

use commands::*;
use std::sync::Arc;
use tauri::{Emitter, RunEvent};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .setup(|app| {
            // Ensure the vault DB handle is opened early for IPC requests
            let _ = init_vault();

            let app_handle = app.handle().clone();
            let on_vault_changed = Arc::new(move || {
                let _ = app_handle.emit("vault-updated", ());
            });

            if let Err(err) = ipc::start_ipc_server(on_vault_changed) {
                eprintln!("Warning: failed to start SecureVault IPC server: {}", err);
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            // Vault lifecycle & security
            init_vault,
            get_vault_status,
            generate_keyfile,
            setup_vault,
            unlock_vault,
            lock_vault,
            set_auto_lock_timeout,
            change_master_password,
            // Password entries (on-demand secrets, TOTP & history)
            get_password_summaries,
            get_password_summaries_for_url,
            get_password_secret,
            get_entry_totp_secret,
            get_entry_totp_code,
            get_password_history,
            audit_vault_health,
            search_passwords,
            add_password,
            update_password,
            delete_password,
            // Encrypted backup & restore
            export_vault_backup,
            import_vault_backup,
            // Password & passphrase generation
            generate_password,
            generate_passphrase,
            check_password_strength,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|_app_handle, event| {
        if let RunEvent::Exit = event {
            ipc::cleanup_ipc_file();
        }
    });
}
