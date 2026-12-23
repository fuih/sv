//! SecureVault - A secure password manager
//!
//! This crate provides the Rust backend for SecureVault,
//! handling encryption, database operations, password generation,
//! encrypted backups, and local IPC for the browser autofill extension.

pub mod commands;
pub mod crypto;
pub mod database;
pub mod ipc;
pub mod password;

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
            // Vault management
            init_vault,
            get_vault_status,
            setup_vault,
            unlock_vault,
            lock_vault,
            change_master_password,
            // Password entries (on-demand secrets)
            get_password_summaries,
            get_password_summaries_for_url,
            get_password_secret,
            search_passwords,
            add_password,
            update_password,
            delete_password,
            // Encrypted backup & restore
            export_vault_backup,
            import_vault_backup,
            // Password generation
            generate_password,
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
