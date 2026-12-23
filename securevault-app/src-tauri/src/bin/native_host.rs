//! Chrome / Chromium Native Messaging Host for SecureVault (`com.securevault.app`).
//!
//! Reads length-prefixed JSON messages from stdin (Chrome Native Messaging protocol),
//! forwards them over the authenticated local loopback IPC channel to the running
//! SecureVault desktop app, and writes length-prefixed JSON responses to stdout.

use securevault_app_lib::ipc::{forward_to_desktop, read_native_message, write_native_message};
use std::io;

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();

    loop {
        match read_native_message(&mut reader) {
            Ok(Some(request)) => {
                let response = forward_to_desktop(&request);
                if write_native_message(&mut writer, &response).is_err() {
                    break;
                }
            }
            Ok(None) => {
                // Browser closed the native messaging pipe cleanly.
                break;
            }
            Err(_) => {
                // Malformed frame or I/O failure — exit cleanly.
                break;
            }
        }
    }
}
