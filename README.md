# SecureVault

A local-first, cross-platform desktop password manager built with **Rust**, **Tauri v2**, and **React 19**, paired with an isolated **Manifest V3** browser autofill extension—engineered around security practices from **Bitwarden** and **KeePassXC**.

---

## Security Architecture

| Layer | Implementation | Details |
| :--- | :--- | :--- |
| **Envelope Encryption** | **Argon2id KEK → 256-bit DEK** | Master Password (+ optional Key File) derives a Key Encryption Key (`64 MiB`, `4` iterations, `4` lanes, stored KDF params) that wraps a random 256-bit Vault DEK (`sv:v3:dek` AAD), enabling instant O(1) master-key rotation |
| **Optional Key File** | **512-bit CSPRNG `.svkey`** | KeePassXC-style second possession factor mixed with Master Password via length-prefixed domain separation (`sv:kf:v1:`) before Argon2id |
| **Field Encryption & AAD** | **AES-256-GCM + per-field AAD** | Every field—including `site_name`, `site_url`, `username`, `password`, `notes`, `totp_secret`, and `password_history`—is encrypted with a fresh 12-byte nonce and bound to its `(row_id, field)` via AAD |
| **Local Storage** | **Hardened Bundled SQLite** | Owner-only `0600` file permissions, `WAL` mode, `synchronous=FULL`, `secure_delete=ON`, fault-tolerant row decryption, and strict exact-host URL matching |
| **Memory & Secret Hygiene** | **`Zeroizing` + On-Demand Decryption** | DEK and secret inputs are wiped on drop; UI and extension list views hold metadata summaries only and fetch single secrets on-demand with 30s reveal/clipboard auto-clear and failed-unlock exponential backoff |
| **Browser Extension IPC** | **Closed Shadow DOM + Authenticated Loopback** | Content script runs only on HTTPS/localhost inside a **closed Shadow DOM** requiring `event.isTrusted` clicks and browser-verified `sender.url`; `securevault-native-host` talks over bounded `127.0.0.1` IPC authenticated by a 256-bit `OsRng` token (`0600` `ipc.json`) |

---

## Core Features

- **Envelope Vault Lifecycle & Key Files:** Create, unlock, auto-lock (configurable 1m / 5m / 15m / 30m), optional `.svkey` Key File 2FA, and instant master password / key-file rotation.
- **Built-in RFC 6238 TOTP Authenticator:** Store encrypted Base32 secrets or `otpauth://totp/...` URIs with live rotating 6-digit codes and countdown progress bar.
- **Vault Health Audit:** Offline hygiene scan flagging weak/fair passwords, reused password groups, aging credentials (>180 days), and 2FA adoption—without exposing plaintext secrets.
- **Encrypted Password History:** Automatically archives up to the last 5 encrypted previous passwords whenever an entry is updated.
- **Password & Diceware Passphrase Generator:** CSPRNG (`OsRng`) random character passwords and 256-word Diceware passphrases with repetition-aware bit-entropy scoring.
- **Encrypted Portable Backups:** Export and import `.svbackup.json` archives encrypted with dedicated Argon2id salt + AES-256-GCM (`SECUREVAULT_BACKUP_V1` AAD).
- **Manifest V3 Browser Extension & Native Host (`securevault-native-host`):** Isolated autofill, popup quick-fill, live `vault-updated` desktop sync, and Linux/macOS/Windows host installers.

---

## Repository Layout

```text
sv/
├── .github/workflows/build.yml        # CI tests (Ubuntu + Windows) & tagged release builds
├── securevault-app/                   # Tauri v2 + React 19 + TypeScript desktop app
│   ├── src/                           # React UI (vault, TOTP, Health Audit, Passphrases, Backups)
│   └── src-tauri/src/
│       ├── crypto.rs                  # Argon2id KEK, Envelope DEK wrap, AES-256-GCM + AAD, backups
│       ├── database.rs                # Hardened SQLite vault, history, health audit, auto-migration
│       ├── totp.rs                    # Pure-Rust RFC 6238 TOTP & otpauth:// URI parser
│       ├── password.rs                # CSPRNG password & Diceware passphrase generator
│       ├── commands.rs                # Non-blocking Tauri commands, unlock backoff, on-demand secrets
│       ├── ipc.rs                     # Bounded, token-authenticated loopback IPC & native framing
│       └── bin/native_host.rs         # Chrome/Chromium Native Messaging stdio host binary
└── securevault-extension/             # Manifest V3 extension & Linux/macOS/Windows host installers
```

---

## Build from Source

### Desktop App & Native Messaging Host

**Prerequisites:** Rust toolchain (stable), Node.js LTS, and Tauri v2 OS dependencies (on Ubuntu/Debian: `libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev`).

```bash
cd securevault-app
npm install

# Run desktop app in development mode
npm run tauri dev

# Build desktop installer / bundle
npm run tauri build

# Run Rust unit, crypto, TOTP, database, and IPC tests
cd src-tauri
cargo test --lib

# Build the browser Native Messaging Host binary
cargo build --release --bin securevault-native-host
```

### Browser Extension (Chrome / Chromium / Brave / Edge)

1. Open `chrome://extensions` (or your Chromium browser's extensions page), enable **Developer mode**, and click **Load unpacked**.
2. Select `securevault-extension/` and copy the assigned extension ID.
3. Register the Native Messaging host (`com.securevault.app`):
   - **Linux / macOS:**
     ```bash
     cd securevault-extension/native-host
     ./install-host.sh <YOUR_EXTENSION_ID>
     ```
   - **Windows:**
     ```bat
     cd securevault-extension\native-host
     install-host.bat <YOUR_EXTENSION_ID>
     ```
4. Launch and unlock the **SecureVault** desktop app, then restart your browser.

---

> **Note:** SecureVault was built as an independent local-first cryptography and systems project. Review the source code before relying on it as your primary credential store.
