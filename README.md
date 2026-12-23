# SecureVault

A local-first, cross-platform desktop password manager built with **Rust**, **Tauri v2**, and **React 19**, paired with a **Manifest V3** browser autofill extension and an authenticated **Native Messaging** IPC bridge.

---

## Security Architecture

| Layer | Implementation | Details |
| :--- | :--- | :--- |
| **Key Derivation** | **Argon2id** (`v0x13`) | `64 MiB` (`65536 KiB`) memory, `4` iterations, `4` parallelism lanes, `32`-byte `OsRng` salt |
| **Encryption** | **AES-256-GCM** (`aes-gcm`) | Fresh `12`-byte random nonce per encryption (`nonce \|\| ciphertext \|\| 16-byte tag`) |
| **Memory Hygiene** | **`zeroize::Zeroizing`** | Derived encryption keys are automatically wiped from memory on drop/lock |
| **Local Storage** | **Bundled SQLite** (`rusqlite`) | Usernames, passwords, and notes are encrypted individually; strict domain boundary matching |
| **Extension IPC** | **Authenticated Loopback + Native Messaging** | Desktop app binds `127.0.0.1:0` with a 256-bit `OsRng` per-session token in owner-only `ipc.json` (`0600`); `securevault-native-host` bridges Chrome stdio framing without exposing keys |
| **Clipboard & Auto-Lock** | **30s Clear + 5m Auto-Lock** | Copied passwords auto-clear after 30s; vault auto-locks after 5 minutes of inactivity with live UI sync |

---

## Core Features

- **Vault Lifecycle:** Initialize, unlock, lock, auto-lock with live UI sync, and atomic **Change Master Password** (re-encrypts all entries under a fresh salt/key in a SQLite transaction).
- **Credential Management:** Create, read, update, delete (locked-vault protected), search, and domain-safe URL lookup.
- **CSPRNG Password Generator & Strength Evaluator:** Configurable character sets with Fisher-Yates shuffle via `OsRng` and bit-entropy classification (`Weak`, `Fair`, `Strong`, `VeryStrong`).
- **Browser Extension (`Manifest V3`) & Native Host (`securevault-native-host`):** Content-script login/signup overlay, popup quick-autofill, live sync (`vault-updated` Tauri event), and installers for Linux, macOS, and Windows.

---

## Downloads

Prebuilt desktop installers and `securevault-native-host` binaries are built by GitHub Actions on tagged releases (`v*`) on the **[Releases](https://github.com/fuih/sv/releases)** page:

- **Linux:** `.AppImage`, `.deb`, `.rpm`, `securevault-native-host-linux-x64`
- **Windows:** `-setup.exe`, `.msi`, `securevault-native-host-windows-x64.exe`

---

## Repository Layout

```text
sv/
├── .github/workflows/build.yml        # CI tests (Ubuntu + Windows) & tagged release builds
├── securevault-app/                   # Tauri v2 + React 19 + TypeScript desktop app
│   ├── src/                           # React frontend (vault UI, generator, master password rotation)
│   └── src-tauri/src/                 # Rust backend (crypto.rs, database.rs, password.rs, commands.rs, ipc.rs, bin/native_host.rs)
└── securevault-extension/             # Manifest V3 browser extension & Linux/macOS/Windows host installers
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

# Build the browser Native Messaging Host binary
cd src-tauri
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
