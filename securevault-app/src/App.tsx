import { useState, useEffect, useCallback, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./App.css";

// Types
interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
}

interface PasswordEntrySummary {
  id: number;
  site_name: string;
  site_url: string;
  username: string;
  notes: string;
  created_at: string;
  updated_at: string;
}

interface EditablePasswordEntry extends PasswordEntrySummary {
  password: string;
}

interface VaultSummariesResponse {
  entries: PasswordEntrySummary[];
  corrupted_count: number;
}

interface GeneratedPassword {
  password: string;
  strength: string;
  entropy: number;
}

interface CommandResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
}

// Icons
const ShieldIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
  </svg>
);

const EyeIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="20" height="20">
    <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z" />
    <circle cx="12" cy="12" r="3" />
  </svg>
);

const EyeOffIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="20" height="20">
    <path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24" />
    <line x1="1" y1="1" x2="23" y2="23" />
  </svg>
);

const CopyIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="16" height="16">
    <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
    <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1" />
  </svg>
);

const PlusIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="20" height="20">
    <line x1="12" y1="5" x2="12" y2="19" />
    <line x1="5" y1="12" x2="19" y2="12" />
  </svg>
);

const RefreshIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="16" height="16">
    <path d="M23 4v6h-6M1 20v-6h6" />
    <path d="M3.51 9a9 9 0 0114.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0020.49 15" />
  </svg>
);

const LockIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="20" height="20">
    <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
    <path d="M7 11V7a5 5 0 0110 0v4" />
  </svg>
);

const TrashIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="16" height="16">
    <polyline points="3 6 5 6 21 6" />
    <path d="M19 6v14a2 2 0 01-2 2H7a2 2 0 01-2-2V6m3 0V4a2 2 0 012-2h4a2 2 0 012 2v2" />
  </svg>
);

const CloseIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="20" height="20">
    <line x1="18" y1="6" x2="6" y2="18" />
    <line x1="6" y1="6" x2="18" y2="18" />
  </svg>
);

const SearchIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="18" height="18">
    <circle cx="11" cy="11" r="8" />
    <line x1="21" y1="21" x2="16.65" y2="16.65" />
  </svg>
);

const KeyIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="18" height="18">
    <path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 11-7.778 7.778 5.5 5.5 0 017.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4" />
  </svg>
);

const BackupIcon = () => (
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="18" height="18">
    <path d="M21 15v4a2 2 0 01-2 2H5a2 2 0 01-2-2v-4" />
    <polyline points="7 10 12 15 17 10" />
    <line x1="12" y1="15" x2="12" y2="3" />
  </svg>
);

function getStrengthClass(s: string) {
  switch (s) {
    case "Weak":
      return "weak";
    case "Fair":
      return "fair";
    case "Strong":
      return "strong";
    case "VeryStrong":
      return "very-strong";
    default:
      return "weak";
  }
}

function StrengthMeter({ password }: { password: string }) {
  const [info, setInfo] = useState<{ strength: string; entropy: number } | null>(null);

  useEffect(() => {
    if (!password) {
      setInfo(null);
      return;
    }
    let cancelled = false;
    invoke<CommandResponse<GeneratedPassword>>("check_password_strength", { password })
      .then((res) => {
        if (!cancelled && res.success && res.data) {
          setInfo({ strength: res.data.strength, entropy: res.data.entropy });
        }
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [password]);

  if (!info) return null;

  return (
    <div className="strength-indicator" style={{ marginTop: "8px" }}>
      <div className="strength-bar">
        <div className={`strength-fill ${getStrengthClass(info.strength)}`}></div>
      </div>
      <div className="strength-text">
        Strength: {info.strength} • {info.entropy.toFixed(1)} bits
      </div>
    </div>
  );
}

// App component
function App() {
  const [vaultStatus, setVaultStatus] = useState<VaultStatus | null>(null);
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [entries, setEntries] = useState<PasswordEntrySummary[]>([]);
  const [corruptedCount, setCorruptedCount] = useState(0);
  const [revealedSecrets, setRevealedSecrets] = useState<Record<number, string>>({});
  const [searchQuery, setSearchQuery] = useState("");
  const [showAddModal, setShowAddModal] = useState(false);
  const [showGeneratorModal, setShowGeneratorModal] = useState(false);
  const [showChangeMasterModal, setShowChangeMasterModal] = useState(false);
  const [showBackupModal, setShowBackupModal] = useState(false);
  const [selectedEntry, setSelectedEntry] = useState<EditablePasswordEntry | null>(null);
  const [pendingDelete, setPendingDelete] = useState<PasswordEntrySummary | null>(null);
  const [toast, setToast] = useState<string | null>(null);

  const toastTimerRef = useRef<number | null>(null);
  const clipboardTimerRef = useRef<number | null>(null);
  const revealTimersRef = useRef<Record<number, number>>({});

  const showToast = useCallback((message: string) => {
    setToast(message);
    if (toastTimerRef.current) {
      window.clearTimeout(toastTimerRef.current);
    }
    toastTimerRef.current = window.setTimeout(() => {
      setToast(null);
    }, 3000);
  }, []);

  const clearPendingClipboard = useCallback(async (expectedSecret?: string) => {
    if (clipboardTimerRef.current) {
      window.clearTimeout(clipboardTimerRef.current);
      clipboardTimerRef.current = null;
    }
    try {
      if (expectedSecret !== undefined) {
        try {
          const current = await navigator.clipboard.readText();
          if (current !== expectedSecret) return;
        } catch {
          // If unfocused readText() is blocked, clear unconditionally for safety
        }
      }
      await navigator.clipboard.writeText("");
    } catch {
      // Clipboard write unavailable
    }
  }, []);

  const clearSensitiveUiState = useCallback(() => {
    setEntries([]);
    setCorruptedCount(0);
    setRevealedSecrets({});
    setSelectedEntry(null);
    setPendingDelete(null);
    setMasterPassword("");
    setConfirmPassword("");
    setShowAddModal(false);
    setShowChangeMasterModal(false);
    setShowBackupModal(false);
    Object.values(revealTimersRef.current).forEach((t) => window.clearTimeout(t));
    revealTimersRef.current = {};
    if (clipboardTimerRef.current) {
      clearPendingClipboard();
    }
  }, [clearPendingClipboard]);

  const loadSummaries = useCallback(async () => {
    try {
      const response = await invoke<CommandResponse<VaultSummariesResponse>>(
        "get_password_summaries"
      );
      if (response.success && response.data) {
        setEntries(response.data.entries);
        setCorruptedCount(response.data.corrupted_count);
      }
    } catch (err) {
      console.error("Failed to load password summaries:", err);
    }
  }, []);

  const initVault = useCallback(async () => {
    try {
      const response = await invoke<CommandResponse<VaultStatus>>("init_vault");
      if (response.success && response.data) {
        setVaultStatus(response.data);
        if (response.data.unlocked) {
          await loadSummaries();
        }
      }
    } catch {
      setError("Failed to initialize vault");
    } finally {
      setLoading(false);
    }
  }, [loadSummaries]);

  useEffect(() => {
    initVault();
    return () => {
      if (toastTimerRef.current) window.clearTimeout(toastTimerRef.current);
      if (clipboardTimerRef.current) window.clearTimeout(clipboardTimerRef.current);
      Object.values(revealTimersRef.current).forEach((t) => window.clearTimeout(t));
    };
  }, [initVault]);

  // Sync UI when browser extension adds an entry or backend auto-locks
  useEffect(() => {
    if (!vaultStatus?.unlocked) return;

    let unlisten: (() => void) | null = null;
    listen("vault-updated", () => {
      loadSummaries();
    })
      .then((fn) => {
        unlisten = fn;
      })
      .catch(() => {});

    const interval = window.setInterval(async () => {
      try {
        const res = await invoke<CommandResponse<VaultStatus>>("get_vault_status");
        if (res.success && res.data && !res.data.unlocked) {
          setVaultStatus(res.data);
          clearSensitiveUiState();
        }
      } catch {
        // Ignore transient status polling errors
      }
    }, 15000);

    return () => {
      window.clearInterval(interval);
      if (unlisten) unlisten();
    };
  }, [vaultStatus?.unlocked, loadSummaries, clearSensitiveUiState]);

  const handleSetup = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    if (masterPassword.length < 8) {
      setError("Master password must be at least 8 characters");
      return;
    }

    if (masterPassword !== confirmPassword) {
      setError("Passwords do not match");
      return;
    }

    try {
      setLoading(true);
      const response = await invoke<CommandResponse<boolean>>("setup_vault", {
        masterPassword,
      });
      if (response.success) {
        setVaultStatus({ initialized: true, unlocked: true });
        setMasterPassword("");
        setConfirmPassword("");
      } else {
        setError(response.error || "Setup failed");
      }
    } catch {
      setError("Failed to setup vault");
    } finally {
      setLoading(false);
    }
  };

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    try {
      setLoading(true);
      const response = await invoke<CommandResponse<boolean>>("unlock_vault", {
        masterPassword,
      });
      if (response.success) {
        setVaultStatus({ initialized: true, unlocked: true });
        setMasterPassword("");
        await loadSummaries();
      } else {
        setMasterPassword("");
        setError(response.error || "Invalid password");
      }
    } catch {
      setMasterPassword("");
      setError("Failed to unlock vault");
    } finally {
      setLoading(false);
    }
  };

  const handleLock = async () => {
    try {
      await invoke("lock_vault");
      setVaultStatus({ initialized: true, unlocked: false });
      clearSensitiveUiState();
    } catch (err) {
      console.error("Failed to lock vault:", err);
    }
  };

  const copyToClipboard = async (text: string, isSecret = false) => {
    try {
      await navigator.clipboard.writeText(text);
      if (isSecret) {
        showToast("Password copied — clipboard clears in 30s");
        if (clipboardTimerRef.current) {
          window.clearTimeout(clipboardTimerRef.current);
        }
        clipboardTimerRef.current = window.setTimeout(() => {
          clearPendingClipboard(text);
        }, 30000);
      } else {
        showToast("Copied to clipboard");
      }
    } catch (err) {
      console.error("Failed to copy:", err);
      showToast("Failed to copy to clipboard");
    }
  };

  const copyEntryPassword = async (id: number) => {
    try {
      const res = await invoke<CommandResponse<string>>("get_password_secret", { id });
      if (res.success && typeof res.data === "string") {
        await copyToClipboard(res.data, true);
      } else {
        showToast(res.error || "Could not decrypt password");
      }
    } catch {
      showToast("Could not decrypt password");
    }
  };

  const togglePasswordVisibility = async (id: number) => {
    if (revealedSecrets[id] !== undefined) {
      if (revealTimersRef.current[id]) {
        window.clearTimeout(revealTimersRef.current[id]);
        delete revealTimersRef.current[id];
      }
      setRevealedSecrets((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      return;
    }

    try {
      const res = await invoke<CommandResponse<string>>("get_password_secret", { id });
      if (res.success && typeof res.data === "string") {
        const secret = res.data;
        setRevealedSecrets((prev) => ({ ...prev, [id]: secret }));
        // Auto-hide revealed secret after 30 seconds
        revealTimersRef.current[id] = window.setTimeout(() => {
          setRevealedSecrets((prev) => {
            const next = { ...prev };
            delete next[id];
            return next;
          });
          delete revealTimersRef.current[id];
        }, 30000);
      } else {
        showToast(res.error || "Could not reveal password");
      }
    } catch {
      showToast("Could not reveal password");
    }
  };

  const openEditModal = async (entry: PasswordEntrySummary) => {
    try {
      const res = await invoke<CommandResponse<string>>("get_password_secret", { id: entry.id });
      if (res.success && typeof res.data === "string") {
        setSelectedEntry({ ...entry, password: res.data });
        setShowAddModal(true);
      } else {
        showToast(res.error || "Could not load password for editing");
      }
    } catch {
      showToast("Could not load password for editing");
    }
  };

  const confirmDeletePassword = async () => {
    if (!pendingDelete) return;
    const id = pendingDelete.id;
    try {
      const response = await invoke<CommandResponse<boolean>>("delete_password", { id });
      if (response.success) {
        setPendingDelete(null);
        showToast("Password deleted");
        await loadSummaries();
      } else {
        showToast(response.error || "Failed to delete password");
      }
    } catch {
      showToast("Failed to delete password");
    }
  };

  const filteredEntries = entries.filter(
    (p) =>
      p.site_name.toLowerCase().includes(searchQuery.toLowerCase()) ||
      p.site_url.toLowerCase().includes(searchQuery.toLowerCase()) ||
      p.username.toLowerCase().includes(searchQuery.toLowerCase())
  );

  // Loading screen
  if (loading && !vaultStatus) {
    return (
      <div className="auth-container">
        <div className="loading">
          <div className="spinner"></div>
        </div>
      </div>
    );
  }

  // Setup screen
  if (vaultStatus && !vaultStatus.initialized) {
    return (
      <div className="auth-container">
        <div className="auth-card fade-in">
          <div className="auth-logo">
            <ShieldIcon />
            <h1>SecureVault</h1>
          </div>
          <p className="auth-subtitle">
            Create a strong master password to protect your vault
          </p>

          {error && <div className="error-message">{error}</div>}

          <form onSubmit={handleSetup}>
            <div className="form-group">
              <label className="form-label">Master Password</label>
              <div className="password-input-wrapper">
                <input
                  type={showPassword ? "text" : "password"}
                  className="form-input"
                  placeholder="Enter strong master password"
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? <EyeOffIcon /> : <EyeIcon />}
                </button>
              </div>
              <StrengthMeter password={masterPassword} />
            </div>

            <div className="form-group">
              <label className="form-label">Confirm Password</label>
              <input
                type="password"
                className="form-input"
                placeholder="Confirm master password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
              />
            </div>

            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Creating..." : "Create Vault"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  // Unlock screen
  if (vaultStatus && !vaultStatus.unlocked) {
    return (
      <div className="auth-container">
        <div className="auth-card fade-in">
          <div className="auth-logo">
            <ShieldIcon />
            <h1>SecureVault</h1>
          </div>
          <p className="auth-subtitle">Enter your master password to unlock</p>

          {error && <div className="error-message">{error}</div>}

          <form onSubmit={handleUnlock}>
            <div className="form-group">
              <label className="form-label">Master Password</label>
              <div className="password-input-wrapper">
                <input
                  type={showPassword ? "text" : "password"}
                  className="form-input"
                  placeholder="Enter master password"
                  value={masterPassword}
                  onChange={(e) => setMasterPassword(e.target.value)}
                  required
                  autoFocus
                />
                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? <EyeOffIcon /> : <EyeIcon />}
                </button>
              </div>
            </div>

            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Unlocking..." : "Unlock"}
            </button>
          </form>
        </div>
      </div>
    );
  }

  // Main vault view
  return (
    <div className="app-layout">
      <aside className="sidebar">
        <div className="sidebar-header">
          <span className="sidebar-logo">🔐 SecureVault</span>
        </div>

        <div className="search-box">
          <span className="search-icon"><SearchIcon /></span>
          <input
            type="text"
            className="search-input"
            placeholder="Search passwords..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>

        <nav className="sidebar-nav">
          <div className="nav-item active">
            <KeyIcon />
            <span className="nav-text">All Passwords ({entries.length})</span>
          </div>
        </nav>

        <div className="sidebar-footer" style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          <button
            className="btn btn-ghost"
            onClick={() => setShowBackupModal(true)}
            style={{ width: "100%" }}
          >
            <BackupIcon />
            <span className="nav-text">Backup / Restore</span>
          </button>
          <button
            className="btn btn-ghost"
            onClick={() => setShowChangeMasterModal(true)}
            style={{ width: "100%" }}
          >
            <KeyIcon />
            <span className="nav-text">Change Master Password</span>
          </button>
          <button className="btn btn-ghost" onClick={handleLock} style={{ width: "100%" }}>
            <LockIcon />
            <span className="nav-text">Lock Vault</span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        <header className="header">
          <h2>All Passwords</h2>
          <div className="header-actions">
            <button className="btn btn-secondary" onClick={() => setShowGeneratorModal(true)}>
              <RefreshIcon /> Generate
            </button>
            <button
              className="btn btn-primary"
              onClick={() => {
                setSelectedEntry(null);
                setShowAddModal(true);
              }}
            >
              <PlusIcon /> Add Password
            </button>
          </div>
        </header>

        {corruptedCount > 0 && (
          <div className="error-message" style={{ marginBottom: "16px" }}>
            Warning: {corruptedCount} vault {corruptedCount === 1 ? "entry" : "entries"} failed
            integrity verification and were skipped. Your remaining entries are intact.
          </div>
        )}

        {filteredEntries.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">🔑</div>
            <h3 className="empty-title">No passwords yet</h3>
            <p className="empty-description">
              Add your first password to start building your secure vault
            </p>
            <button
              className="btn btn-primary"
              onClick={() => {
                setSelectedEntry(null);
                setShowAddModal(true);
              }}
            >
              <PlusIcon /> Add Password
            </button>
          </div>
        ) : (
          <div className="password-grid">
            {filteredEntries.map((entry) => (
              <div key={entry.id} className="password-card fade-in">
                <div className="card-header">
                  <div className="card-icon">
                    {(entry.site_name || "?").charAt(0).toUpperCase()}
                  </div>
                  <div>
                    <div className="card-title">{entry.site_name}</div>
                    <div className="card-url">{entry.site_url}</div>
                  </div>
                </div>

                <div className="card-body">
                  <div className="card-field">
                    <div>
                      <div className="field-label">Username</div>
                      <div className="field-value">{entry.username}</div>
                    </div>
                    <button
                      className="btn btn-icon"
                      onClick={() => copyToClipboard(entry.username)}
                      title="Copy username"
                    >
                      <CopyIcon />
                    </button>
                  </div>

                  <div className="card-field">
                    <div>
                      <div className="field-label">Password</div>
                      <div className="field-value">
                        {revealedSecrets[entry.id] !== undefined
                          ? revealedSecrets[entry.id]
                          : "••••••••••••"}
                      </div>
                    </div>
                    <div style={{ display: "flex", gap: "4px" }}>
                      <button
                        className="btn btn-icon"
                        onClick={() => togglePasswordVisibility(entry.id)}
                        title={revealedSecrets[entry.id] !== undefined ? "Hide password" : "Reveal password"}
                      >
                        {revealedSecrets[entry.id] !== undefined ? <EyeOffIcon /> : <EyeIcon />}
                      </button>
                      <button
                        className="btn btn-icon"
                        onClick={() => copyEntryPassword(entry.id)}
                        title="Copy password"
                      >
                        <CopyIcon />
                      </button>
                    </div>
                  </div>
                </div>

                <div className="card-actions">
                  <button
                    className="btn btn-secondary"
                    style={{ flex: 1 }}
                    onClick={() => openEditModal(entry)}
                  >
                    Edit
                  </button>
                  <button
                    className="btn btn-icon"
                    onClick={() => setPendingDelete(entry)}
                    title="Delete entry"
                  >
                    <TrashIcon />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </main>

      {showAddModal && (
        <AddPasswordModal
          entry={selectedEntry}
          onClose={() => {
            setShowAddModal(false);
            setSelectedEntry(null);
          }}
          onSave={async () => {
            await loadSummaries();
            setShowAddModal(false);
            setSelectedEntry(null);
          }}
        />
      )}

      {showGeneratorModal && (
        <GeneratorModal
          onClose={() => setShowGeneratorModal(false)}
          onCopy={(pw) => copyToClipboard(pw, true)}
        />
      )}

      {showChangeMasterModal && (
        <ChangeMasterPasswordModal
          onClose={() => setShowChangeMasterModal(false)}
          onSuccess={() => {
            setShowChangeMasterModal(false);
            showToast("Master password updated and vault re-encrypted");
          }}
        />
      )}

      {showBackupModal && (
        <BackupModal
          onClose={() => setShowBackupModal(false)}
          onImported={async (count) => {
            setShowBackupModal(false);
            await loadSummaries();
            showToast(`Imported ${count} new ${count === 1 ? "entry" : "entries"}`);
          }}
          onExported={() => {
            showToast("Encrypted backup downloaded");
          }}
        />
      )}

      {pendingDelete && (
        <div className="modal-overlay" onClick={() => setPendingDelete(null)}>
          <div className="modal fade-in" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3>Delete Password</h3>
              <button className="btn btn-icon" onClick={() => setPendingDelete(null)}>
                <CloseIcon />
              </button>
            </div>
            <div className="modal-body">
              <p>
                Permanently delete <strong>{pendingDelete.site_name}</strong> ({pendingDelete.username})?
                This cannot be undone.
              </p>
            </div>
            <div className="modal-footer">
              <button className="btn btn-secondary" onClick={() => setPendingDelete(null)}>
                Cancel
              </button>
              <button className="btn btn-primary" onClick={confirmDeletePassword}>
                Delete
              </button>
            </div>
          </div>
        </div>
      )}

      {toast && <div className="toast-notification fade-in">{toast}</div>}
    </div>
  );
}

// Add/Edit Password Modal
function AddPasswordModal({
  entry,
  onClose,
  onSave,
}: {
  entry: EditablePasswordEntry | null;
  onClose: () => void;
  onSave: () => void;
}) {
  const [siteName, setSiteName] = useState(entry?.site_name || "");
  const [siteUrl, setSiteUrl] = useState(entry?.site_url || "");
  const [username, setUsername] = useState(entry?.username || "");
  const [password, setPassword] = useState(entry?.password || "");
  const [notes, setNotes] = useState(entry?.notes || "");
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const generatePassword = async () => {
    try {
      const response = await invoke<CommandResponse<GeneratedPassword>>("generate_password", {
        length: 24,
        lowercase: true,
        uppercase: true,
        digits: true,
        special: true,
        excludeAmbiguous: true,
      });
      if (response.success && response.data) {
        setPassword(response.data.password);
        setShowPassword(true);
      }
    } catch (err) {
      console.error("Failed to generate password:", err);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);

    try {
      if (entry) {
        const response = await invoke<CommandResponse<boolean>>("update_password", {
          id: entry.id,
          siteName,
          siteUrl,
          username,
          password,
          notes,
        });
        if (!response.success) {
          setError(response.error || "Failed to update");
          return;
        }
      } else {
        const response = await invoke<CommandResponse<number>>("add_password", {
          siteName,
          siteUrl,
          username,
          password,
          notes,
        });
        if (!response.success) {
          setError(response.error || "Failed to add");
          return;
        }
      }
      onSave();
    } catch {
      setError("Operation failed");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{entry ? "Edit Password" : "Add Password"}</h3>
          <button className="btn btn-icon" onClick={onClose}>
            <CloseIcon />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            {error && <div className="error-message">{error}</div>}

            <div className="form-group">
              <label className="form-label">Site Name</label>
              <input
                type="text"
                className="form-input"
                placeholder="e.g., GitHub"
                value={siteName}
                onChange={(e) => setSiteName(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label">Website URL</label>
              <input
                type="text"
                className="form-input"
                placeholder="e.g., https://github.com"
                value={siteUrl}
                onChange={(e) => setSiteUrl(e.target.value)}
              />
            </div>

            <div className="form-group">
              <label className="form-label">Username / Email</label>
              <input
                type="text"
                className="form-input"
                placeholder="Enter username or email"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
              />
            </div>

            <div className="form-group">
              <label className="form-label">Password</label>
              <div className="password-input-wrapper">
                <input
                  type={showPassword ? "text" : "password"}
                  className="form-input"
                  placeholder="Enter password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                />
                <button
                  type="button"
                  className="password-toggle"
                  onClick={() => setShowPassword(!showPassword)}
                >
                  {showPassword ? <EyeOffIcon /> : <EyeIcon />}
                </button>
              </div>
              <StrengthMeter password={password} />
              <button
                type="button"
                className="btn btn-ghost"
                style={{ marginTop: "8px" }}
                onClick={generatePassword}
              >
                <RefreshIcon /> Generate Strong Password
              </button>
            </div>

            <div className="form-group">
              <label className="form-label">Notes (Optional)</label>
              <input
                type="text"
                className="form-input"
                placeholder="Add notes..."
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
              />
            </div>
          </div>

          <div className="modal-footer">
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Saving..." : entry ? "Update" : "Save"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

// Password Generator Modal
function GeneratorModal({
  onClose,
  onCopy,
}: {
  onClose: () => void;
  onCopy: (password: string) => void;
}) {
  const [password, setPassword] = useState("");
  const [strength, setStrength] = useState("");
  const [entropy, setEntropy] = useState(0);
  const [length, setLength] = useState(24);
  const [lowercase, setLowercase] = useState(true);
  const [uppercase, setUppercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [special, setSpecial] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(true);

  const generate = useCallback(async () => {
    try {
      const response = await invoke<CommandResponse<GeneratedPassword>>("generate_password", {
        length,
        lowercase,
        uppercase,
        digits,
        special,
        excludeAmbiguous,
      });
      if (response.success && response.data) {
        setPassword(response.data.password);
        setStrength(response.data.strength);
        setEntropy(response.data.entropy);
      }
    } catch (err) {
      console.error("Failed to generate password:", err);
    }
  }, [length, lowercase, uppercase, digits, special, excludeAmbiguous]);

  useEffect(() => {
    generate();
  }, [generate]);

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Password Generator</h3>
          <button className="btn btn-icon" onClick={onClose}>
            <CloseIcon />
          </button>
        </div>

        <div className="modal-body">
          <div className="generator-section">
            <div className="generator-preview">{password}</div>

            <div className="strength-indicator">
              <div className="strength-bar">
                <div className={`strength-fill ${getStrengthClass(strength)}`}></div>
              </div>
              <div className="strength-text">
                Strength: {strength} • Entropy: {entropy.toFixed(1)} bits
              </div>
            </div>
          </div>

          <div className="length-slider">
            <div className="length-header">
              <span className="option-label">Length</span>
              <span className="length-value">{length}</span>
            </div>
            <input
              type="range"
              className="slider"
              min="8"
              max="64"
              value={length}
              onChange={(e) => setLength(Number(e.target.value))}
            />
          </div>

          <div className="generator-options" style={{ marginTop: "20px" }}>
            <label className="option-item">
              <input
                type="checkbox"
                className="option-checkbox"
                checked={lowercase}
                onChange={(e) => setLowercase(e.target.checked)}
              />
              <span className="option-label">Lowercase (a-z)</span>
            </label>
            <label className="option-item">
              <input
                type="checkbox"
                className="option-checkbox"
                checked={uppercase}
                onChange={(e) => setUppercase(e.target.checked)}
              />
              <span className="option-label">Uppercase (A-Z)</span>
            </label>
            <label className="option-item">
              <input
                type="checkbox"
                className="option-checkbox"
                checked={digits}
                onChange={(e) => setDigits(e.target.checked)}
              />
              <span className="option-label">Digits (0-9)</span>
            </label>
            <label className="option-item">
              <input
                type="checkbox"
                className="option-checkbox"
                checked={special}
                onChange={(e) => setSpecial(e.target.checked)}
              />
              <span className="option-label">Special (!@#$)</span>
            </label>
            <label className="option-item">
              <input
                type="checkbox"
                className="option-checkbox"
                checked={excludeAmbiguous}
                onChange={(e) => setExcludeAmbiguous(e.target.checked)}
              />
              <span className="option-label">Exclude Similar</span>
            </label>
          </div>
        </div>

        <div className="modal-footer">
          <button className="btn btn-secondary" onClick={generate}>
            <RefreshIcon /> Regenerate
          </button>
          <button className="btn btn-primary" onClick={() => onCopy(password)}>
            <CopyIcon /> Copy Password
          </button>
        </div>
      </div>
    </div>
  );
}

// Change Master Password Modal
function ChangeMasterPasswordModal({
  onClose,
  onSuccess,
}: {
  onClose: () => void;
  onSuccess: () => void;
}) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    if (newPassword.length < 8) {
      setError("New master password must be at least 8 characters");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("New passwords do not match");
      return;
    }

    try {
      setLoading(true);
      const response = await invoke<CommandResponse<boolean>>("change_master_password", {
        currentPassword,
        newPassword,
      });
      if (response.success) {
        onSuccess();
      } else {
        setError(response.error || "Failed to change master password");
      }
    } catch {
      setError("Failed to change master password");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Change Master Password</h3>
          <button className="btn btn-icon" onClick={onClose}>
            <CloseIcon />
          </button>
        </div>

        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            {error && <div className="error-message">{error}</div>}

            <div className="form-group">
              <label className="form-label">Current Master Password</label>
              <input
                type="password"
                className="form-input"
                placeholder="Enter current master password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
                autoFocus
              />
            </div>

            <div className="form-group">
              <label className="form-label">New Master Password</label>
              <input
                type="password"
                className="form-input"
                placeholder="Strong master password (8+ chars)"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
                minLength={8}
              />
              <StrengthMeter password={newPassword} />
            </div>

            <div className="form-group">
              <label className="form-label">Confirm New Master Password</label>
              <input
                type="password"
                className="form-input"
                placeholder="Confirm new master password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                required
                minLength={8}
              />
            </div>
          </div>

          <div className="modal-footer">
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Re-encrypting..." : "Update Master Password"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

// Encrypted Backup & Restore Modal
function BackupModal({
  onClose,
  onImported,
  onExported,
}: {
  onClose: () => void;
  onImported: (count: number) => void;
  onExported: () => void;
}) {
  const [mode, setMode] = useState<"export" | "import">("export");
  const [backupPassword, setBackupPassword] = useState("");
  const [backupFileText, setBackupFileText] = useState("");
  const [backupFileName, setBackupFileName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleExport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const res = await invoke<CommandResponse<string>>("export_vault_backup", {
        backupPassword,
      });
      if (!res.success || !res.data) {
        setError(res.error || "Failed to export encrypted backup");
        return;
      }

      const blob = new Blob([res.data], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      const dateStr = new Date().toISOString().slice(0, 10);
      a.href = url;
      a.download = `securevault-backup-${dateStr}.svbackup.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setBackupPassword("");
      onExported();
    } catch {
      setError("Failed to export encrypted backup");
    } finally {
      setLoading(false);
    }
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setBackupFileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      setBackupFileText(typeof reader.result === "string" ? reader.result : "");
    };
    reader.readAsText(file);
  };

  const handleImport = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");
    if (!backupFileText) {
      setError("Please choose a .svbackup.json file first");
      return;
    }
    setLoading(true);
    try {
      const res = await invoke<CommandResponse<number>>("import_vault_backup", {
        backupJson: backupFileText,
        backupPassword,
      });
      if (res.success && typeof res.data === "number") {
        setBackupPassword("");
        onImported(res.data);
      } else {
        setError(res.error || "Failed to decrypt or import backup");
      }
    } catch {
      setError("Failed to decrypt or import backup");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Encrypted Backup & Restore</h3>
          <button className="btn btn-icon" onClick={onClose}>
            <CloseIcon />
          </button>
        </div>

        <form onSubmit={mode === "export" ? handleExport : handleImport}>
          <div className="modal-body">
            <div style={{ display: "flex", gap: "8px", marginBottom: "16px" }}>
              <button
                type="button"
                className={`btn ${mode === "export" ? "btn-primary" : "btn-secondary"}`}
                style={{ flex: 1 }}
                onClick={() => {
                  setMode("export");
                  setError("");
                }}
              >
                Export Backup
              </button>
              <button
                type="button"
                className={`btn ${mode === "import" ? "btn-primary" : "btn-secondary"}`}
                style={{ flex: 1 }}
                onClick={() => {
                  setMode("import");
                  setError("");
                }}
              >
                Import Backup
              </button>
            </div>

            {error && <div className="error-message">{error}</div>}

            {mode === "import" && (
              <div className="form-group">
                <label className="form-label">Backup File (.svbackup.json)</label>
                <input
                  type="file"
                  accept=".json,.svbackup.json"
                  className="form-input"
                  onChange={handleFileChange}
                  required
                />
                {backupFileName && (
                  <div className="strength-text" style={{ marginTop: "6px" }}>
                    Selected: {backupFileName}
                  </div>
                )}
              </div>
            )}

            <div className="form-group">
              <label className="form-label">
                {mode === "export" ? "Backup Encryption Password" : "Backup Password"}
              </label>
              <input
                type="password"
                className="form-input"
                placeholder={
                  mode === "export"
                    ? "Strong passphrase to encrypt backup"
                    : "Enter backup passphrase"
                }
                value={backupPassword}
                onChange={(e) => setBackupPassword(e.target.value)}
                required
                minLength={8}
              />
              {mode === "export" && <StrengthMeter password={backupPassword} />}
            </div>
          </div>

          <div className="modal-footer">
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading
                ? mode === "export"
                  ? "Encrypting..."
                  : "Importing..."
                : mode === "export"
                ? "Download Encrypted Backup"
                : "Import Entries"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export default App;
