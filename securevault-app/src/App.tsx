import { useState, useEffect, useCallback, useRef } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./App.css";

// Types
interface VaultStatus {
  initialized: boolean;
  unlocked: boolean;
  requires_keyfile: boolean;
  auto_lock_secs: number;
}

interface PasswordEntrySummary {
  id: number;
  site_name: string;
  site_url: string;
  username: string;
  notes: string;
  has_totp: boolean;
  created_at: string;
  updated_at: string;
}

interface EditablePasswordEntry extends PasswordEntrySummary {
  password: string;
  totp_secret: string;
}

interface VaultSummariesResponse {
  entries: PasswordEntrySummary[];
  corrupted_count: number;
}

interface TotpCode {
  code: string;
  remaining_seconds: number;
  period: number;
}

interface PasswordHistoryItem {
  id: number;
  password: string;
  changed_at: string;
}

interface HealthIssueEntry {
  id: number;
  site_name: string;
  username: string;
  detail: string;
}

interface VaultHealthReport {
  total_entries: number;
  totp_enabled_count: number;
  score: number;
  weak_entries: HealthIssueEntry[];
  reused_groups: HealthIssueEntry[][];
  old_entries: HealthIssueEntry[];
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
  <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" width="20" height="20">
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

function LiveTotpRow({
  entryId,
  onCopy,
}: {
  entryId: number;
  onCopy: (code: string) => void;
}) {
  const [totp, setTotp] = useState<TotpCode | null>(null);

  useEffect(() => {
    let active = true;
    const refresh = async () => {
      try {
        const res = await invoke<CommandResponse<TotpCode | null>>("get_entry_totp_code", {
          id: entryId,
        });
        if (active && res.success && res.data) {
          setTotp(res.data);
        }
      } catch {
        // Ignore transient polling errors
      }
    };
    refresh();
    const timer = window.setInterval(refresh, 1000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [entryId]);

  if (!totp) return null;

  const formatted =
    totp.code.length === 6 ? `${totp.code.slice(0, 3)} ${totp.code.slice(3)}` : totp.code;
  const pct = Math.round((totp.remaining_seconds / totp.period) * 100);

  return (
    <div className="card-field">
      <div style={{ flex: 1 }}>
        <div className="field-label">2FA Code ({totp.remaining_seconds}s)</div>
        <div className="field-value totp-code">{formatted}</div>
        <div className="totp-bar">
          <div
            className={`totp-bar-fill ${totp.remaining_seconds <= 5 ? "expiring" : ""}`}
            style={{ width: `${pct}%` }}
          />
        </div>
      </div>
      <button
        className="btn btn-icon"
        onClick={() => onCopy(totp.code)}
        title="Copy 2FA code"
      >
        <CopyIcon />
      </button>
    </div>
  );
}

// App component
function App() {
  const [vaultStatus, setVaultStatus] = useState<VaultStatus | null>(null);
  const [masterPassword, setMasterPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [keyfileContent, setKeyfileContent] = useState<string>("");
  const [keyfileName, setKeyfileName] = useState<string>("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);

  const [activeTab, setActiveTab] = useState<"vault" | "health">("vault");
  const [entries, setEntries] = useState<PasswordEntrySummary[]>([]);
  const [corruptedCount, setCorruptedCount] = useState(0);
  const [healthReport, setHealthReport] = useState<VaultHealthReport | null>(null);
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
          // Unfocused readText() blocked -> clear unconditionally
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
    setHealthReport(null);
    setRevealedSecrets({});
    setSelectedEntry(null);
    setPendingDelete(null);
    setMasterPassword("");
    setConfirmPassword("");
    setKeyfileContent("");
    setKeyfileName("");
    setActiveTab("vault");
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

  const loadHealthAudit = useCallback(async () => {
    try {
      const response = await invoke<CommandResponse<VaultHealthReport>>("audit_vault_health");
      if (response.success && response.data) {
        setHealthReport(response.data);
      }
    } catch (err) {
      console.error("Failed to run health audit:", err);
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

  useEffect(() => {
    if (!vaultStatus?.unlocked) return;

    let unlisten: (() => void) | null = null;
    listen("vault-updated", () => {
      loadSummaries();
      if (activeTab === "health") loadHealthAudit();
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
  }, [vaultStatus?.unlocked, activeTab, loadSummaries, loadHealthAudit, clearSensitiveUiState]);

  const handleKeyfilePick = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) {
      setKeyfileContent("");
      setKeyfileName("");
      return;
    }
    setKeyfileName(file.name);
    const reader = new FileReader();
    reader.onload = () => {
      setKeyfileContent(typeof reader.result === "string" ? reader.result : "");
    };
    reader.readAsText(file);
  };

  const handleGenerateKeyfile = async () => {
    try {
      const res = await invoke<CommandResponse<string>>("generate_keyfile");
      if (res.success && res.data) {
        setKeyfileContent(res.data);
        setKeyfileName("securevault.svkey");
        const blob = new Blob([res.data], { type: "text/plain" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "securevault.svkey";
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast("Key File generated & downloaded — store it safely!");
      }
    } catch {
      setError("Failed to generate key file");
    }
  };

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
        keyfileContent: keyfileContent || null,
      });
      if (response.success) {
        setVaultStatus({
          initialized: true,
          unlocked: true,
          requires_keyfile: Boolean(keyfileContent),
          auto_lock_secs: 300,
        });
        setMasterPassword("");
        setConfirmPassword("");
        setKeyfileContent("");
        setKeyfileName("");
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
        keyfileContent: keyfileContent || null,
      });
      if (response.success) {
        const statusRes = await invoke<CommandResponse<VaultStatus>>("get_vault_status");
        setVaultStatus(
          statusRes.success && statusRes.data
            ? statusRes.data
            : {
                initialized: true,
                unlocked: true,
                requires_keyfile: Boolean(vaultStatus?.requires_keyfile),
                auto_lock_secs: 300,
              }
        );
        setMasterPassword("");
        setKeyfileContent("");
        setKeyfileName("");
        await loadSummaries();
      } else {
        setMasterPassword("");
        setError(response.error || "Invalid master password or key file");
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
      setVaultStatus((prev) =>
        prev
          ? { ...prev, unlocked: false }
          : { initialized: true, unlocked: false, requires_keyfile: false, auto_lock_secs: 300 }
      );
      clearSensitiveUiState();
    } catch (err) {
      console.error("Failed to lock vault:", err);
    }
  };

  const handleAutoLockChange = async (secs: number) => {
    try {
      const res = await invoke<CommandResponse<number>>("set_auto_lock_timeout", { secs });
      if (res.success && typeof res.data === "number") {
        setVaultStatus((prev) => (prev ? { ...prev, auto_lock_secs: res.data! } : prev));
        showToast(`Auto-lock set to ${Math.round(res.data / 60)} min`);
      }
    } catch {
      showToast("Failed to update auto-lock timeout");
    }
  };

  const copyToClipboard = async (text: string, isSecret = false) => {
    try {
      await navigator.clipboard.writeText(text);
      if (isSecret) {
        showToast("Copied — clipboard clears in 30s");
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
      const [pwRes, totpRes] = await Promise.all([
        invoke<CommandResponse<string>>("get_password_secret", { id: entry.id }),
        invoke<CommandResponse<string | null>>("get_entry_totp_secret", { id: entry.id }),
      ]);
      if (pwRes.success && typeof pwRes.data === "string") {
        setSelectedEntry({
          ...entry,
          password: pwRes.data,
          totp_secret: totpRes.success && totpRes.data ? totpRes.data : "",
        });
        setShowAddModal(true);
      } else {
        showToast(pwRes.error || "Could not load entry for editing");
      }
    } catch {
      showToast("Could not load entry for editing");
    }
  };

  const openEditById = async (id: number) => {
    const found = entries.find((e) => e.id === id);
    if (found) {
      await openEditModal(found);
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
        if (activeTab === "health") await loadHealthAudit();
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
            Create a strong master password (and optional Key File) to protect your vault
          </p>

          {error && <div className="error-message">{error}</div>}

          <form onSubmit={handleSetup}>
            <div className="form-group">
              <label className="form-label">Master Password</label>
              <div className="password-input-wrapper">
                <input
                  type={showPassword ? "text" : "password"}
                  className="form-input"
                  placeholder="Enter strong master passphrase"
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

            <div className="form-group">
              <label className="form-label">Key File (Optional 2nd Factor)</label>
              <div style={{ display: "flex", gap: "8px", alignItems: "center" }}>
                <input
                  type="file"
                  className="form-input"
                  onChange={handleKeyfilePick}
                  style={{ flex: 1 }}
                />
                <button
                  type="button"
                  className="btn btn-secondary"
                  onClick={handleGenerateKeyfile}
                >
                  Generate
                </button>
              </div>
              {keyfileName && (
                <div className="strength-text" style={{ marginTop: "6px" }}>
                  Active Key File: {keyfileName}
                </div>
              )}
            </div>

            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Creating..." : "Create Vault"}
            </button>
          </form>
          {toast && <div className="toast-notification fade-in">{toast}</div>}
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
          <p className="auth-subtitle">
            {vaultStatus.requires_keyfile
              ? "Enter your master password and select your Key File to unlock"
              : "Enter your master password to unlock"}
          </p>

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

            {vaultStatus.requires_keyfile && (
              <div className="form-group">
                <label className="form-label">Key File (Required)</label>
                <input
                  type="file"
                  className="form-input"
                  onChange={handleKeyfilePick}
                  required
                />
                {keyfileName && (
                  <div className="strength-text" style={{ marginTop: "6px" }}>
                    Selected: {keyfileName}
                  </div>
                )}
              </div>
            )}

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
          <div
            className={`nav-item ${activeTab === "vault" ? "active" : ""}`}
            onClick={() => setActiveTab("vault")}
          >
            <KeyIcon />
            <span className="nav-text">All Passwords ({entries.length})</span>
          </div>
          <div
            className={`nav-item ${activeTab === "health" ? "active" : ""}`}
            onClick={() => {
              setActiveTab("health");
              loadHealthAudit();
            }}
          >
            <ShieldIcon />
            <span className="nav-text">Vault Health</span>
          </div>
        </nav>

        <div className="sidebar-footer" style={{ display: "flex", flexDirection: "column", gap: "8px" }}>
          <div className="autolock-row">
            <label className="field-label" htmlFor="autolock-select">Auto-lock</label>
            <select
              id="autolock-select"
              className="form-input autolock-select"
              value={vaultStatus?.auto_lock_secs || 300}
              onChange={(e) => handleAutoLockChange(Number(e.target.value))}
            >
              <option value={60}>1 min</option>
              <option value={300}>5 min</option>
              <option value={900}>15 min</option>
              <option value={1800}>30 min</option>
            </select>
          </div>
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
            <span className="nav-text">Master Password / Key</span>
          </button>
          <button className="btn btn-ghost" onClick={handleLock} style={{ width: "100%" }}>
            <LockIcon />
            <span className="nav-text">Lock Vault</span>
          </button>
        </div>
      </aside>

      <main className="main-content">
        {activeTab === "health" ? (
          <div>
            <header className="header">
              <h2>Vault Health Audit</h2>
              <div className="header-actions">
                <button className="btn btn-secondary" onClick={loadHealthAudit}>
                  <RefreshIcon /> Re-scan
                </button>
              </div>
            </header>

            {healthReport ? (
              <div className="health-view fade-in">
                <div className="health-summary-grid">
                  <div className="health-stat-card">
                    <div className="field-label">Security Score</div>
                    <div className="health-score">{healthReport.score}/100</div>
                  </div>
                  <div className="health-stat-card">
                    <div className="field-label">Weak Passwords</div>
                    <div className="health-stat-num">{healthReport.weak_entries.length}</div>
                  </div>
                  <div className="health-stat-card">
                    <div className="field-label">Reused Groups</div>
                    <div className="health-stat-num">{healthReport.reused_groups.length}</div>
                  </div>
                  <div className="health-stat-card">
                    <div className="field-label">2FA (TOTP) Enabled</div>
                    <div className="health-stat-num">
                      {healthReport.totp_enabled_count}/{healthReport.total_entries}
                    </div>
                  </div>
                </div>

                {healthReport.weak_entries.length > 0 && (
                  <section className="health-section">
                    <h3>Weak or Fair Passwords</h3>
                    {healthReport.weak_entries.map((item) => (
                      <div key={item.id} className="health-issue-row">
                        <div>
                          <strong>{item.site_name}</strong> · {item.username}
                          <div className="field-label">{item.detail}</div>
                        </div>
                        <button
                          className="btn btn-secondary"
                          onClick={() => openEditById(item.id)}
                        >
                          Fix Password
                        </button>
                      </div>
                    ))}
                  </section>
                )}

                {healthReport.reused_groups.length > 0 && (
                  <section className="health-section">
                    <h3>Reused Passwords</h3>
                    {healthReport.reused_groups.map((group, idx) => (
                      <div key={idx} className="health-group-box">
                        <div className="field-label" style={{ marginBottom: "8px" }}>
                          Shared password across {group.length} entries:
                        </div>
                        {group.map((item) => (
                          <div key={item.id} className="health-issue-row">
                            <div>
                              <strong>{item.site_name}</strong> · {item.username}
                            </div>
                            <button
                              className="btn btn-secondary"
                              onClick={() => openEditById(item.id)}
                            >
                              Change
                            </button>
                          </div>
                        ))}
                      </div>
                    ))}
                  </section>
                )}

                {healthReport.old_entries.length > 0 && (
                  <section className="health-section">
                    <h3>Aging Passwords (&gt; 180 days)</h3>
                    {healthReport.old_entries.map((item) => (
                      <div key={item.id} className="health-issue-row">
                        <div>
                          <strong>{item.site_name}</strong> · {item.username}
                          <div className="field-label">{item.detail}</div>
                        </div>
                        <button
                          className="btn btn-secondary"
                          onClick={() => openEditById(item.id)}
                        >
                          Rotate
                        </button>
                      </div>
                    ))}
                  </section>
                )}

                {healthReport.weak_entries.length === 0 &&
                  healthReport.reused_groups.length === 0 &&
                  healthReport.old_entries.length === 0 && (
                    <div className="empty-state">
                      <div className="empty-icon">🛡️</div>
                      <h3 className="empty-title">All passwords look healthy!</h3>
                      <p className="empty-description">
                        No weak, reused, or stale passwords detected in your vault.
                      </p>
                    </div>
                  )}
              </div>
            ) : (
              <div className="loading">
                <div className="spinner"></div>
              </div>
            )}
          </div>
        ) : (
          <>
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
                            title={
                              revealedSecrets[entry.id] !== undefined
                                ? "Hide password"
                                : "Reveal password"
                            }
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

                      {entry.has_totp && (
                        <LiveTotpRow
                          entryId={entry.id}
                          onCopy={(code) => copyToClipboard(code, true)}
                        />
                      )}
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
          </>
        )}
      </main>

      {showAddModal && (
        <AddPasswordModal
          entry={selectedEntry}
          onClose={() => {
            setShowAddModal(false);
            setSelectedEntry(null);
          }}
          onCopySecret={(secret) => copyToClipboard(secret, true)}
          onSave={async () => {
            await loadSummaries();
            if (activeTab === "health") await loadHealthAudit();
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
          requiresKeyfile={Boolean(vaultStatus?.requires_keyfile)}
          onClose={() => setShowChangeMasterModal(false)}
          onSuccess={async () => {
            setShowChangeMasterModal(false);
            const statusRes = await invoke<CommandResponse<VaultStatus>>("get_vault_status");
            if (statusRes.success && statusRes.data) setVaultStatus(statusRes.data);
            showToast("Master key rotated instantly via envelope DEK re-wrap");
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
                This also deletes its password history and cannot be undone.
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

// Add/Edit Password Modal (with TOTP 2FA secret + encrypted Password History)
function AddPasswordModal({
  entry,
  onClose,
  onSave,
  onCopySecret,
}: {
  entry: EditablePasswordEntry | null;
  onClose: () => void;
  onSave: () => void;
  onCopySecret: (secret: string) => void;
}) {
  const [siteName, setSiteName] = useState(entry?.site_name || "");
  const [siteUrl, setSiteUrl] = useState(entry?.site_url || "");
  const [username, setUsername] = useState(entry?.username || "");
  const [password, setPassword] = useState(entry?.password || "");
  const [notes, setNotes] = useState(entry?.notes || "");
  const [totpSecret, setTotpSecret] = useState(entry?.totp_secret || "");
  const [history, setHistory] = useState<PasswordHistoryItem[]>([]);
  const [showHistory, setShowHistory] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!entry) return;
    invoke<CommandResponse<PasswordHistoryItem[]>>("get_password_history", {
      entryId: entry.id,
    })
      .then((res) => {
        if (res.success && res.data) {
          setHistory(res.data);
        }
      })
      .catch(() => {});
  }, [entry]);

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
      const normalizedTotp = totpSecret.trim() ? totpSecret.trim() : null;
      if (entry) {
        const response = await invoke<CommandResponse<boolean>>("update_password", {
          id: entry.id,
          siteName,
          siteUrl,
          username,
          password,
          notes,
          totpSecret: normalizedTotp,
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
          totpSecret: normalizedTotp,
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
              <label className="form-label">Authenticator Key / TOTP (Optional)</label>
              <input
                type="text"
                className="form-input"
                placeholder="Base32 secret or otpauth://totp/..."
                value={totpSecret}
                onChange={(e) => setTotpSecret(e.target.value)}
              />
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

            {entry && history.length > 0 && (
              <div className="form-group">
                <button
                  type="button"
                  className="btn btn-ghost"
                  onClick={() => setShowHistory(!showHistory)}
                >
                  {showHistory
                    ? `Hide Password History (${history.length})`
                    : `Show Password History (${history.length})`}
                </button>
                {showHistory && (
                  <div className="history-list">
                    {history.map((h) => (
                      <div key={h.id} className="history-row">
                        <div>
                          <div className="field-value">••••••••••••</div>
                          <div className="field-label">{h.changed_at} UTC</div>
                        </div>
                        <button
                          type="button"
                          className="btn btn-icon"
                          onClick={() => onCopySecret(h.password)}
                          title="Copy old password"
                        >
                          <CopyIcon />
                        </button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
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

// Password & Diceware Passphrase Generator Modal
function GeneratorModal({
  onClose,
  onCopy,
}: {
  onClose: () => void;
  onCopy: (password: string) => void;
}) {
  const [mode, setMode] = useState<"password" | "passphrase">("password");
  const [password, setPassword] = useState("");
  const [strength, setStrength] = useState("");
  const [entropy, setEntropy] = useState(0);

  // Random password options
  const [length, setLength] = useState(24);
  const [lowercase, setLowercase] = useState(true);
  const [uppercase, setUppercase] = useState(true);
  const [digits, setDigits] = useState(true);
  const [special, setSpecial] = useState(true);
  const [excludeAmbiguous, setExcludeAmbiguous] = useState(true);

  // Diceware passphrase options
  const [wordCount, setWordCount] = useState(6);
  const [separator, setSeparator] = useState("-");
  const [capitalize, setCapitalize] = useState(true);
  const [includeNumber, setIncludeNumber] = useState(true);

  const generate = useCallback(async () => {
    try {
      const response =
        mode === "password"
          ? await invoke<CommandResponse<GeneratedPassword>>("generate_password", {
              length,
              lowercase,
              uppercase,
              digits,
              special,
              excludeAmbiguous,
            })
          : await invoke<CommandResponse<GeneratedPassword>>("generate_passphrase", {
              wordCount,
              separator,
              capitalize,
              includeNumber,
            });
      if (response.success && response.data) {
        setPassword(response.data.password);
        setStrength(response.data.strength);
        setEntropy(response.data.entropy);
      }
    } catch (err) {
      console.error("Failed to generate:", err);
    }
  }, [
    mode,
    length,
    lowercase,
    uppercase,
    digits,
    special,
    excludeAmbiguous,
    wordCount,
    separator,
    capitalize,
    includeNumber,
  ]);

  useEffect(() => {
    generate();
  }, [generate]);

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Password & Passphrase Generator</h3>
          <button className="btn btn-icon" onClick={onClose}>
            <CloseIcon />
          </button>
        </div>

        <div className="modal-body">
          <div style={{ display: "flex", gap: "8px", marginBottom: "16px" }}>
            <button
              type="button"
              className={`btn ${mode === "password" ? "btn-primary" : "btn-secondary"}`}
              style={{ flex: 1 }}
              onClick={() => setMode("password")}
            >
              Random Password
            </button>
            <button
              type="button"
              className={`btn ${mode === "passphrase" ? "btn-primary" : "btn-secondary"}`}
              style={{ flex: 1 }}
              onClick={() => setMode("passphrase")}
            >
              Diceware Passphrase
            </button>
          </div>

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

          {mode === "password" ? (
            <>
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
            </>
          ) : (
            <>
              <div className="length-slider">
                <div className="length-header">
                  <span className="option-label">Words</span>
                  <span className="length-value">{wordCount}</span>
                </div>
                <input
                  type="range"
                  className="slider"
                  min="4"
                  max="10"
                  value={wordCount}
                  onChange={(e) => setWordCount(Number(e.target.value))}
                />
              </div>

              <div className="form-group" style={{ marginTop: "16px" }}>
                <label className="form-label">Word Separator</label>
                <select
                  className="form-input"
                  value={separator}
                  onChange={(e) => setSeparator(e.target.value)}
                >
                  <option value="-">Hyphen (-)</option>
                  <option value="_">Underscore (_)</option>
                  <option value=".">Dot (.)</option>
                  <option value=" ">Space ( )</option>
                </select>
              </div>

              <div className="generator-options" style={{ marginTop: "12px" }}>
                <label className="option-item">
                  <input
                    type="checkbox"
                    className="option-checkbox"
                    checked={capitalize}
                    onChange={(e) => setCapitalize(e.target.checked)}
                  />
                  <span className="option-label">Capitalize Words</span>
                </label>
                <label className="option-item">
                  <input
                    type="checkbox"
                    className="option-checkbox"
                    checked={includeNumber}
                    onChange={(e) => setIncludeNumber(e.target.checked)}
                  />
                  <span className="option-label">Include Number</span>
                </label>
              </div>
            </>
          )}
        </div>

        <div className="modal-footer">
          <button className="btn btn-secondary" onClick={generate}>
            <RefreshIcon /> Regenerate
          </button>
          <button className="btn btn-primary" onClick={() => onCopy(password)}>
            <CopyIcon /> Copy
          </button>
        </div>
      </div>
    </div>
  );
}

// Change Master Password & Key File Modal (O(1) Envelope DEK re-wrap)
function ChangeMasterPasswordModal({
  requiresKeyfile,
  onClose,
  onSuccess,
}: {
  requiresKeyfile: boolean;
  onClose: () => void;
  onSuccess: () => void;
}) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [currentKeyfile, setCurrentKeyfile] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [newKeyfile, setNewKeyfile] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const readFileText = (
    e: React.ChangeEvent<HTMLInputElement>,
    setter: (val: string) => void
  ) => {
    const file = e.target.files?.[0];
    if (!file) {
      setter("");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => setter(typeof reader.result === "string" ? reader.result : "");
    reader.readAsText(file);
  };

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
        currentKeyfile: currentKeyfile || null,
        newPassword,
        newKeyfile: newKeyfile || null,
      });
      if (response.success) {
        onSuccess();
      } else {
        setError(response.error || "Failed to update master key");
      }
    } catch {
      setError("Failed to update master key");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal fade-in" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Rotate Master Password & Key File</h3>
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

            {requiresKeyfile && (
              <div className="form-group">
                <label className="form-label">Current Key File (Required)</label>
                <input
                  type="file"
                  className="form-input"
                  onChange={(e) => readFileText(e, setCurrentKeyfile)}
                  required
                />
              </div>
            )}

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

            <div className="form-group">
              <label className="form-label">New Key File (Optional — leave empty for password-only)</label>
              <input
                type="file"
                className="form-input"
                onChange={(e) => readFileText(e, setNewKeyfile)}
              />
            </div>
          </div>

          <div className="modal-footer">
            <button type="button" className="btn btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? "Rotating..." : "Update Master Key"}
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
