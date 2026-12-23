/**
 * SecureVault Extension Popup Script (Security Hardened)
 * - Lists metadata summaries only (never stores plaintext passwords in DOM attributes)
 * - Fetches a single entry's secret on-demand only when clicked to Copy or Autofill
 */

document.addEventListener("DOMContentLoaded", () => {
    const searchInput = document.getElementById("search-input");
    const passwordList = document.getElementById("password-list");
    const generateBtn = document.getElementById("generate-btn");
    const openAppBtn = document.getElementById("open-app-btn");
    const connectionStatus = document.getElementById("connection-status");

    let allSummaries = [];
    let showingGenerator = false;

    checkConnection();
    loadPasswords();

    searchInput.addEventListener("input", filterPasswords);
    generateBtn.addEventListener("click", toggleGenerator);
    openAppBtn.addEventListener("click", () => {
        checkConnection();
        loadPasswords();
    });

    function checkConnection() {
        chrome.runtime.sendMessage({ action: "checkConnection" }, (response) => {
            if (chrome.runtime.lastError || !response) {
                setConnectionStatus("disconnected", "Desktop app not connected");
                return;
            }

            if (response.success && response.unlocked) {
                setConnectionStatus("connected", "Connected — Vault unlocked");
            } else if (response.success && !response.unlocked) {
                setConnectionStatus("disconnected", "Vault locked — unlock in desktop app");
            } else {
                setConnectionStatus("disconnected", response.error || "Desktop app not running");
            }
        });
    }

    function setConnectionStatus(status, text) {
        connectionStatus.className = `status-bar status-${status}`;
        connectionStatus.querySelector(".status-text").textContent = text;
    }

    function loadPasswords() {
        chrome.runtime.sendMessage({ action: "getAllPasswords" }, (response) => {
            if (chrome.runtime.lastError || !response || !response.success) {
                const errMsg =
                    (response && response.error) ||
                    "Make sure the desktop app is running and unlocked";
                passwordList.innerHTML = `
          <div class="empty-state">
            <p>Vault unavailable</p>
            <p class="hint">${escapeHtml(errMsg)}</p>
          </div>
        `;
                return;
            }

            allSummaries = response.data || [];
            renderPasswords(allSummaries);
        });
    }

    function fetchSecret(entryId) {
        return new Promise((resolve) => {
            chrome.runtime.sendMessage(
                { action: "getPasswordSecret", entryId },
                (response) => {
                    if (chrome.runtime.lastError || !response || !response.success) {
                        resolve(null);
                    } else {
                        resolve(response.data);
                    }
                }
            );
        });
    }

    function renderPasswords(summaries) {
        if (summaries.length === 0) {
            passwordList.innerHTML = `
        <div class="empty-state">
          <p>No passwords found</p>
          <p class="hint">Add passwords via the desktop app</p>
        </div>
      `;
            return;
        }

        passwordList.innerHTML = summaries
            .map(
                (entry, i) => `
      <div class="password-item" data-index="${i}">
        <div class="item-icon">${escapeHtml((entry.site_name || "?").charAt(0).toUpperCase())}</div>
        <div class="item-info">
          <div class="item-name">${escapeHtml(entry.site_name)}</div>
          <div class="item-username">${escapeHtml(entry.username)}</div>
        </div>
        <button class="item-copy" data-id="${Number(entry.id)}" title="Copy password">
          <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16">
            <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
            <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"></path>
          </svg>
        </button>
      </div>
    `
            )
            .join("");

        // On-demand copy handler (secret never stored in DOM)
        passwordList.querySelectorAll(".item-copy").forEach((btn) => {
            btn.addEventListener("click", async (e) => {
                e.stopPropagation();
                const entryId = Number(btn.getAttribute("data-id"));
                const secret = await fetchSecret(entryId);
                if (typeof secret !== "string") return;

                copyToClipboard(secret);

                btn.innerHTML = `
          <svg viewBox="0 0 24 24" fill="none" stroke="#3fb950" stroke-width="2" width="16" height="16">
            <polyline points="20 6 9 17 4 12"></polyline>
          </svg>
        `;
                setTimeout(() => {
                    btn.innerHTML = `
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="16" height="16">
              <rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect>
              <path d="M5 15H4a2 2 0 01-2-2V4a2 2 0 012-2h9a2 2 0 012 2v1"></path>
            </svg>
          `;
                }, 1500);
            });
        });

        // On-demand autofill handler
        passwordList.querySelectorAll(".password-item").forEach((item, i) => {
            item.addEventListener("click", async () => {
                const entry = summaries[i];
                const secret = await fetchSecret(entry.id);
                if (typeof secret !== "string") return;

                chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
                    if (tabs[0]) {
                        chrome.tabs.sendMessage(tabs[0].id, {
                            action: "autofill",
                            username: entry.username,
                            password: secret,
                        });
                        window.close();
                    }
                });
            });
        });
    }

    function filterPasswords() {
        const query = searchInput.value.toLowerCase();
        if (!query) {
            renderPasswords(allSummaries);
            return;
        }

        const filtered = allSummaries.filter(
            (p) =>
                p.site_name.toLowerCase().includes(query) ||
                p.site_url.toLowerCase().includes(query) ||
                p.username.toLowerCase().includes(query)
        );
        renderPasswords(filtered);
    }

    function toggleGenerator() {
        if (showingGenerator) {
            showingGenerator = false;
            generateBtn.textContent = "Generate";
            renderPasswords(allSummaries);
            return;
        }

        showingGenerator = true;
        generatePassword();
    }

    function generatePassword() {
        passwordList.innerHTML = `
      <div class="loading"><div class="spinner"></div></div>
    `;

        chrome.runtime.sendMessage(
            { action: "generatePassword", length: 24 },
            (response) => {
                if (chrome.runtime.lastError || !response || !response.success) {
                    passwordList.innerHTML = `
            <div class="empty-state">
              <p>Cannot generate password</p>
              <p class="hint">Make sure the desktop app is running</p>
            </div>
          `;
                    return;
                }

                const generated = response.data;
                passwordList.innerHTML = `
          <div class="generated-container">
            <div class="generated-password">${escapeHtml(generated.password)}</div>
            <div class="gen-actions">
              <button class="gen-btn gen-btn-copy" id="copy-gen">Copy</button>
              <button class="gen-btn gen-btn-regen" id="regen">Regenerate</button>
            </div>
          </div>
        `;

                document.getElementById("copy-gen").addEventListener("click", () => {
                    copyToClipboard(generated.password);
                    document.getElementById("copy-gen").textContent = "Copied!";
                    setTimeout(() => {
                        const btn = document.getElementById("copy-gen");
                        if (btn) btn.textContent = "Copy";
                    }, 1500);
                });

                document.getElementById("regen").addEventListener("click", generatePassword);
            }
        );
    }

    function copyToClipboard(text) {
        navigator.clipboard.writeText(text).catch(() => {
            const textarea = document.createElement("textarea");
            textarea.value = text;
            document.body.appendChild(textarea);
            textarea.select();
            document.execCommand("copy");
            document.body.removeChild(textarea);
        });
    }

    function escapeHtml(str) {
        const div = document.createElement("div");
        div.textContent = str == null ? "" : String(str);
        return div.innerHTML;
    }
});
