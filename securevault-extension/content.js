/**
 * SecureVault - Content Script (Security Hardened)
 * - Refuses to activate on insecure HTTP pages (except localhost / 127.0.0.1)
 * - Renders overlay inside a CLOSED Shadow DOM so page JS cannot inspect or click it
 * - Requires event.isTrusted on both field trigger and overlay selection
 * - Fetches only credential summaries on open; retrieves a single secret only on trusted click
 */

(function () {
    "use strict";

    if (window.__securevault_injected) return;
    window.__securevault_injected = true;

    const HOST_TAG = "securevault-overlay-host";
    let currentField = null;
    let overlayHost = null;
    let shadowRoot = null;

    function isSecurePage() {
        const proto = window.location.protocol;
        const host = window.location.hostname;
        if (proto === "https:") return true;
        if (proto === "http:" && (host === "localhost" || host === "127.0.0.1" || host === "::1")) {
            return true;
        }
        return false;
    }

    const OVERLAY_STYLES = `
      :host { all: initial; }
      .sv-overlay-container {
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        background: #161b22;
        color: #f0f6fc;
        border: 1px solid #30363d;
        border-radius: 10px;
        box-shadow: 0 12px 32px rgba(0, 0, 0, 0.55);
        overflow: hidden;
        font-size: 13px;
      }
      .sv-header {
        display: flex;
        align-items: center;
        gap: 8px;
        padding: 10px 12px;
        background: #0d1117;
        border-bottom: 1px solid #30363d;
      }
      .sv-title { font-weight: 600; font-size: 13px; }
      .sv-badge {
        margin-left: auto;
        font-size: 11px;
        padding: 2px 7px;
        border-radius: 99px;
        background: rgba(88, 166, 255, 0.15);
        color: #58a6ff;
      }
      .sv-content { padding: 8px; max-height: 240px; overflow-y: auto; }
      .sv-loading, .sv-empty { text-align: center; padding: 14px 10px; color: #8b949e; }
      .sv-hint { font-size: 11px; margin-top: 4px; color: #6e7681; }
      .sv-entry {
        display: flex;
        align-items: center;
        gap: 10px;
        padding: 8px 10px;
        border-radius: 6px;
        cursor: pointer;
        transition: background 0.12s;
      }
      .sv-entry:hover { background: #21262d; }
      .sv-entry-icon {
        width: 28px; height: 28px; border-radius: 6px;
        background: #238636; color: #fff; font-weight: 600;
        display: flex; align-items: center; justify-content: center;
        flex-shrink: 0;
      }
      .sv-entry-username { font-weight: 500; color: #f0f6fc; }
      .sv-entry-site { font-size: 11px; color: #8b949e; }
      .sv-generated { padding: 6px; }
      .sv-password-preview {
        font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
        background: #0d1117;
        border: 1px solid #30363d;
        border-radius: 6px;
        padding: 8px;
        word-break: break-all;
        margin-bottom: 8px;
      }
      .sv-actions { display: flex; gap: 6px; margin-bottom: 8px; }
      .sv-btn {
        flex: 1; padding: 7px 10px; border-radius: 6px; border: none;
        font-size: 12px; font-weight: 600; cursor: pointer;
      }
      .sv-btn-primary { background: #238636; color: #fff; }
      .sv-btn-primary:hover { background: #2ea043; }
      .sv-btn-secondary { background: #21262d; color: #c9d1d9; border: 1px solid #30363d; }
      .sv-save-check { display: flex; align-items: center; gap: 6px; font-size: 12px; color: #8b949e; }
    `;

    function detectFormType(passwordField) {
        const form = passwordField.closest("form");
        const formHTML = form ? form.innerHTML.toLowerCase() : "";
        const actionUrl = form ? (form.action || "").toLowerCase() : "";
        const autocomplete = (passwordField.getAttribute("autocomplete") || "").toLowerCase();

        if (autocomplete === "new-password") return "signup";

        const signupKeywords = [
            "sign up",
            "signup",
            "register",
            "create account",
            "confirm password",
            "repeat password",
            "retype password",
        ];

        const passwordFields = form
            ? form.querySelectorAll('input[type="password"]')
            : document.querySelectorAll('input[type="password"]');

        const isSignup =
            passwordFields.length > 1 ||
            signupKeywords.some(
                (kw) => formHTML.includes(kw) || actionUrl.includes(kw.replace(" ", ""))
            );

        return isSignup ? "signup" : "login";
    }

    function createOverlay(field, formType) {
        if (!isSecurePage()) return;
        removeOverlay();

        overlayHost = document.createElement("div");
        overlayHost.setAttribute("data-sv-host", HOST_TAG);
        const rect = field.getBoundingClientRect();
        overlayHost.style.position = "fixed";
        overlayHost.style.left = `${rect.left}px`;
        overlayHost.style.top = `${rect.bottom + 4}px`;
        overlayHost.style.zIndex = "2147483647";
        overlayHost.style.width = `${Math.max(rect.width, 300)}px`;

        // Closed shadow root prevents page JavaScript from reading or clicking inside overlay
        shadowRoot = overlayHost.attachShadow({ mode: "closed" });

        const style = document.createElement("style");
        style.textContent = OVERLAY_STYLES;
        shadowRoot.appendChild(style);

        const wrapper = document.createElement("div");
        wrapper.innerHTML =
            formType === "login" ? createLoginOverlay() : createSignupOverlay();
        shadowRoot.appendChild(wrapper);

        document.body.appendChild(overlayHost);

        if (formType === "login") {
            loadSavedPasswords(field);
        } else {
            generateNewPassword();
        }

        document.addEventListener("click", handleOutsideClick);
    }

    function createLoginOverlay() {
        return `
      <div class="sv-overlay-container">
        <div class="sv-header">
          <span>🔐</span>
          <span class="sv-title">SecureVault</span>
        </div>
        <div class="sv-content" id="sv-content">
          <div class="sv-loading">Loading saved logins...</div>
        </div>
      </div>
    `;
    }

    function createSignupOverlay() {
        return `
      <div class="sv-overlay-container">
        <div class="sv-header">
          <span>🔐</span>
          <span class="sv-title">SecureVault</span>
          <span class="sv-badge">New Account</span>
        </div>
        <div class="sv-content" id="sv-content">
          <div class="sv-loading">Generating secure password...</div>
        </div>
      </div>
    `;
    }

    function loadSavedPasswords(field) {
        chrome.runtime.sendMessage({ action: "getPasswords" }, (response) => {
            if (!shadowRoot) return;
            const content = shadowRoot.getElementById("sv-content");
            if (!content) return;

            if (chrome.runtime.lastError || !response || !response.success) {
                const errText =
                    (response && response.error) ||
                    "Make sure the desktop app is running and unlocked";
                content.innerHTML = `
          <div class="sv-empty">
            <p>SecureVault unavailable</p>
            <p class="sv-hint">${escapeHtml(errText)}</p>
          </div>
        `;
                return;
            }

            const entries = response.data || [];
            if (entries.length === 0) {
                content.innerHTML = `
          <div class="sv-empty">
            <p>No passwords saved for this site</p>
            <p class="sv-hint">Add one in the SecureVault desktop app</p>
          </div>
        `;
                return;
            }

            content.innerHTML = entries
                .map(
                    (entry, i) => `
        <div class="sv-entry" data-index="${i}">
          <div class="sv-entry-icon">${escapeHtml((entry.site_name || "?").charAt(0).toUpperCase())}</div>
          <div class="sv-entry-info">
            <div class="sv-entry-username">${escapeHtml(entry.username)}</div>
            <div class="sv-entry-site">${escapeHtml(entry.site_name)}</div>
          </div>
        </div>
      `
                )
                .join("");

            content.querySelectorAll(".sv-entry").forEach((el, i) => {
                el.addEventListener("click", (evt) => {
                    // Reject synthetic/programmatic clicks from page scripts
                    if (!evt.isTrusted) return;
                    const summary = entries[i];
                    chrome.runtime.sendMessage(
                        { action: "getPasswordSecret", entryId: summary.id },
                        (secretRes) => {
                            if (secretRes && secretRes.success && typeof secretRes.data === "string") {
                                fillCredentials(field, {
                                    username: summary.username,
                                    password: secretRes.data,
                                });
                            }
                            removeOverlay();
                        }
                    );
                });
            });
        });
    }

    function generateNewPassword() {
        chrome.runtime.sendMessage({ action: "generatePassword", length: 24 }, (response) => {
            if (!shadowRoot) return;
            const content = shadowRoot.getElementById("sv-content");
            if (!content) return;

            if (chrome.runtime.lastError || !response || !response.success) {
                content.innerHTML = `
          <div class="sv-empty">
            <p>Could not connect to SecureVault</p>
            <p class="sv-hint">Make sure the desktop app is running</p>
          </div>
        `;
                return;
            }

            const generated = response.data;
            content.innerHTML = `
        <div class="sv-generated">
          <div class="sv-password-preview">${escapeHtml(generated.password)}</div>
          <div class="sv-actions">
            <button class="sv-btn sv-btn-primary" id="sv-use-password">Use This Password</button>
            <button class="sv-btn sv-btn-secondary" id="sv-regenerate">Regenerate</button>
          </div>
          <label class="sv-save-check">
            <input type="checkbox" id="sv-save-to-vault" checked>
            <span>Save to SecureVault</span>
          </label>
        </div>
      `;

            const useBtn = shadowRoot.getElementById("sv-use-password");
            const regenBtn = shadowRoot.getElementById("sv-regenerate");

            if (useBtn) {
                useBtn.addEventListener("click", (evt) => {
                    if (!evt.isTrusted || !currentField) return;
                    fillPassword(currentField, generated.password);

                    const saveCheckbox = shadowRoot && shadowRoot.getElementById("sv-save-to-vault");
                    if (saveCheckbox && saveCheckbox.checked) {
                        const form = currentField.closest("form");
                        const usernameField = findUsernameField(form);
                        const username = usernameField ? usernameField.value : "";

                        chrome.runtime.sendMessage({
                            action: "savePassword",
                            siteName: document.title || window.location.hostname,
                            siteUrl: window.location.origin,
                            username: username,
                            password: generated.password,
                        });
                    }
                    removeOverlay();
                });
            }

            if (regenBtn) {
                regenBtn.addEventListener("click", (evt) => {
                    if (!evt.isTrusted) return;
                    generateNewPassword();
                });
            }
        });
    }

    function fillCredentials(passwordField, entry) {
        const form = passwordField.closest("form");
        const usernameField = findUsernameField(form);
        if (usernameField) {
            setFieldValue(usernameField, entry.username);
        }
        setFieldValue(passwordField, entry.password);
    }

    function fillPassword(field, password) {
        setFieldValue(field, password);
        const form = field.closest("form");
        if (form) {
            form.querySelectorAll('input[type="password"]').forEach((pf) => {
                setFieldValue(pf, password);
            });
        }
    }

    function setFieldValue(field, value) {
        const nativeInputValueSetter = Object.getOwnPropertyDescriptor(
            window.HTMLInputElement.prototype,
            "value"
        ).set;
        nativeInputValueSetter.call(field, value);
        field.dispatchEvent(new Event("input", { bubbles: true }));
        field.dispatchEvent(new Event("change", { bubbles: true }));
    }

    function findUsernameField(form) {
        if (!form) return null;
        const selectors = [
            'input[type="email"]',
            'input[autocomplete="username"]',
            'input[autocomplete="email"]',
            'input[name*="user"]',
            'input[name*="email"]',
            'input[name*="login"]',
            'input[id*="user"]',
            'input[id*="email"]',
            'input[type="text"]',
        ];
        for (const selector of selectors) {
            const field = form.querySelector(selector);
            if (field && field.type !== "password" && field.type !== "hidden") {
                return field;
            }
        }
        return null;
    }

    function removeOverlay() {
        if (overlayHost) {
            overlayHost.remove();
            overlayHost = null;
            shadowRoot = null;
        }
        document.removeEventListener("click", handleOutsideClick);
    }

    function handleOutsideClick(e) {
        if (overlayHost && e.target !== overlayHost && e.target !== currentField) {
            removeOverlay();
        }
    }

    function escapeHtml(str) {
        const div = document.createElement("div");
        div.textContent = str == null ? "" : String(str);
        return div.innerHTML;
    }

    function watchPasswordFields() {
        if (!isSecurePage()) return;

        document.querySelectorAll('input[type="password"]').forEach(attachToField);

        const observer = new MutationObserver((mutations) => {
            mutations.forEach((mutation) => {
                mutation.addedNodes.forEach((node) => {
                    if (node.nodeType === 1) {
                        if (node.matches && node.matches('input[type="password"]')) {
                            attachToField(node);
                        }
                        if (node.querySelectorAll) {
                            node.querySelectorAll('input[type="password"]').forEach(attachToField);
                        }
                    }
                });
            });
        });

        observer.observe(document.body, { childList: true, subtree: true });
    }

    function attachToField(field) {
        if (field.__securevault_attached) return;
        field.__securevault_attached = true;

        // Require trusted user interaction (click or focus) so hidden page scripts cannot trigger overlay
        field.addEventListener("click", (evt) => {
            if (!evt.isTrusted) return;
            currentField = field;
            const formType = detectFormType(field);
            createOverlay(field, formType);
        });
    }

    // Listen for direct autofill commands triggered explicitly from the isolated extension popup
    chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
        if (request && request.action === "autofill") {
            if (!isSecurePage()) {
                sendResponse({ success: false, error: "Refusing autofill on insecure HTTP page" });
                return;
            }
            const targetPasswordField =
                currentField || document.querySelector('input[type="password"]');

            if (targetPasswordField) {
                fillCredentials(targetPasswordField, {
                    username: request.username || "",
                    password: request.password || "",
                });
                removeOverlay();
                sendResponse({ success: true });
            } else {
                sendResponse({ success: false, error: "No password field found on page" });
            }
        }
    });

    if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", watchPasswordFields);
    } else {
        watchPasswordFields();
    }
})();
