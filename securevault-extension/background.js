/**
 * SecureVault - Background Service Worker (Manifest V3)
 * Security hardened:
 * - Validates sender.url (never trusts content-script-supplied URLs)
 * - Blocks autofill on insecure HTTP pages (except localhost / 127.0.0.1)
 * - Returns metadata summaries for listings; fetches single secrets only on-demand
 */

const NATIVE_HOST_NAME = "com.securevault.app";

// Connection state
let nativePort = null;
let isConnected = false;
let pendingRequests = new Map();
let requestId = 0;

/**
 * Only permit credential lookup/autofill on HTTPS or local loopback origins
 */
function isSecureAutofillUrl(rawUrl) {
    if (!rawUrl || typeof rawUrl !== "string") return false;
    try {
        const parsed = new URL(rawUrl);
        if (parsed.protocol === "https:") return true;
        if (
            parsed.protocol === "http:" &&
            (parsed.hostname === "localhost" ||
                parsed.hostname === "127.0.0.1" ||
                parsed.hostname === "[::1]")
        ) {
            return true;
        }
        return false;
    } catch {
        return false;
    }
}

/**
 * Update extension action badge based on connection/unlock status
 */
function updateBadge(connected, unlocked = true) {
    if (connected && unlocked) {
        chrome.action.setBadgeText({ text: "" });
    } else if (connected && !unlocked) {
        chrome.action.setBadgeText({ text: "🔒" });
        chrome.action.setBadgeBackgroundColor({ color: "#d29922" });
    } else {
        chrome.action.setBadgeText({ text: "!" });
        chrome.action.setBadgeBackgroundColor({ color: "#f85149" });
    }
}

/**
 * Connect to the native messaging host
 */
function connectToNativeHost() {
    if (nativePort && isConnected) {
        return true;
    }

    try {
        nativePort = chrome.runtime.connectNative(NATIVE_HOST_NAME);
        isConnected = true;

        nativePort.onMessage.addListener((message) => {
            handleNativeMessage(message);
        });

        nativePort.onDisconnect.addListener(() => {
            const errMsg = chrome.runtime.lastError
                ? chrome.runtime.lastError.message
                : "Disconnected from desktop app";
            isConnected = false;
            nativePort = null;
            updateBadge(false, false);

            pendingRequests.forEach((resolve) => {
                resolve({ success: false, error: errMsg });
            });
            pendingRequests.clear();
        });

        return true;
    } catch (err) {
        console.error("Failed to connect to native host:", err);
        isConnected = false;
        nativePort = null;
        updateBadge(false, false);
        return false;
    }
}

/**
 * Send a message to the native host and await its response
 */
function sendNativeMessage(action, data = {}) {
    return new Promise((resolve) => {
        if (!isConnected || !nativePort) {
            if (!connectToNativeHost()) {
                resolve({
                    success: false,
                    error: "Cannot connect to SecureVault native host. Run the host installer first.",
                });
                return;
            }
        }

        const id = ++requestId;
        const message = { id, action, ...data };

        pendingRequests.set(id, resolve);

        setTimeout(() => {
            if (pendingRequests.has(id)) {
                pendingRequests.delete(id);
                resolve({ success: false, error: "Request timed out" });
            }
        }, 10000);

        try {
            nativePort.postMessage(message);
        } catch (err) {
            pendingRequests.delete(id);
            isConnected = false;
            nativePort = null;
            updateBadge(false, false);
            resolve({ success: false, error: "Failed to send message to native host" });
        }
    });
}

/**
 * Handle messages from the native host
 */
function handleNativeMessage(message) {
    if (message && message.id && pendingRequests.has(message.id)) {
        pendingRequests.get(message.id)(message);
        pendingRequests.delete(message.id);
    }
}

/**
 * Check real desktop app + vault status over IPC
 */
async function probeDesktopStatus() {
    const res = await sendNativeMessage("status");
    if (res && res.success && res.data) {
        updateBadge(true, Boolean(res.data.unlocked));
        return {
            success: true,
            connected: true,
            initialized: Boolean(res.data.initialized),
            unlocked: Boolean(res.data.unlocked),
        };
    }
    updateBadge(false, false);
    return {
        success: false,
        connected: false,
        unlocked: false,
        error: (res && res.error) || "SecureVault desktop app is not running",
    };
}

/**
 * Handle messages from content scripts and popup
 */
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (sender.id !== chrome.runtime.id) {
        sendResponse({ success: false, error: "Untrusted sender" });
        return false;
    }

    (async () => {
        switch (request.action) {
            case "getPasswords": {
                // Strictly derive URL from browser-verified sender frame, never request.url
                const verifiedUrl = sender.url || (sender.tab && sender.tab.url) || "";
                if (!isSecureAutofillUrl(verifiedUrl)) {
                    sendResponse({
                        success: false,
                        error: "Autofill disabled on insecure HTTP pages",
                    });
                    return;
                }
                const summaries = await sendNativeMessage("get_password_summaries_for_url", {
                    url: verifiedUrl,
                });
                sendResponse(summaries);
                break;
            }

            case "getAllPasswords": {
                // Only allowed from extension popup (no content-script tab sender)
                if (sender.tab) {
                    sendResponse({ success: false, error: "Unauthorized request" });
                    return;
                }
                const allSummaries = await sendNativeMessage("get_password_summaries");
                sendResponse(allSummaries);
                break;
            }

            case "getPasswordSecret": {
                const entryId = Number(request.entryId);
                if (!Number.isInteger(entryId) || entryId <= 0) {
                    sendResponse({ success: false, error: "Invalid entry ID" });
                    return;
                }
                // If requested from a page content script, verify the frame's URL matches the entry
                if (sender.tab) {
                    const verifiedUrl = sender.url || sender.tab.url || "";
                    if (!isSecureAutofillUrl(verifiedUrl)) {
                        sendResponse({
                            success: false,
                            error: "Refusing to release credential on insecure HTTP page",
                        });
                        return;
                    }
                    const allowed = await sendNativeMessage("get_password_summaries_for_url", {
                        url: verifiedUrl,
                    });
                    const matchesOrigin =
                        allowed &&
                        allowed.success &&
                        Array.isArray(allowed.data) &&
                        allowed.data.some((e) => e.id === entryId);
                    if (!matchesOrigin) {
                        sendResponse({
                            success: false,
                            error: "Credential does not match current page origin",
                        });
                        return;
                    }
                }
                const secret = await sendNativeMessage("get_password_secret", {
                    entry_id: entryId,
                });
                sendResponse(secret);
                break;
            }

            case "generatePassword": {
                const generated = await sendNativeMessage("generate_password", {
                    length: request.length || 24,
                    lowercase: true,
                    uppercase: true,
                    digits: true,
                    special: true,
                    exclude_ambiguous: true,
                });
                sendResponse(generated);
                break;
            }

            case "savePassword": {
                const verifiedUrl = sender.url || (sender.tab && sender.tab.url) || "";
                if (sender.tab && !isSecureAutofillUrl(verifiedUrl)) {
                    sendResponse({
                        success: false,
                        error: "Refusing to save password from insecure HTTP page",
                    });
                    return;
                }
                const originUrl = sender.tab ? new URL(verifiedUrl).origin : request.siteUrl;
                const saved = await sendNativeMessage("add_password", {
                    site_name: request.siteName,
                    site_url: originUrl,
                    username: request.username,
                    password: request.password,
                    notes: "",
                });
                sendResponse(saved);
                break;
            }

            case "checkConnection":
            case "connect": {
                const status = await probeDesktopStatus();
                sendResponse(status);
                break;
            }

            default:
                sendResponse({ success: false, error: "Unknown action" });
        }
    })();

    return true; // Keep the message channel open for async response
});
