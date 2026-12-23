/**
 * SecureVault - Background Service Worker (Manifest V3)
 * Handles native messaging with the SecureVault native host / desktop app
 */

const NATIVE_HOST_NAME = "com.securevault.app";

// Connection state
let nativePort = null;
let isConnected = false;
let pendingRequests = new Map();
let requestId = 0;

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

            // Reject all pending requests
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

        // Timeout after 10 seconds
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
    (async () => {
        switch (request.action) {
            case "getPasswords": {
                const passwords = await sendNativeMessage("get_passwords_for_url", {
                    url: request.url,
                });
                sendResponse(passwords);
                break;
            }

            case "getAllPasswords": {
                const allPasswords = await sendNativeMessage("get_passwords");
                sendResponse(allPasswords);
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
                const saved = await sendNativeMessage("add_password", {
                    site_name: request.siteName,
                    site_url: request.siteUrl,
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
