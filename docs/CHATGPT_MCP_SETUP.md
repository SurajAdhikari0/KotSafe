# KotSafe Connect with ChatGPT (MCP) — Setup Guide (Beta)

> **Beta Notice & Disclaimer:**  
> **Connect with ChatGPT (MCP)** is an experimental **Beta** feature (currently available in **Full Power** builds). It may contain bugs, fail with errors, or produce false or incomplete responses. **KotSafe is not responsible** for inaccurate AI outputs, failed commands, or unintended actions. Always review your device permissions and on-phone approval prompts carefully.

---

## 1. Requirements
- **KotSafe Full Power** build installed on your Android device (signed in to your KotSafe account).
- A **ChatGPT** account with MCP / custom app connector support.
- Your phone must remain online for live telemetry check-ins and remote actions.

---

## 2. MCP Server Endpoint
- **MCP Server URL:** `https://mcp.kotsafe.com/mcp`
- **Transport:** Streamable HTTP (`POST`) with OAuth 2.1 + PKCE.

---

## 3. How to Connect Your Device
1. Open **KotSafe** on Android → **Settings → AI & Autonomous → Connect with ChatGPT**.
2. Tap **Connect with ChatGPT** (or **Pair with 43-character code**).
3. Read and tick the **Beta Feature Consent** checkbox confirming you understand this feature is experimental and may produce bugs, errors, or false responses.
4. Sign in with your **KotSafe account** if prompted, approve the device pairing, and return to KotSafe.
5. Choose which **read** and **control** categories ChatGPT is allowed to access on this phone.
   - By default, write actions (firewall changes, scans, VPN toggles) **ask for confirmation on your phone** unless you explicitly enable **Give full write actions to ChatGPT**.

---

## 4. Security & Privacy Boundaries
- **Device telemetry only:** ChatGPT can only inspect telemetry and controls for **your** paired devices, never KotSafe servers, backend databases, or other users' devices.
- **Per-device consent:** Permissions are enforced locally on your Android device (`ChatGptAccessSettings`) and can be reset or disconnected anytime from **Connect with ChatGPT → Disconnect with ChatGPT**.
- **Lockscreen protection:** Approval notifications redact details on the lock screen and require device unlock on Android 12+.

---

## 5. Troubleshooting
- **Connection shows `Checking` or `Retry`:** Tap **Check now** on the hero card and verify your internet connection.
- **Permission denied in ChatGPT:** Enable the corresponding category under **Access choices** in **Connect with ChatGPT**.
- **Need to revoke access:** Tap **Disconnect with ChatGPT** on the hero card to clear the paired device credential.
