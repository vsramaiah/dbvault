# DBVault — Cloud Edition (`v1.0.0`)

**DBVault Cloud** is a 24/7 **Zero-Knowledge Team DBA Credential Vault** hosted on **GitHub Pages** and backed by **Supabase** (PostgreSQL + Auth + Row-Level Security).

All sensitive secrets — **Server/OS passwords**, **DB Login passwords**, **Host / IP** (`servers.host`), and **DB Login Host** (`server_logins.host`) — are encrypted **client-side in your browser** using **PBKDF2-SHA256 (300k) + AES-256-GCM** with your **Team Vault Passphrase** before reaching Supabase.

> Built on the **VaultNest** design system · Built by **VISIRA** · See [BRAND.md](BRAND.md) for logo, colors, and typography · See [DEPLOY.md](DEPLOY.md) for hosting instructions.

---

## Key Features

- **Multi-Engine Server Inventory:** `MSSQL`, `MySQL`, `MariaDB`, `PostgreSQL`, `Oracle`, `InterSystems IRIS`, `MongoDB`, `Redis`, and `Other` — with distinct engine pill colors, filters for **Engine**, **Environment** (`PROD`, `UAT`, `TESTING`, `DEV`, `DR`, `OTHER`), and **Status** (`Active` / `Inactive`), collapsible Environment group panels, search, compact/cards toggle, and pinning.
- **Client-Side Zero-Knowledge Encryption:**
  - Server/OS passwords, DB Login passwords, Host / IPs, and DB Login Hosts are encrypted in the browser (`c1:` AES-256-GCM ciphertext) before upload.
  - Your **Team Vault Passphrase** is kept only in browser memory and never sent to Supabase.
- **Fast Cached & Parallel Exports:**
  - In-memory decryption cache (`_secretDecCache` & `_hostDecCache`, cleared automatically on Lock / Sign Out).
  - Both **Export Backup (`.dbvault`)** and **Export to Excel (`.xlsx`)** decrypt all secrets once in parallel (`Promise.all`) with zero double-decryption.
- **Structured Server Detail View:** Vault Navy header bar with 3 equal-height cards (**Host & OS**, **Server Credentials**, **Database Connection**), multiple OS & DB logins, duplicate username prevention, password age badge, and 30-second clipboard auto-clear.
- **Session Security:**
  - **Manual Lock** button in the header (clears passphrase & decrypted caches immediately).
  - **Auto-lock after 30 minutes** of inactivity (prompts for Team Vault Passphrase).
  - **Auto-signout after 24 hours** of inactivity.
- **Team Accounts & RBAC (Supabase Auth + RLS):**
  - First user to sign up becomes **Admin**.
  - **Admin:** Full access to all servers, logins, Team management, Backup & Restore, and Audit Logs.
  - **DBA:** Read/write access and Backup & Restore scoped to **All Servers** or **Assigned Servers Only**.
  - **Viewer:** Read-only access scoped to **All Servers** or **Assigned Servers Only**.
- **Backup & Restore (Admin & DBA):**
  - **Export / Import `.dbvault`:** Password-protected portable encrypted backup with duplicate skipping (compares decrypted IPs).
  - **Export to Excel (`.xlsx`):** Native zero-dependency multi-tab Excel workbook (`All Servers` + separate tab per DB engine).

---

## Setup & Deployment

1. **Create a Supabase project** and run [`../supabase/schema.sql`](../supabase/schema.sql) in the **SQL Editor**.
2. Update [`config.js`](config.js) with your Supabase project URL and publishable (`anon`) key.
3. Upload the contents of this `cloud/` folder to your **GitHub Pages** repository (see [DEPLOY.md](DEPLOY.md)).
4. Sign up as the first user (automatically **Admin**), then set your **Team Vault Passphrase** (share it securely with your team out-of-band).

---

## Important Security & Free-Tier Notes

- **Team Vault Passphrase:** If you lose the Team Vault Passphrase, encrypted passwords and IPs **cannot** be recovered by anyone (including Supabase).
- **Supabase Free Tier:** Includes 500 MB PostgreSQL and 50,000 MAUs. Projects pause after **7 days of inactivity** and have **no automatic backups** — download an encrypted `.dbvault` backup regularly from **Settings → Backup & Restore**.
- **Encrypted IPs Migration:** Existing plain-text IPs continue to work seamlessly and are encrypted automatically the next time you **Edit → Save** each server or login.

---

## Project Structure

```text
cloud/
├── index.html         # DBVault Cloud app shell & modals
├── styles.css         # Responsive UI built on DBVault design tokens
├── app.js             # Frontend controller (Supabase REST/Auth + WebCrypto AES-256-GCM)
├── config.js          # Supabase URL & publishable key
├── icons.js           # SVG icon registry & 3-tier DBVault logo
├── xlsx.js            # Zero-dependency native .xlsx OOXML workbook builder
├── fonts/             # Self-hosted IBM Plex Sans & IBM Plex Mono (.woff2)
├── icons/             # DBVault SVG logo & PWA icons
├── manifest.json      # PWA manifest
├── DEPLOY.md          # GitHub Pages + Supabase deployment guide
├── BRAND.md           # Brand guidelines
└── README.md          # This file
```
